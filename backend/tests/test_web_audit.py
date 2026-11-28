import json
import socket
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.api import create_app
from app.web_audit import (WebAuditError, VERIFY_PATH, allowed_origin, canonical_origin,
                           issue_challenge, read_challenge, public_ipv4, inspect, evaluate, as_jsonld)

ORIGIN = "https://example.com"


@pytest.mark.parametrize("value", [
    "http://example.com", "https://127.0.0.1", "https://[::1]", "https://example.com:443",
    "https://example.com/a", "https://example.com?", "https://example.com/#", "https://user@example.com",
    "https://example.com.evil/path", "https://example.com\\@evil.com", "https://example.com.",
    "https://example.com\n", "https://169.254.169.254", "https://metadata.google.internal/",
])
def test_origin_policy(value):
    if value == "https://metadata.google.internal/":
        # Syntactically valid host, still blocked by exact allowlist below.
        assert canonical_origin(value) == "https://metadata.google.internal"
    else:
        with pytest.raises(WebAuditError):
            canonical_origin(value)


def test_allowlist(settings):
    s = settings.model_copy(update={"web_audit_enabled": True, "web_audit_allowed_hosts": "example.com"})
    assert allowed_origin(s, "https://EXAMPLE.com/") == ORIGIN
    for target in ("https://example.com.evil.com", "https://metadata.google.internal", "https://sub.example.com"):
        with pytest.raises(WebAuditError):
            allowed_origin(s, target)
    with pytest.raises(WebAuditError):
        allowed_origin(settings, ORIGIN)


def test_challenge_binding():
    ticket, content, expires = issue_challenge(ORIGIN, "test-secret", now=1000)
    assert read_challenge(ticket, ORIGIN, "test-secret", now=1001) == content
    assert content not in ticket
    for t, origin, secret, now in [
        (ticket, "https://other.example.com", "test-secret", 1001),
        (ticket + "x", ORIGIN, "test-secret", 1001),
        (ticket, ORIGIN, "different-secret", 1001),
        (ticket, ORIGIN, "test-secret", expires),
    ]:
        with pytest.raises(WebAuditError):
            read_challenge(t, origin, secret, now=now)


@pytest.mark.parametrize("ip", ["127.0.0.1", "169.254.169.254", "10.0.0.1", "100.64.0.1", "192.168.1.1", "224.0.0.1", "0.0.0.0"])
def test_dns_rejects_mixed_private(ip):
    def record(value):
        return (socket.AF_INET, socket.SOCK_STREAM, 6, "", (value, 443))
    with patch("app.web_audit.socket.getaddrinfo", return_value=[record("8.8.8.8"), record(ip)]):
        with pytest.raises(WebAuditError):
            public_ipv4("example.com")


def test_verification_precedes_scan():
    paths = []
    def fetcher(origin, path, verification=False):
        paths.append(path)
        return b"wrong"
    with pytest.raises(WebAuditError):
        inspect(ORIGIN, "expected", fetcher=fetcher, pause=lambda _: None)
    assert paths == [VERIFY_PATH]


def test_success_is_two_requests_and_no_cookie_value():
    paths = []
    def fetcher(origin, path, verification=False):
        paths.append(path)
        if verification:
            return b"expected\n"
        return 200, [("Set-Cookie", "session=secret-value; Path=/")], "TLSv1.3", None
    report = inspect(ORIGIN, "expected", fetcher=fetcher, pause=lambda _: None)
    assert paths == [VERIFY_PATH, "/"]
    assert "secret-value" not in json.dumps(report)
    assert any(f["cwe"] == "CWE-1004" for f in report["findings"])
    report.update(audit_id="test", origin=ORIGIN, audited_at="2026-11-29T00:00:00Z")
    exported = json.dumps(as_jsonld(report))
    assert "https://cwe.mitre.org/data/definitions/1004.html" in exported
    assert "secret-value" not in exported


def test_non_success_not_evaluated():
    report = evaluate(302, [("Location", "http://127.0.0.1")], "TLSv1.3", None)
    assert report["findings"] == []
    assert "127.0.0.1" not in json.dumps(report)


def test_disabled_api(settings):
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/web/config").json()["enabled"] is False
        assert client.post("/api/web/challenge", json={"url": ORIGIN}).status_code == 503
        assert client.post("/api/web/audits", json={"url": ORIGIN, "ticket": "x", "authorized": True}).status_code == 503

def test_detail_status_and_jsonld_zero_findings():
    headers = [("Strict-Transport-Security", "max-age=31536000"),
               ("X-Content-Type-Options", "nosniff"),
               ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")]
    result = evaluate(200, headers, "TLSv1.3", None)
    assert result["findings"] == []
    checks = {c["rule_id"]: c["state"] for c in result["checks"]}
    assert checks["hsts"] == checks["csp"] == checks["frame"] == "pass"
    assert checks["cookie_secure"] == checks["cookie_httponly"] == "not_applicable"
    assert checks["certificate"] == checks["zap"] == "not_tested"
    result.update(audit_id="test", origin=ORIGIN, audited_at="2026-11-29T00:00:00Z")
    doc = as_jsonld(result)
    assert doc["schema:version"] == "https-headers-1.1"
    assert any(c.get("schema:value") == "not_applicable" for c in doc["schema:hasPart"])
    assert any(c.get("schema:value") == "pass" for c in doc["schema:hasPart"])


def test_detail_partial_and_legacy():
    result = evaluate(401, [("Set-Cookie", "secret=value")], "TLSv1.3", None)
    checks = {c["rule_id"]: c["state"] for c in result["checks"]}
    assert checks["http"] == "review"
    assert checks["hsts"] == checks["cookie_secure"] == "not_tested"
    assert result["findings"] == []
    assert "secret=value" not in json.dumps(result)
    legacy = {"audit_id": "old", "origin": ORIGIN, "audited_at": "2026-11-29", "scope": "old", "findings": []}
    assert as_jsonld(legacy)["schema:hasPart"] == []
