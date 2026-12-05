"""PublicAudit regression tests; no external network or cloud credentials."""
import hashlib
import json
import time
from unittest.mock import Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.store import AdmissionError
from app.web_audit import inspect_public, evaluate, as_jsonld, issue_challenge
from app.web_api import mount_web_audit
from app.web_worker import run
from app.web_html import analyze_html

ORIGIN = "https://example.com"


class Memory:
    def __init__(self):
        self.rows = {}
        self.calls = []
        self.reject = False

    def create(self, origin, identity, **kwargs):
        self.calls.append((origin, identity, kwargs))
        if self.reject:
            raise AdmissionError(429, "quota")
        key = "a" * 32
        row = dict(id=key, repository_url=origin, token_hash=hashlib.sha256(b"token").hexdigest(),
                   expires_at=time.time()+3600, deadline=time.time()+60, status="queued",
                   message="", report=None, **kwargs)
        self.rows[key] = row
        return row, "token"

    def get(self, key):
        return self.rows.get(key)

    def update(self, key, **values):
        self.rows[key].update(values)

    def claim(self, key):
        return True


@pytest.fixture
def setup(settings, monkeypatch):
    config = settings.model_copy(update=dict(store="firestore", dispatcher="cloud_run",
        identity_salt=__import__("pydantic").SecretStr("s"*40),
        web_audit_enabled=True, web_audit_allowed_hosts="only.example.org"))
    db = Memory()
    dispatched = []
    class Dispatcher:
        def __init__(self, config):
            pass
        async def submit(self, key):
            dispatched.append(key)
    monkeypatch.setattr("app.web_api.make_store", lambda _: db)
    monkeypatch.setattr("app.web_api.CloudDispatcher", Dispatcher)
    app = FastAPI()
    mount_web_audit(app, config)
    mount_web_audit(app, config, public=True)
    with TestClient(app) as client:
        yield client, db, config, dispatched


def payload(**updates):
    return dict(url=ORIGIN, authorized=True, scope_version="public-root-1") | updates


def test_public_admission_without_verification_and_private_results(setup):
    client, db, config, dispatched = setup
    assert client.get("/api/public/config").json()["max_requests"] == 1
    assert client.post("/api/public/challenge", json={"url":ORIGIN}).status_code == 404
    response = client.post("/api/public/audits", json=payload())
    assert response.status_code == 202
    key = response.json()["id"]
    assert dispatched == [key]
    assert db.calls[0][1] == ORIGIN
    assert db.calls[0][2]["global_limit"] == 10
    assert db.get(key)["web_challenge"].startswith("public:")
    assert client.get("/api/public/audits/"+key).status_code == 404
    headers = {"X-CodeAudit-View-Token":"token"}
    assert client.get("/api/public/audits/"+key, headers=headers).status_code == 200
    assert client.get("/api/web/audits/"+key, headers=headers).status_code == 404
    db.get(key)["expires_at"] = 0
    assert client.get("/api/public/audits/"+key, headers=headers).status_code == 404


@pytest.mark.parametrize("url", ["http://example.com", "https://127.0.0.1",
    "https://[::1]", "https://example.com:443", "https://example.com/private",
    "https://example.com/?secret=x", "https://u:p@example.com"])
def test_public_rejects_out_of_scope_before_dispatch(setup, url):
    client, db, _, dispatched = setup
    assert client.post("/api/public/audits", json=payload(url=url)).status_code == 400
    assert not db.calls and not dispatched


def test_scope_quota_and_web_ownership_are_preserved(setup):
    client, db, _, dispatched = setup
    for data in (payload(authorized=False), payload(scope_version="old")):
        assert client.post("/api/public/audits", json=data).status_code == 400
    db.reject = True
    assert client.post("/api/public/audits", json=payload()).status_code == 429
    assert not dispatched
    assert client.post("/api/web/audits", json=payload(scope_version="https-root-ai-1")).status_code == 400
    assert client.post("/api/web/audits", json=payload(url="https://only.example.org",
        scope_version="https-root-ai-1", ticket="")).status_code == 400


def test_public_worker_and_export(setup):
    client, db, config, _ = setup
    key = client.post("/api/public/audits", json=payload()).json()["id"]
    targets = []
    def fetcher(origin, path):
        targets.append((origin,path))
        return 200, [("Set-Cookie","session=do-not-store")], "TLSv1.3", None, analyze_html(b"<html></html>", "example.com")
    def inspector(origin):
        return inspect_public(origin, fetcher=fetcher)
    run(key, db, config, inspector=Mock(side_effect=AssertionError("WebAudit path used")),
        public_inspector=inspector, reviewer=lambda *args: None)
    assert targets == [(ORIGIN,"/")]
    row = db.get(key)
    assert row["status"] == "completed"
    report = row["report"]
    assert report["audit_kind"] == "public"
    assert report["checks"][0]["state"] == "not_applicable"
    doc = as_jsonld(report)
    assert doc["@id"].startswith("urn:codeaudit:public:")
    assert "do-not-store" not in json.dumps(doc)
    response = client.get("/api/public/audits/"+key+"/download",
        headers={"X-CodeAudit-View-Token":"token"})
    assert response.status_code == 200
    assert response.json()["schema:name"] == "CodeAudit PublicAudit"


def test_worker_rejects_tampering_and_public_stop(setup):
    client, db, config, _ = setup
    key = client.post("/api/public/audits", json=payload()).json()["id"]
    inspect = Mock(side_effect=AssertionError("must not fetch"))
    db.get(key)["web_challenge"] += "tampered"
    run(key, db, config, public_inspector=inspect, reviewer=lambda *args: None)
    assert db.get(key)["status"] == "failed"
    inspect.assert_not_called()
    key = client.post("/api/public/audits", json=payload()).json()["id"]
    run(key, db, config.model_copy(update={"public_audit_enabled":False}),
        public_inspector=inspect, reviewer=lambda *args: None)
    assert db.get(key)["status"] == "failed"
    inspect.assert_not_called()


def test_redirect_is_partial_and_body_remains_uninspected():
    report = inspect_public(ORIGIN, fetcher=lambda *_: (302, [("Location","http://127.0.0.1")],
        "TLSv1.3", None))
    assert report["html_state"] == "not_tested"
    assert not report["findings"]
    assert "127.0.0.1" not in json.dumps(report)


def test_web_worker_still_verifies_file_before_inspection(setup):
    _, db, config, _ = setup
    origin = "https://only.example.org"
    signed, expected, _ = issue_challenge(origin, config.identity_salt.get_secret_value())
    row, _ = db.create(origin, origin, web_challenge=signed)
    verified = []
    def web_inspector(value, content):
        verified.append((value, content))
        return evaluate(200, [], "TLSv1.3", None, analyze_html(b"<html/>","only.example.org"))
    public = Mock(side_effect=AssertionError("Public path must not be used"))
    run(row["id"], db, config, inspector=web_inspector,
        public_inspector=public, reviewer=lambda *args: None)
    assert verified == [(origin, expected)]
    assert db.get(row["id"])["status"] == "completed"
    public.assert_not_called()
