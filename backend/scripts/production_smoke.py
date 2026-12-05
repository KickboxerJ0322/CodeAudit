"""Read-only smoke check of the owner's fixed CodeAudit production origin.

No credentials, arbitrary URL, redirects, audit requests, external data
providers or private response bodies. Run from a separate unprivileged job.
"""
import json
import sys
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler, Request

from app.public_lod import BASE, RESOURCES
from app.public_theme import NAV

ORIGIN = "https://codeaudit-331230486346.asia-northeast1.run.app"
MAX_BYTES = 1024 * 1024
TIMEOUT = 8
PUBLIC_PATHS = tuple(path for path, _ in NAV) + (
    "/lod/v1/dataset.jsonld", "/lod/v1/dataset.ttl",
    "/lod/risk/v1/dataset.jsonld", "/lod/risk/v1/dataset.ttl",
    "/vocab", "/id/dataset/header-education-v1", "/id/dataset/risk-education-v1",
    "/id/rule/header-v1-hsts", "/id/metric/risk-education-v1-epss",
) + tuple(path for path in RESOURCES
          if path.startswith("/lod/sparql/") and path.endswith((".rq", ".json")))
PRIVATE_PATHS = ("/", "/api/limits", "/api/web/config", "/api/usage",
                 "/lod/use-cases/unknown")
HEAD_PATHS = ("/lod", "/lod/risk/v1/dataset.ttl")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(method, path, read_body):
    # Reject paths outside this fixed, owner-controlled smoke check.
    if (method == "GET" and path not in PUBLIC_PATHS + PRIVATE_PATHS + ("/api/health",)) or (
            method == "HEAD" and path not in HEAD_PATHS) or method not in {"GET", "HEAD"}:
        raise ValueError("Request outside smoke-check scope")
    opener = build_opener(ProxyHandler({}), NoRedirect())
    req = Request(ORIGIN + path, method=method, headers={
        "User-Agent": "CodeAudit-production-smoke/1.0",
        "Accept-Encoding": "identity", "Cache-Control": "no-cache",
    })
    try:
        response = opener.open(req, timeout=TIMEOUT)
    except HTTPError as error:
        response = error
    with response:
        status = response.code
        headers = {key.lower(): value for key, value in response.headers.items()}
        # Do not read a private response even when its authentication failed.
        body = response.read(MAX_BYTES + 1) if read_body and status == 200 else b""
        if len(body) > MAX_BYTES:
            raise ValueError("Public response exceeded size limit")
        return status, headers, body


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def check_public(path, fetch):
    from app.public_lod import public_response
    mime, expected = RESOURCES[path]
    status, headers, body = fetch("GET", path, True)
    require(status == 200, "Expected HTTP 200")
    require(headers.get("content-type", "").split(";")[0].strip() == mime, "Unexpected MIME type")
    require(headers.get("access-control-allow-origin") == "*", "Missing public CORS")
    require("set-cookie" not in headers and "www-authenticate" not in headers, "Unexpected private header")
    require(headers.get("x-content-type-options") == "nosniff", "Missing nosniff")
    require(headers.get("x-frame-options") == "DENY", "Missing frame protection")
    require(headers.get("referrer-policy") == "no-referrer", "Missing referrer protection")
    policy = public_response("GET", path).headers["content-security-policy"]
    require(headers.get("content-security-policy") == policy, "Unexpected CSP")
    if mime in {"application/ld+json", "application/sparql-results+json"}:
        # Compare parsed data with the locally generated trusted fixture.
        # Never resolve contexts or parse remote RDF with external fetches.
        try:
            equal = json.loads(body) == json.loads(expected)
        except (ValueError, UnicodeError):
            equal = False
    else:
        equal = body == expected
    require(equal, "Public content differs from checked-out revision")


def check_private(path, fetch):
    status, headers, _ = fetch("GET", path, False)
    require(status == (404 if path == "/lod/use-cases/unknown" else 200), "Unexpected application status")
    require("www-authenticate" not in headers, "Unexpected Basic challenge")
    require(headers.get("cache-control") == "no-store", "Missing no-store")
    require("access-control-allow-origin" not in headers, "Private response exposed public CORS")


def check_head(path, fetch):
    status, headers, body = fetch("HEAD", path, False)
    mime, expected = RESOURCES[path]
    require(status == 200, "Expected HTTP 200 for HEAD")
    require(headers.get("content-type", "").split(";")[0].strip() == mime, "Unexpected HEAD MIME")
    require(headers.get("content-length") == str(len(expected)), "Unexpected HEAD length")
    require(body == b"", "Unexpected HEAD body")


def check_health(fetch):
    status, _, body = fetch("GET", "/api/health", True)
    require(status == 200, "Expected health HTTP 200")
    try:
        healthy = json.loads(body).get("status") == "ok"
    except (ValueError, AttributeError, UnicodeError):
        healthy = False
    require(healthy, "Health did not report ok")


def run(fetch=request, log=print):
    require(BASE == ORIGIN, "Unexpected configured public origin")
    checks = [("health", lambda: check_health(fetch))]
    checks += [("GET "+p, lambda p=p: check_public(p, fetch)) for p in PUBLIC_PATHS]
    checks += [("HEAD "+p, lambda p=p: check_head(p, fetch)) for p in HEAD_PATHS]
    checks += [("application GET "+p, lambda p=p: check_private(p, fetch)) for p in PRIVATE_PATHS]
    failed = 0
    for label, check in checks:
        try:
            check()
        except (ValueError, URLError, OSError, KeyError):
            # Never echo response bodies, arbitrary headers, URLs or exceptions.
            failed += 1
            log("FAIL " + label + " (status, network, content or policy mismatch)")
        else:
            log("PASS " + label)
    log(f"Read-only production smoke: {len(checks)-failed}/{len(checks)} passed")
    return failed


if __name__ == "__main__":
    sys.exit(1 if run() else 0)
