import runpy
from pathlib import Path

from app.public_lod import public_response

smoke = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts" / "production_smoke.py"))


def fixture(method, path, read_body):
    if path == "/api/health":
        return 200, {}, b'{"status":"ok"}'
    response = public_response(method, path)
    if response is None:
        assert not read_body, "Private body must never be requested"
        return (404 if path == "/lod/use-cases/unknown" else 200), {"cache-control": "no-store"}, b""
    return response.status_code, dict(response.headers), response.body if read_body else b""


def test_smoke_passes_all_fixed_local_responses():
    logs = []
    assert smoke["run"](fetch=fixture, log=logs.append) == 0
    assert all(line.startswith("PASS ") for line in logs[:-1])
    assert len(smoke["PUBLIC_PATHS"]) == len(set(smoke["PUBLIC_PATHS"]))


def test_smoke_detects_public_content_redirect_and_application_auth_regression():
    def broken(method, path, read_body):
        status, headers, body = fixture(method, path, read_body)
        if path == "/lod/use-cases":
            body = b"unexpected"
        if path == "/lod/sparql/review.json":
            status = 302
        if path == "/api/web/config":
            status = 401
        return status, headers, body
    logs = []
    assert smoke["run"](fetch=broken, log=logs.append) == 3
    assert sum(line.startswith("FAIL ") for line in logs) == 3
    assert not any("unexpected" in line for line in logs)


def test_request_scope_and_no_redirect():
    import pytest
    for method,path in (("POST","/api/audits"),("GET","https://example.com"),("GET","/api/audits/123"),("HEAD","/")):
        with pytest.raises(ValueError):
            smoke["request"](method,path,False)
    assert smoke["NoRedirect"]().redirect_request(None,None,302,"",{},"https://example.com") is None
