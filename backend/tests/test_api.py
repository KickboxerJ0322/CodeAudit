import time
import pytest
from fastapi.testclient import TestClient
from app.api import create_app
from app.report import report_base

URL = "https://github.com/KickboxerJ0322/rain-map"


class NoopDispatcher:
    async def submit(self, audit_id):
        pass
    async def close(self):
        pass


@pytest.fixture
def client(settings):
    with TestClient(create_app(settings, dispatcher=NoopDispatcher())) as client:
        yield client


def test_limits_never_expose_keys(settings):
    settings.gemini_api_key = __import__('pydantic').SecretStr("very-secret-api-key")
    client = TestClient(create_app(settings, dispatcher=NoopDispatcher()))
    response = client.get("/api/limits")
    assert "very-secret" not in response.text
    assert response.json()["ai_configured"] is True
    assert response.headers["cache-control"] == "no-store"


def test_usage_tracks_accepted_requests(client):
    before = client.get('/api/usage')
    assert before.status_code == 200
    assert before.json()['used_today'] == 0
    response = client.post('/api/audits', json={'repository_url': URL})
    assert response.status_code == 202
    after = client.get('/api/usage')
    assert after.status_code == 200
    assert after.json()['used_today'] == 1
    assert after.json()['active_audits'] == 1
    assert after.headers['cache-control'] == 'no-store'


def test_create_and_token_access(client):
    response = client.post("/api/audits", json={"repository_url": URL})
    assert response.status_code == 202
    ticket = response.json()
    endpoint = f"/api/audits/{ticket['id']}"
    for suffix in ["", "/report", "/download"]:
        assert client.get(endpoint + suffix).status_code == 404
        assert client.get(endpoint + suffix, headers={"Authorization": "Bearer wrong"}).status_code == 404
    valid = {"Authorization": "Bearer " + ticket["view_token"]}
    result = client.get(endpoint, headers=valid)
    assert result.status_code == 200
    assert "token_hash" not in result.text and "view_token" not in result.text
    assert client.get(endpoint + "/report", headers=valid).status_code == 409
    row = client.app.state.store.get(ticket["id"])
    client.app.state.store.update(ticket["id"], status="partial", report=report_base(row))
    for format in ["json", "markdown"]:
        download = client.get(endpoint + "/download?format=" + format, headers=valid)
        assert download.status_code == 200
        assert "attachment" in download.headers["content-disposition"]
    assert client.get(endpoint + "/download?format=html", headers=valid).status_code == 422


def test_expired_audit_is_invisible_before_cleanup(client):
    ticket = client.post("/api/audits", json={"repository_url": URL}).json()
    client.app.state.store.update(ticket["id"], expires_at=time.time() - 1)
    assert client.get(f"/api/audits/{ticket['id']}", headers={"Authorization": "Bearer " + ticket["view_token"]}).status_code == 404
    client.app.state.store.cleanup()
    assert client.app.state.store.get(ticket["id"]) is None


@pytest.mark.parametrize("url", ["http://github.com/a/b", "https://github.com.evil/a/b", "https://github.com/a/b/tree/main", "https://github.com/a/b?x=1", "https://user@github.com/a/b", "https://github.com/a/..", "https://127.0.0.1/a/b"])
def test_invalid_urls(client, url):
    assert client.post("/api/audits", json={"repository_url": url}).status_code == 422


def test_large_body_rejected(client):
    assert client.post("/api/audits", content='x' * 5000, headers={"Content-Type": "application/json"}).status_code == 413


def test_intake_switch(settings):
    settings.accepting_audits = False
    client = TestClient(create_app(settings, dispatcher=NoopDispatcher()))
    assert client.post("/api/audits", json={"repository_url": URL}).status_code == 503


def test_packaged_ui(client):
    from app.config import ROOT
    if not (ROOT / 'frontend/dist/index.html').exists():
        pytest.skip('Run frontend build first')
    response = client.get('/')
    assert response.status_code == 200
    assert 'CodeAudit' in response.text
    assert 'href="/favicon.svg"' in response.text
    icon = client.get("/favicon.svg")
    assert icon.status_code == 200
    assert icon.headers["content-type"].startswith("image/svg+xml")
    assert icon.content == (ROOT / "frontend/dist/favicon.svg").read_bytes()
    assert icon.headers["x-content-type-options"] == "nosniff"
    # Only the named public icon is exposed, not the whole application directory.
    assert client.get("/pyproject.toml").status_code == 404
    assert "script-src 'self'" in response.headers['content-security-policy']

def test_daily_reset_requires_admin_secret(settings):
    client = TestClient(create_app(settings, dispatcher=NoopDispatcher()))
    assert client.post("/api/admin/reset-daily-limits").status_code == 503
    from pydantic import SecretStr
    settings.admin_reset_token = SecretStr("a" * 40)
    client = TestClient(create_app(settings, dispatcher=NoopDispatcher()))
    assert client.post("/api/admin/reset-daily-limits").status_code == 403
    assert client.post("/api/admin/reset-daily-limits", headers={"Authorization": "Bearer wrong"}).status_code == 403


def test_admin_can_reset_daily_quota_and_budget(settings):
    from pydantic import SecretStr
    settings.admin_reset_token = SecretStr("a" * 40)
    client = TestClient(create_app(settings, dispatcher=NoopDispatcher()))
    created = client.post("/api/audits", json={"repository_url": URL})
    assert created.status_code == 202
    assert client.get("/api/usage").json()["used_today"] == 1
    result = client.post("/api/admin/reset-daily-limits", headers={"Authorization": "Bearer " + "a" * 40})
    assert result.status_code == 200
    assert client.get("/api/usage").json()["used_today"] == 0


def test_markdown_download_preserves_japanese_with_utf8_bom(client):
    import codecs
    ticket = client.post("/api/audits", json={"repository_url": URL}).json()
    row = client.app.state.store.get(ticket["id"])
    report = report_base(row)
    report["summary"] = "日本語の監査結果：設定を確認してください。"
    report["warnings"] = [report["summary"]]
    client.app.state.store.update(ticket["id"], status="partial", report=report)
    headers = {"Authorization": "Bearer " + ticket["view_token"]}
    endpoint = f"/api/audits/{ticket['id']}/download"
    response = client.get(endpoint + "?format=markdown", headers=headers)
    assert response.content.startswith(codecs.BOM_UTF8)
    assert not response.content.startswith(codecs.BOM_UTF8 * 2)
    assert "charset=utf-8" in response.headers["content-type"]
    decoded = response.content.decode("utf-8-sig")
    assert decoded.startswith("# CodeAudit")
    assert report["summary"] in decoded
    assert "\ufffd" not in decoded
    # JSON remains standard UTF-8 without a BOM and is still parseable.
    json_response = client.get(endpoint + "?format=json", headers=headers)
    assert not json_response.content.startswith(codecs.BOM_UTF8)
    assert json_response.json()["summary"] == report["summary"]

def test_cloud_run_without_basic_auth_preserves_tokens(settings, monkeypatch):
    monkeypatch.setenv("K_SERVICE", "codeaudit")
    with TestClient(create_app(settings, dispatcher=NoopDispatcher())) as client:
        response = client.get("/api/limits")
        assert response.status_code == 200
        assert "www-authenticate" not in response.headers
        created = client.post("/api/audits", json={"repository_url": URL})
        assert created.status_code == 202
        ticket = created.json()
        endpoint = f"/api/audits/{ticket['id']}"
        assert client.get(endpoint).status_code == 404
        assert client.get(endpoint, headers={"X-CodeAudit-View-Token": "wrong"}).status_code == 404
        assert client.get(endpoint, headers={"X-CodeAudit-View-Token": ticket["view_token"]}).status_code == 200
        assert client.post("/api/admin/reset-daily-limits").status_code == 503


def test_basic_auth_preserves_audit_and_admin_token_checks(settings):
    from pydantic import SecretStr

    settings.basic_auth_password = SecretStr("test-password")
    settings.admin_reset_token = SecretStr("a" * 40)
    basic = ("codeaudit", "test-password")
    with TestClient(create_app(settings, dispatcher=NoopDispatcher())) as client:
        assert client.get("/api/health").status_code == 200
        for path in ("/", "/assets/app.js", "/docs", "/api/limits"):
            response = client.get(path)
            assert response.status_code == 401
            assert response.headers["www-authenticate"].startswith('Basic realm="CodeAudit"')
            assert response.headers["cache-control"] == "no-store"

        assert client.post("/api/audits", content="x" * 5000).status_code == 401
        assert client.get("/api/limits", auth=("codeaudit", "wrong")).status_code == 401
        created = client.post("/api/audits", auth=basic, json={"repository_url": URL})
        assert created.status_code == 202
        ticket = created.json()
        endpoint = f"/api/audits/{ticket['id']}"
        assert client.get(endpoint, headers={"Authorization": "Bearer " + ticket["view_token"]}).status_code == 401
        assert client.get(endpoint, auth=basic).status_code == 404
        assert client.get(endpoint, auth=basic, headers={"X-CodeAudit-View-Token": "wrong"}).status_code == 404

        store = client.app.state.store
        store.update(ticket["id"], status="partial", report=report_base(store.get(ticket["id"])))
        view = {"X-CodeAudit-View-Token": ticket["view_token"]}
        for suffix in ("", "/report", "/download?format=json", "/download?format=markdown"):
            assert client.get(endpoint + suffix, auth=basic, headers=view).status_code == 200

        reset = "/api/admin/reset-daily-limits"
        assert client.post(reset, auth=basic, headers=view).status_code == 403
        admin = {"X-CodeAudit-Admin-Token": "a" * 40}
        assert client.post(reset, headers=admin).status_code == 401
        assert client.post(reset, auth=basic, headers=admin).status_code == 200
