"""WebAudit control plane. No target HTTP/DNS access in this process."""
import json
import time

from fastapi import Header, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from app.runner import CloudDispatcher
from app.store import AdmissionError, TERMINAL, authorize, make_store
from app.web_audit import (WebAuditError, VERIFY_PATH, allowed_origin, as_jsonld,
                           issue_challenge, read_challenge, web_settings, SCOPE_VERSION)


class ChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(max_length=300)


class StartRequest(ChallengeRequest):
    ticket: str = Field(max_length=1500)
    authorized: bool
    scope_version: str | None = Field(default=None, max_length=50)


def mount_web_audit(app, settings):
    def configured():
        if not settings.web_audit_enabled or settings.dispatcher != "cloud_run":
            raise HTTPException(503, "Web監査は停止中です")
        try:
            return web_settings(settings)
        except WebAuditError as e:
            raise HTTPException(503, str(e)) from None

    def target(value):
        try:
            return allowed_origin(settings, value)
        except WebAuditError as e:
            raise HTTPException(400, str(e)) from None

    def store():
        return make_store(configured())

    @app.get("/api/web/config")
    def config():
        try:
            configured()
            enabled = bool(settings.web_audit_allowed_hosts.strip())
        except HTTPException:
            enabled = False
        return {"enabled": enabled, "verification_path": VERIFY_PATH,
                "max_requests": 2, "daily_per_host": 3, "daily_global": 10,
                "scope": "管理者登録済みHTTPSホストの確認ファイルとトップページのみ（限定HTML解析・OSV・NVD・EPSS照合・設定時のAI優先順位提案）", "scope_version": SCOPE_VERSION}

    @app.post("/api/web/challenge")
    def challenge(payload: ChallengeRequest):
        configured()
        origin = target(payload.url)
        ticket, content, expires = issue_challenge(origin, settings.identity_salt.get_secret_value())
        return {"origin": origin, "ticket": ticket, "content": content, "expires_at": expires,
                "verification_url": origin + VERIFY_PATH}

    @app.post("/api/web/audits", status_code=202)
    async def start(payload: StartRequest):
        s = configured()
        origin = target(payload.url)
        if not payload.authorized or payload.scope_version != SCOPE_VERSION:
            raise HTTPException(400, "検査対象の管理者からの明示的な許可と最新画面での検査範囲への同意が必要です")
        try:
            read_challenge(payload.ticket, origin, settings.identity_salt.get_secret_value())
        except WebAuditError as e:
            raise HTTPException(400, str(e)) from None
        db = make_store(s)
        try:
            # Separate database, host-based quota and global cap. Admission precedes
            # ALL network requests, including verification failures.
            row, token = db.create(origin, origin, web_challenge=payload.ticket, global_limit=10)
        except AdmissionError as e:
            raise HTTPException(e.status, e.message) from None
        try:
            await CloudDispatcher(s).submit(row["id"])
        except Exception:
            db.update(row["id"], status="failed", message="Web監査ジョブを起動できませんでした")
            raise HTTPException(503, "Web監査ジョブを起動できませんでした") from None
        return {"id": row["id"], "view_token": token, "expires_at": row["expires_at"]}

    def accessible(audit_id, token):
        if not token or len(token) > 193 or not __import__("re").fullmatch(r"[A-Za-z0-9_-]{32}", audit_id):
            raise HTTPException(404, "監査が見つかりません")
        db = store()
        row = db.get(audit_id)
        if not authorize(row, token) or not row.get("web_challenge"):
            raise HTTPException(404, "監査が見つかりません")
        if row["status"] not in TERMINAL and row["deadline"] <= time.time():
            db.update(audit_id, status="failed", message="監査時間上限を超えました")
            row = db.get(audit_id)
        return row

    @app.get("/api/web/audits/{audit_id}")
    def status(audit_id: str, x_codeaudit_view_token: str | None = Header(default=None)):
        row = accessible(audit_id, x_codeaudit_view_token)
        return {k: row[k] for k in ("id", "status", "message", "expires_at", "report")}

    @app.get("/api/web/audits/{audit_id}/download")
    def download(audit_id: str, format: str = Query(default="jsonld", pattern="^(json|jsonld)$"),
                 x_codeaudit_view_token: str | None = Header(default=None)):
        row = accessible(audit_id, x_codeaudit_view_token)
        if not row["report"]:
            raise HTTPException(409, "レポートはありません")
        data = as_jsonld(row["report"]) if format == "jsonld" else row["report"]
        return Response(json.dumps(data, ensure_ascii=False, indent=2),
                        media_type="application/ld+json" if format == "jsonld" else "application/json",
                        headers={"Content-Disposition": f'attachment; filename="codeaudit-web-{audit_id}.{format}"'})
