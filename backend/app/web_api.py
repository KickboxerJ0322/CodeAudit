"""WebAudit control plane. No target HTTP/DNS access in this process."""
import json
import time

from fastapi import Header, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from app.runner import CloudDispatcher
from typing import Literal
from app.store import AdmissionError, TERMINAL, authorize, make_store
from app.web_audit import (WebAuditError, VERIFY_PATH, allowed_origin, as_jsonld,
                           issue_challenge, read_challenge, web_settings, SCOPE_VERSION, canonical_origin)


class ChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(max_length=300)


class LibraryInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    package: Literal["jquery", "bootstrap", "lodash", "moment", "axios"]
    version: str = Field(pattern=r"^(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})$")


class StartRequest(ChallengeRequest):
    ticket: str = Field(default="", max_length=1500)
    libraries: list[LibraryInput] = Field(default_factory=list, max_length=3)
    cves: list[str] = Field(default_factory=list, max_length=10)
    authorized: bool
    scope_version: str | None = Field(default=None, max_length=50)


def mount_web_audit(app, settings, public=False):
    prefix = "/api/public" if public else "/api/web"
    scope_version = "public-root-1" if public else SCOPE_VERSION
    def configured():
        if (not settings.web_audit_enabled or settings.dispatcher != "cloud_run"
                or (public and not settings.public_audit_enabled)):
            raise HTTPException(503, "Web監査は停止中です")
        try:
            return web_settings(settings)
        except WebAuditError as e:
            raise HTTPException(503, str(e)) from None

    def target(value):
        try:
            return canonical_origin(value) if public else allowed_origin(settings, value)
        except WebAuditError as e:
            raise HTTPException(400, str(e)) from None

    def store():
        return make_store(configured())

    @app.get(prefix + "/config")
    def config():
        try:
            configured()
            enabled = public or bool(settings.web_audit_allowed_hosts.strip())
        except HTTPException:
            enabled = False
        return {"enabled": enabled, "verification_path": VERIFY_PATH,
                "max_requests": 1 if public else 2, "daily_per_host": 3, "daily_global": 10,
                "scope": "公開HTTPSトップページの通常GET 1回（確認コード不要）" if public else "管理者登録済みHTTPSホストの確認ファイルとトップページのみ（限定HTML解析・OSV・NVD・EPSS照合・設定時のAI優先順位提案）", "scope_version": scope_version}

    @app.get(prefix + "/usage")
    def usage(url: str | None = Query(default=None, max_length=300)):
        origin = target(url) if url else None
        result = store().web_usage(origin)
        return {**result,"target":origin}

    def challenge(payload: ChallengeRequest):
        configured()
        origin = target(payload.url)
        ticket, content, expires = issue_challenge(origin, settings.identity_salt.get_secret_value())
        return {"origin": origin, "ticket": ticket, "content": content, "expires_at": expires,
                "verification_url": origin + VERIFY_PATH}

    if not public:
        app.post(prefix + "/challenge")(challenge)

        @app.post(prefix + "/challenge/restore")
        def restore(payload: StartRequest):
            configured()
            origin = target(payload.url)
            try:
                content = read_challenge(payload.ticket, origin, settings.identity_salt.get_secret_value())
                encoded = payload.ticket.split(".")[0]
                data = json.loads(__import__("base64").urlsafe_b64decode(encoded+"="*(-len(encoded)%4)))
            except (WebAuditError, ValueError):
                raise HTTPException(400, "再利用コードが無効・期限切れ、または検査範囲が変更されています") from None
            return {"origin":origin,"ticket":payload.ticket,"content":content,
                    "expires_at":data["expires"],"verification_url":origin+VERIFY_PATH}

    @app.post(prefix + "/audits", status_code=202)
    async def start(payload: StartRequest):
        s = configured()
        origin = target(payload.url)
        if not payload.authorized or payload.scope_version != scope_version:
            raise HTTPException(400, "公開情報チェックの範囲への同意が必要です" if public else "検査対象の管理者からの明示的な許可と最新画面での検査範囲への同意が必要です")
        if (public and (payload.libraries or payload.cves)) or any(
                not __import__("re").fullmatch(r"CVE-[0-9]{4}-[0-9]{4,12}", c) for c in payload.cves):
            raise HTTPException(400, "ライブラリ・CVE候補の指定が不正です")
        internal_ticket = payload.ticket
        if public:
            # Signed queue envelope, never an ownership verification request.
            internal_ticket = "public:" + issue_challenge(origin, settings.identity_salt.get_secret_value())[0]
        try:
            read_challenge(internal_ticket.removeprefix("public:") if public else internal_ticket, origin, settings.identity_salt.get_secret_value())
        except WebAuditError as e:
            raise HTTPException(400, str(e)) from None
        db = make_store(s)
        try:
            # Separate database, host-based quota and global cap. Admission precedes
            # ALL network requests, including verification failures.
            row, token = db.create(origin, origin, web_challenge=internal_ticket, global_limit=10)
        except AdmissionError as e:
            raise HTTPException(e.status, e.message) from None
        try:
            if not public:
                db.update(row["id"], manual_libraries=[x.model_dump() for x in payload.libraries], manual_cves=sorted(set(payload.cves)))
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
        if (not authorize(row, token) or not row.get("web_challenge")
                or row["web_challenge"].startswith("public:") != public):
            raise HTTPException(404, "監査が見つかりません")
        if row["status"] not in TERMINAL and row["deadline"] <= time.time():
            db.update(audit_id, status="failed", message="監査時間上限を超えました")
            row = db.get(audit_id)
        return row

    @app.get(prefix + "/audits/{audit_id}")
    def status(audit_id: str, x_codeaudit_view_token: str | None = Header(default=None)):
        row = accessible(audit_id, x_codeaudit_view_token)
        return {k: row[k] for k in ("id", "status", "message", "expires_at", "report")}

    @app.get(prefix + "/audits/{audit_id}/download")
    def download(audit_id: str, format: str = Query(default="jsonld", pattern="^(json|jsonld)$"),
                 x_codeaudit_view_token: str | None = Header(default=None)):
        row = accessible(audit_id, x_codeaudit_view_token)
        if not row["report"]:
            raise HTTPException(409, "レポートはありません")
        data = as_jsonld(row["report"]) if format == "jsonld" else row["report"]
        return Response(json.dumps(data, ensure_ascii=False, indent=2),
                        media_type="application/ld+json" if format == "jsonld" else "application/json",
                        headers={"Content-Disposition": f'attachment; filename="codeaudit-web-{audit_id}.{format}"'})
