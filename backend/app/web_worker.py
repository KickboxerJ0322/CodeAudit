"""Dedicated Cloud Run Job; never runs code audit or accepts arbitrary destinations."""
import os
import time
from datetime import datetime, timezone

from app.config import Settings
from app.store import make_store
from app.web_audit import allowed_origin, inspect, read_challenge, web_settings, canonical_origin, inspect_public
from app.web_gemini import review
from app.web_zap import passive


def run(audit_id, db, settings, inspector=inspect, reviewer=review, public_inspector=inspect_public):
    if not db.claim(audit_id):
        return
    try:
        row = db.get(audit_id)
        if not row.get("web_challenge") or row["deadline"] <= time.time():
            raise ValueError()
        public = row["web_challenge"].startswith("public:")
        if public and (not settings.public_audit_enabled or not settings.web_audit_enabled):
            raise ValueError()
        origin = canonical_origin(row["repository_url"]) if public else allowed_origin(settings, row["repository_url"])
        signed = row["web_challenge"].removeprefix("public:") if public else row["web_challenge"]
        expected = read_challenge(signed, origin, settings.identity_salt.get_secret_value())
        db.update(audit_id, message="公開トップページを限定確認しています" if public else "確認ファイルを照合し、許可範囲のみ検査しています")
        if public:
            report = public_inspector(origin)
        elif inspector is inspect:
            report = inspector(origin, expected, zap_runner=passive,
                libraries=row.get("manual_libraries", []), cves=row.get("manual_cves", []))
        else:
            report = inspector(origin, expected)
        if settings.web_audit_ai_enabled:
            db.update(audit_id, message="公開データと観測結果から改善候補の優先順位を分析しています")
        reviewer(report, settings, row["deadline"])
        report.update(audit_id=audit_id, origin=origin, audited_at=datetime.now(timezone.utc).isoformat())
        status = "completed" if report.get("zap_review", {}).get("state") != "error" and 200 <= report["http_status"] < 300 and report.get("html_state") in {"pass", "not_applicable"} and not report.get("library_lookup", {}).get("incomplete") and not report.get("risk_lookup", {}).get("incomplete") and report.get("ai_review", {}).get("state") != "error" else "partial"
        report["audit_status"] = status
        db.update(audit_id, status=status, report=report,
                  steps={"verification": "not_applicable" if public else "completed", "http": status, "report": "completed"},
                  message="限定検査完了" if status == "completed" else "部分検査：正常応答・限定HTML解析・公開脆弱性データ照合・任意AI分析の一部が未完了です")
    except Exception:
        # Never store remote exception strings, untrusted body or headers.
        db.update(audit_id, status="failed", message="確認情報不一致、対象範囲外、通信またはTLSエラー。検査を停止しました")


def main():
    settings = Settings()
    db = make_store(web_settings(settings))
    audit_id = os.environ.get("CODEAUDIT_AUDIT_ID", "")
    if len(audit_id) != 32 or not all(c.isascii() and (c.isalnum() or c in "-_") for c in audit_id):
        raise RuntimeError("Valid audit ID required")
    run(audit_id, db, settings)


if __name__ == "__main__":
    main()
