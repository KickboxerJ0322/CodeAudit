"""Optional Gemini prioritization of bounded, typed observations.

Never send the site URL, HTML, headers, source text, cookie values or credentials
as prompt data. Accept only a permutation of known candidate IDs. Japanese
remediation text is local, not unvalidated model-generated text.
"""
import json
import time
from datetime import datetime, timezone

import httpx

from app.web_libraries import CVE, ADVISORY

MODEL = "gemini-3.5-flash-lite"
BASE = "https://generativelanguage.googleapis.com/v1beta/models/" + MODEL
MAX_INPUT_BYTES = 8192
MAX_INPUT_TOKENS = 3000
MAX_OUTPUT_TOKENS = 512
MAX_RESPONSE_BYTES = 65536
MAX_PRIORITIES = 5
RULE_ADVICE = {
    "certificate": ("証明書の更新", "有効期限と自動更新の設定を確認する。"),
    "http": ("HTTP応答の確認", "許可範囲のトップページが意図した正常応答を返すか確認する。"),
    "hsts": ("HSTS", "HTTPS運用と互換性を確認してHSTSの設定を検討する。"),
    "nosniff": ("MIME型の保護", "X-Content-Type-Options: nosniff の適用を検討する。"),
    "csp": ("CSP", "アプリに必要なリソースに合わせ、強制CSPを設計する。"),
    "frame": ("フレーム埋め込み制御", "CSP frame-ancestors 等で意図した埋め込み範囲を制御する。"),
    "cookie_secure": ("Cookie Secure", "機密CookieをHTTPS限定にする設定を確認する。"),
    "cookie_httponly": ("Cookie HttpOnly", "JavaScriptからの参照が不要な機密Cookieの属性を確認する。"),
    "cookie_samesite": ("Cookie SameSite", "クロスサイト通信の用途に合わせSameSite属性を確認する。"),
    "html_http_resources": ("HTML内のHTTPリソース参照", "明示的なHTTP参照が必要か確認し、可能ならHTTPSへ変更する。"),
    "html_http_forms": ("HTML内のHTTPフォーム送信先", "送信先がHTTPSであることを設計上確認する。"),
    "html_script_integrity": ("外部スクリプトの完全性属性", "外部スクリプトの信頼性・固定バージョン・SRI適用可否を確認する。"),
}
SYSTEM = """あなたはセキュリティ監査結果の優先順位付けを支援する担当者です。入力は限定検査の観測であり、脆弱性や侵害を証明しません。CVEはCDN参照に基づく未検証候補です。CVSSは技術的深刻度、EPSSは30日間の悪用観測予測、KEVはNVD経由の掲載情報であり、対象サイトの被害確率ではありません。未取得を0や低リスクとして扱わないでください。既知の候補だけから最大5件を、人間による確認・対策の優先順に選び、ordered_idsだけを返してください。新しい指摘や識別子、文章、URL、ツール呼び出しは返さないでください。"""


def candidate_data(report):
    choices = {}
    states = []
    for check in report.get("checks", []):
        key, state = check.get("rule_id"), check.get("state")
        if key not in RULE_ADVICE or state not in {"pass", "review", "not_applicable", "not_tested", "error"}:
            continue
        states.append({"id": key, "state": state})
        if state == "review":
            title, guidance = RULE_ADVICE[key]
            choices[key] = {"id": key, "kind": "configuration_review", "title": title, "guidance": guidance,
                            "evidence_rule": key}
    risk = report.get("risk_lookup", {})
    for row in risk.get("records", [])[:10]:
        c = row.get("cve", "")
        if not isinstance(c, str) or not CVE.fullmatch(c):
            continue
        nvd, epss = row["nvd"], row["epss"]
        cvss = nvd.get("cvss") or {}
        choices[c] = {"id": c, "kind": "unverified_cve_candidate", "title": c,
                      "guidance": "実際のライブラリとバージョン、影響条件を確認し、公式の修正情報に従って更新を検討する。",
                      "cvss": cvss.get("score"), "cvss_version": cvss.get("version"),
                      "epss": epss.get("score"), "kev": nvd.get("kev_state"),
                      "nvd_state": nvd.get("state"), "epss_state": epss.get("state")}
    # Advisory without CVE alias is still a candidate; do not fabricate CVE.
    extras = set()
    for row in report.get("library_lookup", {}).get("packages", []):
        for a in row.get("advisories", []):
            identifier = a.get("id", "")
            if isinstance(identifier, str) and ADVISORY.fullmatch(identifier) and not a.get("cves"):
                extras.add(identifier)
    for identifier in sorted(extras)[:5]:
        choices[identifier] = {"id": identifier, "kind": "unverified_advisory_candidate", "title": identifier,
                               "guidance": "公式アドバイザリと実際の利用バージョンを確認する。CVE別名は応答にありません。"}
    # Only explicitly selected fields reach Gemini. No evidence strings or remote text.
    inputs = [{k: v for k, v in row.items() if k not in {"title", "guidance", "evidence_rule"}}
              for row in choices.values()]
    return choices, {"checks": states, "candidates": inputs,
                     "osv_incomplete": bool(report.get("library_lookup", {}).get("incomplete")),
                     "risk_incomplete": bool(risk.get("incomplete")),
                     "html_state": report.get("html_state") if report.get("html_state") in
                     {"pass", "not_applicable", "not_tested", "error"} else "unknown",
                     "advisory_candidates_truncated": len(extras) > 5}


def post(client, method, payload, deadline):
    if deadline - time.time() < 2:
        raise TimeoutError("deadline")
    with client.stream("POST", BASE + ":" + method, json=payload,
                       timeout=min(8.0, deadline - time.time())) as response:
        if response.status_code != 200:
            raise ValueError("Gemini request failed")
        data = bytearray()
        for chunk in response.iter_bytes():
            if time.time() >= deadline or len(data) + len(chunk) > MAX_RESPONSE_BYTES:
                raise ValueError("Gemini response limit")
            data.extend(chunk)
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("invalid Gemini response")
    return value


def request_priority(inputs, key, deadline):
    prompt = json.dumps(inputs, ensure_ascii=True, separators=(",", ":"))
    if len(prompt.encode()) > MAX_INPUT_BYTES:
        raise ValueError("prompt limit")
    content = {"contents": [{"role": "user", "parts": [{"text": prompt}]}],
               "systemInstruction": {"parts": [{"text": SYSTEM}]},
               "generationConfig": {"temperature": 0, "maxOutputTokens": MAX_OUTPUT_TOKENS,
                   "thinkingConfig": {"thinkingLevel": "MINIMAL"},
                   "responseMimeType": "application/json",
                   "responseJsonSchema": {"type": "object", "properties": {
                       "ordered_ids": {"type": "array", "items": {"type": "string"}}},
                       "required": ["ordered_ids"]}}}
    with httpx.Client(headers={"x-goog-api-key": key, "Accept-Encoding": "identity"},
                      trust_env=False, follow_redirects=False, timeout=8.0) as client:
        count = post(client, "countTokens", {"generateContentRequest": {"model": "models/" + MODEL, **content}}, deadline)
        tokens = count.get("totalTokens")
        if type(tokens) is not int or not 0 < tokens <= MAX_INPUT_TOKENS:
            raise ValueError("input token limit")
        response = post(client, "generateContent", content, deadline)
    usage = response.get("usageMetadata", {})
    measured = usage.get("totalTokenCount")
    if type(measured) is not int or not 0 < measured <= MAX_INPUT_TOKENS + MAX_OUTPUT_TOKENS:
        raise ValueError("usage not verified")
    candidate = response["candidates"][0]
    if candidate.get("finishReason") != "STOP":
        raise ValueError("incomplete Gemini response")
    parts = candidate["content"]["parts"]
    if not isinstance(parts, list):
        raise ValueError("invalid parts")
    result = json.loads("".join(p.get("text", "") for p in parts if not p.get("thought")))
    return result, measured


def review(report, settings, deadline, requester=request_priority):
    data = {"state": "disabled", "model": MODEL, "recommendations": [], "candidate_count": 0,
            "tokens": None, "generated_at": None}
    report["ai_review"] = data
    check = next((c for c in report["checks"] if c["rule_id"] == "gemini"), None)
    def finish(state, evidence, check_state):
        data.update(state=state, message=evidence)
        if check is not None:
            check.update(state=check_state, evidence=evidence)
        return report
    if not settings.web_audit_ai_enabled:
        return finish("disabled", "管理者設定によりAI分析は無効です", "not_tested")
    choices, inputs = candidate_data(report)
    data["candidate_count"] = len(choices)
    if not choices:
        return finish("not_needed", "優先順位付け対象の候補なし。未検査項目も確認してください", "not_applicable")
    key = settings.gemini_api_key.get_secret_value()
    if not key or deadline - time.time() < 18:
        return finish("error", "AI分析に必要な設定または残り時間が不足しています", "error")
    try:
        result, tokens = requester(inputs, key, min(deadline - 2, time.time() + 17))
        ids = result.get("ordered_ids") if isinstance(result, dict) and set(result) == {"ordered_ids"} else None
        if (not isinstance(ids, list) or len(ids) != min(MAX_PRIORITIES, len(choices))
                or any(not isinstance(i, str) or i not in choices for i in ids)
                or len(set(ids)) != len(ids) or type(tokens) is not int
                or not 0 < tokens <= MAX_INPUT_TOKENS + MAX_OUTPUT_TOKENS):
            raise ValueError("invalid ranking")
        data.update(recommendations=[{"rank": i + 1, **choices[key]} for i, key in enumerate(ids)],
                    generated_at=datetime.now(timezone.utc).isoformat(), tokens=tokens)
        return finish("completed", "観測済み候補からAIが確認の優先順を提案しました（最大5件）", "pass")
    except (httpx.HTTPError, OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError):
        return finish("error", "AI分析が完了しませんでした。既存の検査結果は保持します", "error")


def ai_lod_parts(report, audit_id):
    data = report.get("ai_review")
    if not data:
        return []
    part = {"@id": audit_id + ":ai-review", "@type": "schema:CreativeWork",
            "schema:name": "Gemini-assisted review priority", "ca:lookupState": data["state"],
            "ca:assertionStatus": "ai-recommendation-not-confirmation",
            "ca:model": data["model"], "ca:candidateCount": data["candidate_count"],
            "schema:dateCreated": data["generated_at"], "ca:recommendation": []}
    for row in data["recommendations"]:
        identifier = row["id"]
        ref = (audit_id + ":check:" + identifier if row["kind"] == "configuration_review" else
               "https://www.cve.org/CVERecord?id=" + identifier if CVE.fullmatch(identifier) else
               "https://osv.dev/vulnerability/" + identifier)
        part["ca:recommendation"].append({"@id": part["@id"] + ":" + str(row["rank"]),
            "@type": "schema:ListItem", "schema:position": row["rank"],
            "schema:name": row["title"], "schema:description": row["guidance"],
            "schema:item": {"@id": ref}})
    return [part]
