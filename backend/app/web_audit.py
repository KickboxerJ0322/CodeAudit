"""Restricted HTTPS checks; bounded offline HTML observations only."""
import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import secrets
import socket
import ssl
import time
from urllib.parse import urlsplit
from app.web_html import read_html, checks as html_checks
from app.web_libraries import enrich, query_osv, lod_parts
from app.web_risk import enrich_risk, query_public, risk_lod_parts
from app.web_gemini import ai_lod_parts
from app.web_defense import attach_defense, defense_lod_parts

VERIFY_PATH = "/.well-known/codeaudit-verification.txt"
HOST_PATTERN = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")
MAX_CHALLENGE_AGE = 90 * 86400
SCOPE_VERSION = "https-root-web-2"


class WebAuditError(Exception):
    pass


def canonical_origin(value):
    # Strict HTTPS origin only, no IP literals, explicit ports, credentials,
    # encoded hostnames, query, fragment or arbitrary paths.
    if not isinstance(value, str) or len(value) > 300 or not value.isascii():
        raise WebAuditError("HTTPSのサイトURLを指定してください")
    try:
        u = urlsplit(value)
        host = u.hostname or ""
        if not HOST_PATTERN.fullmatch(host) or u.netloc.lower() != host:
            raise ValueError()
        if not re.fullmatch(r"https://[A-Za-z0-9.-]+/?", value) or u.path not in ("", "/"):
            raise ValueError()
        return "https://" + host
    except ValueError:
        raise WebAuditError("HTTPSのホスト名のみ指定できます（ポート・パス等は不可）") from None


def allowed_origin(settings, value):
    origin = canonical_origin(value)
    hosts = {h.strip().lower() for h in settings.web_audit_allowed_hosts.split(",") if h.strip()}
    if not settings.web_audit_enabled or origin[8:] not in hosts:
        raise WebAuditError("Web監査は停止中、または管理者の許可対象外です")
    return origin


def web_settings(settings):
    if settings.store != "firestore" or not settings.web_audit_database or settings.web_audit_database == settings.firestore_database:
        raise WebAuditError("Web監査専用Firestoreが必要です")
    if len(settings.identity_salt.get_secret_value()) < 32:
        raise WebAuditError("Web監査の署名鍵が未設定です")
    return settings.model_copy(update={
        "firestore_database": settings.web_audit_database, "job_name": settings.web_audit_job_name,
        "daily_limit": 3, "temporary_daily_limit": 3, "concurrency": 1, "timeout_seconds": 150,
        "ai_enabled": False, "retention_hours": min(24, settings.retention_hours),
    })


def _mac(secret, payload):
    return hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()


def issue_challenge(origin, secret, now=None):
    data = {"origin": origin, "scope": SCOPE_VERSION, "nonce": secrets.token_hex(32), "expires": int(time.time() if now is None else now) + MAX_CHALLENGE_AGE}
    payload = base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).decode().rstrip("=")
    ticket = payload + "." + _mac(secret, "ticket:" + payload)
    return ticket, "codeaudit-verification=" + _mac(secret, "file:" + payload), data["expires"]


def read_challenge(ticket, origin, secret, now=None):
    try:
        if not isinstance(ticket, str) or len(ticket) > 1500:
            raise ValueError()
        payload, signature = ticket.split(".")
        if not re.fullmatch(r"[A-Za-z0-9_-]+", payload) or not hmac.compare_digest(signature, _mac(secret, "ticket:" + payload)):
            raise ValueError()
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        instant = time.time() if now is None else now
        if data["origin"] != origin or data.get("scope") != SCOPE_VERSION or not instant < data["expires"] <= instant + MAX_CHALLENGE_AGE:
            raise ValueError()
        return "codeaudit-verification=" + _mac(secret, "file:" + payload)
    except (ValueError, TypeError, KeyError, UnicodeError):
        raise WebAuditError("確認コードが無効または期限切れです") from None


def public_ipv4(host):
    # Fail closed on mixed or non-global records. Use only the vetted address
    # for the actual socket (no second DNS resolution, no proxy).
    records = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
    ips = sorted({r[4][0] for r in records})
    if not ips or any(not _is_public(ip) for ip in ips):
        raise WebAuditError("公開IPv4アドレス以外には接続できません")
    return ips[0]


def _is_public(ip):
    address = ipaddress.ip_address(ip)
    return (address.version == 4 and address.is_global and not address.is_multicast
            and not address.is_reserved and not address.is_loopback and not address.is_link_local)


class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, ip):
        super().__init__(host, port=443, timeout=5, context=ssl.create_default_context())
        self.ip = ip

    def connect(self):
        # AF_INET numeric address only: no resolver, proxy, redirects or tunnel.
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.settimeout(self.timeout)
        try:
            raw.connect((self.ip, 443))
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def fetch_https(origin, path, verification=False):
    if path not in ("/", VERIFY_PATH) or verification != (path == VERIFY_PATH):
        raise WebAuditError("許可範囲外のパスです")
    host = origin[8:]
    conn = PinnedHTTPS(host, public_ipv4(host))
    try:
        conn.connect()
        tls = conn.sock.version()
        cert = conn.sock.getpeercert()
        conn.request("GET", path, headers={"User-Agent": "CodeAudit-WebCheck/0.3", "Accept-Encoding": "identity", "Connection": "close"})
        response = conn.getresponse()
        if verification:
            if response.status != 200:
                raise WebAuditError("確認ファイルが取得できません（リダイレクト不可）")
            if response.getheader("Content-Encoding", "identity").lower() != "identity":
                raise WebAuditError("確認ファイルは圧縮せず配信してください")
            body = response.read(257)
            if len(body) > 256:
                raise WebAuditError("確認ファイルの容量が大きすぎます")
            return body
        # No HTML body, cookie values, tokens or arbitrary response headers persisted.
        return response.status, response.getheaders(), tls, cert.get("notAfter"), read_html(response, host, capture=True)
    finally:
        conn.close()


RULES = {
    "hsts": ("HSTSの設定を確認", 319, "Strict-Transport-Securityの有効な設定を検討してください。"),
    "nosniff": ("MIME型の保護を確認", 16, "X-Content-Type-Options: nosniff を検討してください。"),
    "frame": ("フレーム埋め込み制御を確認", 1021, "CSP frame-ancestors または X-Frame-Options を用途に応じて設定してください。"),
    "csp": ("CSPの設定を確認", 16, "Content-Security-Policyをアプリの動作に合わせて検討してください。"),
    "cookie_secure": ("CookieのSecure属性を確認", 614, "機密CookieにはSecure属性を設定してください。"),
    "cookie_httponly": ("CookieのHttpOnly属性を確認", 1004, "JavaScriptからのアクセスが不要な機密CookieにはHttpOnlyを設定してください。"),
    "cookie_samesite": ("CookieのSameSite属性を確認", 1275, "Cookieの用途に応じてSameSite属性を明示してください。"),
}


RULESET_VERSION = "https-root-1.6"
CHECK_NAMES = {
    "verification": "管理権限の確認", "https": "HTTPS・証明書検証", "tls": "TLS接続",
    "certificate": "証明書有効残日数", "http": "HTTP応答",
    "hsts": "HSTS", "nosniff": "X-Content-Type-Options",
    "frame": "フレーム埋め込み制御", "csp": "Content Security Policy",
    "cookie_secure": "Cookie Secure", "cookie_httponly": "Cookie HttpOnly",
    "cookie_samesite": "Cookie SameSite", "zap": "ZAP", "gemini": "Gemini",
    "cve": "CVE照合", "html": "HTML・JavaScript",
}


def observation(key, state, evidence):
    row = {"rule_id": key, "name": CHECK_NAMES[key], "state": state, "evidence": evidence}
    if key in RULES:
        cwe = RULES[key][1]
        row.update(cwe="CWE-" + str(cwe), cwe_url=f"https://cwe.mitre.org/data/definitions/{cwe}.html",
                   relation="related_weakness", mapping_method="CodeAudit rule mapping")
    return row


def evaluate(status, headers, tls, not_after, html=None):
    # These are observations / review recommendations, not proven vulnerabilities.
    result = {"http_status": status, "tls_version": tls if tls in ("TLSv1.2", "TLSv1.3") else None,
              "certificate_days_remaining": None, "findings": [], "checks": [], "ruleset_version": RULESET_VERSION, "scope": "HTTPS GET / の応答ヘッダー・限定HTML静的解析",
              "limitations": ["他のページ・ログイン後の通信・JavaScript実行やファイル取得は未検査",
                              "HTMLはUTF-8・非圧縮・256KiB以下のみ。明示的な参照だけを観測し、DOM実行・CSS・srcset等は対象外",
                              "ZAP自動検査、アクティブ検査は未実施。Geminiは任意設定の優先順位提案のみ",
                              "OSV照合は対応CDNの明示バージョン候補のみ（最大3件）。ファイル実体・利用状況・悪用可能性は未確認",
                              "設定の指摘は悪用可能性の証明ではありません"]}
    if not_after:
        try:
            result["certificate_days_remaining"] = int((ssl.cert_time_to_seconds(not_after) - time.time()) // 86400)
        except (ValueError, OverflowError):
            pass
    checks = result["checks"]
    def record(key, state, evidence):
        checks.append(observation(key, state, evidence))
    record("https", "pass", "HTTPS接続時の証明書チェーン・ホスト名検証に成功")
    record("tls", "pass" if result["tls_version"] else "not_tested", result["tls_version"] or "接続プロトコルを記録できません")
    days = result["certificate_days_remaining"]
    record("certificate", "not_tested" if days is None else "review" if days < 14 else "pass",
           "残日数未記録" if days is None else f"残日数 {days} 日（14日未満は更新確認）")
    record("http", "pass" if 200 <= status < 300 else "review", f"HTTP {status}（リダイレクト追跡なし）")
    for key in ("zap", "gemini", "cve"):
        record(key, "not_tested", "今回の検査範囲外")
    html = html or {"state": "not_tested", "evidence": "HTML未記録"}
    record("html", html["state"], html["evidence"])
    checks.extend(html_checks(html))
    result["html_state"] = html["state"]
    result["library_candidates"] = html.get("library_candidates", [])
    result["library_candidates_truncated"] = html.get("library_candidates_truncated", False)
    by_name = {}
    for name, value in headers:
        by_name.setdefault(name.lower(), []).append(value)
    def add(key, evidence):
        record(key, "review", evidence)
        title, cwe, remediation = RULES[key]
        result["findings"].append({"rule_id": key, "title": title, "category": "configuration",
                                   "evidence": evidence, "remediation": remediation,
                                   "cwe": "CWE-" + str(cwe), "cwe_url": f"https://cwe.mitre.org/data/definitions/{cwe}.html",
                                   "relation": "related_weakness", "mapping_method": "CodeAudit rule mapping"})
    if not 200 <= status < 300:
        result["limitations"].append("成功応答ではないためヘッダー評価を実施しません")
        for key in RULES:
            record(key, "not_tested", "成功応答でないため評価対象外")
        return result
    if not any(re.search(r"(?:^|;)\s*max-age\s*=\s*[1-9]\d*\s*(?:;|$)", v, re.I) for v in by_name.get("strict-transport-security", [])):
        add("hsts", "正のmax-ageを持つHSTSを確認できません")
    else:
        record("hsts", "pass", "正のmax-ageを持つHSTSを確認（有効期間の十分性は未評価）")
    if not any(v.strip().lower() == "nosniff" for v in by_name.get("x-content-type-options", [])):
        add("nosniff", "nosniffを確認できません")
    else:
        record("nosniff", "pass", "nosniffを確認")
    csp = [v for v in by_name.get("content-security-policy", []) if v.strip()]
    if not csp:
        add("csp", "強制CSPヘッダーがありません")
    else:
        record("csp", "pass", "強制CSPヘッダーあり（ポリシー内容の安全性は未評価）")
    if not any(re.search(r"(?:^|;)\s*frame-ancestors\s+\S", v, re.I) for v in csp) and not any(v.strip().upper() in ("DENY", "SAMEORIGIN") for v in by_name.get("x-frame-options", [])):
        add("frame", "フレーム制御用のヘッダーを確認できません")
    else:
        record("frame", "pass", "フレーム制御ヘッダーあり（具体的な許可範囲は未評価）")
    cookies = by_name.get("set-cookie", [])
    for key, attribute in (("cookie_secure", "secure"), ("cookie_httponly", "httponly"), ("cookie_samesite", "samesite")):
        missing = 0
        for cookie in cookies:
            attrs = {part.strip().split("=", 1)[0].lower() for part in cookie.split(";")[1:]}
            if attribute not in attrs:
                missing += 1
        if missing:
            add(key, f"応答Cookie {len(cookies)}件中 {missing}件で属性なし（機密性は未判定）")
        elif cookies:
            record(key, "pass", f"応答Cookie {len(cookies)}件に属性あり（値・用途の適切性は未評価）")
        else:
            record(key, "not_applicable", "今回の応答にSet-Cookieなし")
    return result


def inspect(origin, expected, fetcher=fetch_https, pause=time.sleep, query=query_osv, risk_query=query_public, zap_runner=None, libraries=None, cves=None):
    body = fetcher(origin, VERIFY_PATH, verification=True)
    if not hmac.compare_digest(body.rstrip(b"\r\n"), expected.encode("ascii")):
        raise WebAuditError("確認ファイルの内容が一致しません")
    pause(1)
    response = fetcher(origin, "/")
    result = evaluate(*response)
    result["checks"].insert(0, observation("verification", "pass", "指定確認ファイルの一致を確認"))
    result["manual_cves"] = list(cves or [])
    candidates = [{**c, "source":"manual_unverified"} for c in libraries or []] + result["library_candidates"]
    result["library_candidates"] = list({(c["package"],c["version"]):c for c in reversed(candidates)}.values())[::-1]
    if len(result["library_candidates"]) > 3:
        result["library_candidates_truncated"] = True
    if zap_runner:
        zap_runner(result, response)
    if len(response) > 4:
        response[4].pop("_zap_body", None)
    enrich(result, query=query)
    enrich_risk(result, query=risk_query)
    return attach_defense(result)


def inspect_public(origin, fetcher=fetch_https, query=query_osv, risk_query=query_public):
    # Same pinned public IPv4 transport and strict origin policy, one GET only.
    origin = canonical_origin(origin)
    response = fetcher(origin, "/")
    result = evaluate(*response)
    if len(response) > 4:
        response[4].pop("_zap_body", None)
    result["audit_kind"] = "public"
    result["scope"] = "PublicAudit: 公開HTTPSトップページへの通常GET 1回・限定HTML静的解析"
    result["checks"].insert(0, observation("verification", "not_applicable",
        "確認ファイル不要の公開情報チェック。管理権限・脆弱性の存在は証明しません"))
    enrich(result, query=query)
    enrich_risk(result, query=risk_query)
    return attach_defense(result)


def as_jsonld(report):
    # Private export: use global CWE URLs; no claim of verified vulnerability.
    audit_id = "urn:codeaudit:" + ("public:" if report.get("audit_kind") == "public" else "web:") + report["audit_id"]
    document = {"@context": {"schema": "https://schema.org/", "dct": "http://purl.org/dc/terms/", "prov": "http://www.w3.org/ns/prov#",
                         "ca": "https://codeaudit-331230486346.asia-northeast1.run.app/vocab#"},
            "@id": audit_id, "@type": "schema:Report", "schema:name": "CodeAudit PublicAudit" if report.get("audit_kind") == "public" else "CodeAudit WebAudit",
            "schema:about": {"@id": report["origin"]}, "schema:dateCreated": report["audited_at"],
            "schema:description": report["scope"], "schema:hasPart": [
                {"@id": audit_id + ":" + f["rule_id"], "@type": "schema:CreativeWork",
                 "schema:name": f["title"], "schema:description": f["evidence"],
                 "dct:references": {"@id": f["cwe_url"]}, "schema:text": f["remediation"]}
                for f in report["findings"]]}

    if report.get("audit_status") in {"completed", "partial", "failed"}:
        document["ca:auditStatus"] = report["audit_status"]
    # Older reports lack checks: never synthesize successful observations.
    if "checks" in report:
        document["schema:version"] = report.get("ruleset_version", "unknown")
        document["schema:hasPart"].extend(
            {"@id": audit_id + ":check:" + c["rule_id"], "@type": "schema:PropertyValue",
             "schema:propertyID": c["rule_id"], "schema:name": c["name"],
             "schema:value": c["state"], "schema:description": c["evidence"],
             **({"dct:references": {"@id": c.get("cwe_url") or c["reference_url"]}} if "cwe_url" in c or "reference_url" in c else {})}
            for c in report["checks"])
    document["schema:hasPart"].extend(lod_parts(report, audit_id))
    document["schema:hasPart"].extend(risk_lod_parts(report, audit_id))
    document["schema:hasPart"].extend(ai_lod_parts(report, audit_id))
    document["schema:hasPart"].extend(defense_lod_parts(report, audit_id))
    for item in report.get("zap_review", {}).get("alerts", []):
        document["schema:hasPart"].append({"@id":audit_id+":zap:"+item.get("alert_ref",item["plugin_id"]),
            "@type":"schema:Observation","schema:name":item.get("title","ZAP passive "+item["plugin_id"]),
            "schema:description":item.get("description",""),"schema:text":item.get("remediation",""),
            "ca:riskLevel":item["risk"],"ca:riskLabel":item.get("risk_label",""),
            "ca:confidence":item.get("confidence"),"ca:alertReference":item.get("alert_ref",item["plugin_id"]),
            "schema:value":item["count"],"dct:references":{"@id":item["reference"]}})
    for cve in report.get("manual_cves", []):
        document["schema:hasPart"].append({"@type":"schema:PropertyValue",
            "schema:name":"利用者が指定した未検証CVE候補","dct:references":{"@id":"https://www.cve.org/CVERecord?id="+cve}})
    return document
