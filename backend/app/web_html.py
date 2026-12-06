"""Bounded, offline HTML observations. No network, DOM execution or raw data output."""
from html.parser import HTMLParser
import re
from urllib.parse import urlsplit
from app.web_libraries import identify, MAX_PACKAGES

MAX_HTML_BYTES = 256 * 1024
REFERENCES = {
    "html_http_resources": "https://developer.mozilla.org/ja/docs/Web/Security/Defenses/Mixed_content",
    "html_http_forms": "https://developer.mozilla.org/ja/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/form-action",
    "html_script_integrity": "https://developer.mozilla.org/ja/docs/Web/Security/Defenses/Subresource_Integrity",
}
NAMES = {"html_http_resources": "HTML内のHTTPリソース参照",
         "html_http_forms": "HTML内のHTTPフォーム送信先",
         "html_script_integrity": "外部スクリプトの完全性属性"}
SRC_TAGS = {"script", "img", "iframe", "audio", "video", "source", "embed", "track", "input"}


class Observations(HTMLParser):
    def __init__(self, host):
        super().__init__(convert_charrefs=True)
        self.host = host
        self.http_resources = 0
        self.http_forms = 0
        self.external_scripts = 0
        self.no_integrity = 0
        self.library_candidates = set()
        self.library_candidates_truncated = False

    def handle_starttag(self, tag, attrs):
        # First occurrence as in HTML parsing. Never retain attributes on the report.
        values = {}
        for name, value in attrs:
            values.setdefault(name, (value or "").strip())
        src = values.get("src", "")
        if tag == "script":
            candidate = identify(src)
            if candidate and candidate not in self.library_candidates:
                if len(self.library_candidates) < MAX_PACKAGES:
                    self.library_candidates.add(candidate)
                else:
                    self.library_candidates_truncated = True
        resource = src if tag in SRC_TAGS else ""
        if tag == "link" and "stylesheet" in values.get("rel", "").lower().split():
            resource = values.get("href", "")
        elif tag == "object":
            resource = values.get("data", "")
        if resource.lower().startswith("http://"):
            self.http_resources += 1
        form_target = values.get("action", "") if tag == "form" else values.get("formaction", "") if tag in {"button", "input"} else ""
        if form_target.lower().startswith("http://"):
            self.http_forms += 1
        if tag == "script" and src.lower().startswith(("https://", "http://", "//")):
            try:
                dest = urlsplit(src).hostname
            except ValueError:
                return
            if dest and dest.lower() != self.host:
                self.external_scripts += 1
                if not values.get("integrity"):
                    self.no_integrity += 1

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)


def analyze_html(body, host):
    if len(body) > MAX_HTML_BYTES:
        return {"state": "not_tested", "evidence": "HTML容量上限超過（256KiB）"}
    try:
        parser = Observations(host)
        parser.feed(body.decode("utf-8-sig", errors="strict"))
        parser.close()
    except (UnicodeError, ValueError, AssertionError, RecursionError):
        return {"state": "not_tested", "evidence": "HTMLを安全に解析できません"}
    return {"state": "pass", "evidence": f"HTML {len(body)} バイトを静的解析（実行・追加取得なし）",
            "http_resources": parser.http_resources, "http_forms": parser.http_forms,
            "external_scripts": parser.external_scripts, "no_integrity": parser.no_integrity,
            "library_candidates": [{"package": p, "version": v} for p, v in sorted(parser.library_candidates)],
            "library_candidates_truncated": parser.library_candidates_truncated}


def read_html(response, host, capture=False):
    if response.status != 200:
        return {"state": "not_tested", "evidence": "HTTP 200以外は本文未検査"}
    ctype = response.getheader("Content-Type", "")
    if ctype.split(";", 1)[0].strip().lower() != "text/html":
        return {"state": "not_applicable" if ctype else "not_tested",
                "evidence": "HTML以外の応答" if ctype else "Content-Type未確認"}
    charset = re.search(r"(?:^|;)\s*charset\s*=\s*['\"]?([^;'\"\s]+)", ctype, re.I)
    if charset and charset.group(1).lower() not in {"utf-8", "utf8", "us-ascii"}:
        return {"state": "not_tested", "evidence": "UTF-8以外のHTMLは未検査"}
    if response.getheader("Content-Encoding", "identity").strip().lower() != "identity":
        return {"state": "not_tested", "evidence": "圧縮応答は未検査"}
    length = response.getheader("Content-Length")
    if length is not None and (not re.fullmatch(r"[0-9]{1,12}", length) or int(length) > MAX_HTML_BYTES):
        return {"state": "not_tested", "evidence": "HTML容量上限超過または長さ不明"}
    try:
        body = response.read(MAX_HTML_BYTES + 1)
        if length is not None and len(body) != int(length):
            return {"state": "error", "evidence": "HTMLの受信が不完全"}
        summary = analyze_html(body, host)
        if capture and summary["state"] == "pass":
            summary["_zap_body"] = body.decode("utf-8-sig")
        return summary
    except (OSError, EOFError, ValueError, __import__("http.client", fromlist=["HTTPException"]).HTTPException):
        return {"state": "error", "evidence": "HTML受信に失敗（再試行なし）"}


def checks(summary):
    state = summary["state"]
    if state != "pass":
        return [{"rule_id": key, "name": name, "state": "not_applicable" if state == "not_applicable" else "not_tested",
                 "evidence": "HTML解析未実施", "reference_url": REFERENCES[key]} for key, name in NAMES.items()]
    rows = []
    for key, count in (("html_http_resources", summary["http_resources"]), ("html_http_forms", summary["http_forms"])):
        rows.append({"rule_id": key, "name": NAMES[key], "state": "review" if count else "pass",
                     "evidence": f"明示的なHTTP参照 {count} 件（ブラウザの実際の通信・送信内容は未評価）",
                     "reference_url": REFERENCES[key]})
    count, missing = summary["external_scripts"], summary["no_integrity"]
    rows.append({"rule_id": "html_script_integrity", "name": NAMES["html_script_integrity"],
                 "state": "not_applicable" if not count else "review" if missing else "pass",
                 "evidence": f"別ホストの明示的なscript参照 {count} 件、integrity属性なし {missing} 件（属性の必要性・正当性は未評価）",
                 "reference_url": REFERENCES["html_script_integrity"]})
    return rows
