"""Conservative CDN reference identification and bounded OSV queries.

No referenced script is retrieved. A CDN path is a version claim, not proof
of the bytes served or the presence/reachability of a vulnerability.
"""
import http.client
import json
import re
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

MAX_PACKAGES = 3
MAX_RESPONSE = 512 * 1024
VERSION = r"(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})"
PACKAGE_FILES = {
    "jquery": {"jquery.js", "jquery.min.js", "dist/jquery.js", "dist/jquery.min.js"},
    "bootstrap": {"js/bootstrap.js", "js/bootstrap.min.js", "js/bootstrap.bundle.min.js",
                  "dist/js/bootstrap.js", "dist/js/bootstrap.min.js", "dist/js/bootstrap.bundle.min.js"},
    "lodash": {"lodash.js", "lodash.min.js"},
    "moment": {"moment.js", "moment.min.js", "min/moment.min.js"},
    "axios": {"axios.js", "axios.min.js", "dist/axios.js", "dist/axios.min.js"},
}
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
ADVISORY = re.compile(r"GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}|CVE-[0-9]{4}-[0-9]{4,12}")
OSV_SOURCE = "https://api.osv.dev/v1/query"


def identify(src):
    if not isinstance(src, str) or len(src) > 512 or not src.isascii() or not src.startswith("https://"):
        return None
    if any(ch in src for ch in ("%", "\\", "?", "#")) or any(ord(ch) <= 32 for ch in src):
        return None
    try:
        u = urlsplit(src)
        host = u.hostname
        if u.netloc != host:
            return None
    except ValueError:
        return None
    path = u.path
    if host == "cdnjs.cloudflare.com":
        m = re.fullmatch(r"/ajax/libs/([a-z]+|moment\.js)/" + "(" + VERSION + r")/(.+)", path)
    elif host == "cdn.jsdelivr.net":
        m = re.fullmatch(r"/npm/([a-z]+)@(" + VERSION + r")/(.+)", path)
    elif host == "unpkg.com":
        m = re.fullmatch(r"/([a-z]+)@(" + VERSION + r")/(.+)", path)
    elif host == "ajax.googleapis.com":
        m = re.fullmatch(r"/ajax/libs/(jquery)/(" + VERSION + r")/(.+)", path)
    elif host == "code.jquery.com":
        m = re.fullmatch(r"/jquery-(" + VERSION + r")(\.min)?\.js", path)
        return ("jquery", m.group(1)) if m else None
    else:
        return None
    if not m:
        return None
    package, version, filename = m.groups()
    if host == "cdnjs.cloudflare.com" and package == "moment.js":
        package = "moment"
    if filename not in PACKAGE_FILES.get(package, set()):
        return None
    return package, version


def query_osv(package, version):
    if package not in PACKAGE_FILES or not re.fullmatch(VERSION, version):
        raise ValueError("invalid package")
    # Fixed API destination, verified TLS, no redirects, no proxies, no retry.
    # Only npm package and version leave the worker; never target URL or HTML.
    conn = http.client.HTTPSConnection("api.osv.dev", timeout=4, context=ssl.create_default_context())
    try:
        payload = json.dumps({"package": {"name": package, "ecosystem": "npm"}, "version": version})
        conn.request("POST", "/v1/query", body=payload, headers={
            "Content-Type": "application/json", "Accept": "application/json",
            "Accept-Encoding": "identity", "User-Agent": "CodeAudit/1.0", "Connection": "close"})
        response = conn.getresponse()
        if response.status != 200 or response.getheader("Content-Encoding", "identity").lower() != "identity":
            raise ValueError("OSV unavailable")
        data = response.read(MAX_RESPONSE + 1)
        if len(data) > MAX_RESPONSE:
            raise ValueError("OSV response too large")
        return json.loads(data)
    finally:
        conn.close()


def project_response(raw):
    if not isinstance(raw, dict) or "error" in raw or "code" in raw:
        raise ValueError("invalid OSV response")
    records = raw.get("vulns", [])
    if not isinstance(records, list) or (not records and any(k not in {"vulns", "next_page_token"} for k in raw)):
        raise ValueError("invalid OSV response")
    partial = bool(raw.get("next_page_token")) or len(records) > 50
    projected = {}
    for item in records[:50]:
        if not isinstance(item, dict):
            partial = True
            continue
        if item.get("withdrawn"):
            continue
        identifier = item.get("id")
        if not isinstance(identifier, str) or not ADVISORY.fullmatch(identifier):
            partial = True
            continue
        aliases = item.get("aliases", [])
        if not isinstance(aliases, list):
            partial = True
            aliases = []
        if len(aliases) > 100:
            partial = True
        cves = {v for v in aliases[:100] if isinstance(v, str) and CVE.fullmatch(v)}
        if CVE.fullmatch(identifier):
            cves.add(identifier)
        projected.setdefault(identifier, set()).update(cves)
    return [{"id": key, "cves": sorted(value)} for key, value in sorted(projected.items())], partial


def enrich(report, query=query_osv):
    """Mutate only the private sanitized report. Called after verification."""
    candidates = report.get("library_candidates", [])
    truncated = bool(report.get("library_candidates_truncated"))
    rows = []
    for candidate in candidates[:MAX_PACKAGES]:
        package, version = candidate["package"], candidate["version"]
        row = {"package": package, "version": version, "purl": f"pkg:npm/{package}@{version}",
               "evidence": "manual_unverified" if candidate.get("source") == "manual_unverified" else "versioned_cdn_reference_unverified", "advisories": [],
               "queried_at": datetime.now(timezone.utc).isoformat()}
        try:
            advisories, partial = project_response(query(package, version))
            row.update(advisories=advisories, state="partial" if partial else "match" if advisories else "no_match")
        except (OSError, EOFError, ValueError, TypeError, http.client.HTTPException, RecursionError):
            row["state"] = "error"
        rows.append(row)
    incomplete = truncated or any(r["state"] in {"partial", "error"} for r in rows)
    if incomplete:
        state, message = "error", "OSV照合の一部が未完了（上限・通信・応答形式等）"
    elif not rows:
        state, message = "not_tested", "対応する明示的なバージョン参照を検出できません"
    elif any(r["state"] == "match" for r in rows):
        state, message = "review", "OSVに一致する公開アドバイザリあり（参照先の実体・悪用可能性は未確認）"
    else:
        state, message = "pass", "照会した候補にOSVの一致なし（安全性の保証ではありません）"
    report["library_lookup"] = {"source": OSV_SOURCE, "packages": rows, "truncated": truncated,
                                "incomplete": incomplete}
    for check in report["checks"]:
        if check["rule_id"] == "cve":
            check.update(state=state, evidence=message, reference_url="https://osv.dev/")
    return report


def lod_parts(report, audit_id):
    parts = []
    for i, row in enumerate(report.get("library_lookup", {}).get("packages", [])):
        item = {"@id": f"{audit_id}:library:{i}", "@type": "schema:PropertyValue",
                "schema:name": row["package"], "schema:propertyID": row["purl"],
                "schema:value": row["version"], "ca:assertionStatus": "manual-unverified" if row.get("evidence") == "manual_unverified" else "unverified-cdn-reference",
                "ca:lookupState": row["state"], "schema:dateModified": row["queried_at"],
                "prov:wasDerivedFrom": {"@id": OSV_SOURCE},
                "ca:advisoryCandidate": [
                    {"@id": "https://osv.dev/vulnerability/" + a["id"],
                     "ca:cveAlias": [{"@id": "https://www.cve.org/CVERecord?id=" + c} for c in a["cves"]]}
                    for a in row["advisories"]]}
        parts.append(item)
    return parts
