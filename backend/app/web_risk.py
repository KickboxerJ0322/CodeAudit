"""Bounded public CVE metadata enrichment; not a site-specific risk score."""
import http.client
import json
import math
import re
import ssl
from datetime import date, datetime, timezone
from urllib.parse import urlencode

from app.web_libraries import CVE

MAX_CVES = 10
MAX_BYTES = 2 * 1024 * 1024
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS = "https://api.first.org/data/v1/epss"
KEV = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
ERRORS = (OSError, EOFError, ValueError, TypeError, http.client.HTTPException, RecursionError)


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def valid_date(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        return None
    try:
        return date.fromisoformat(value).isoformat()
    except ValueError:
        return None


def number(value, high, strings=False):
    if isinstance(value, str) and strings and re.fullmatch(r"\d{1,2}(?:\.\d{1,15})?", value):
        value = float(value)
    if type(value) not in (int, float) or not 0 <= value <= high:
        return None
    return float(value) if math.isfinite(value) else None


def query_public(source, ids):
    if not 1 <= len(ids) <= MAX_CVES or any(not CVE.fullmatch(c) for c in ids):
        raise ValueError("invalid CVE query")
    # Fixed destination and path; no redirects, retries, arbitrary URLs or site data.
    if source == "nvd":
        host, path, key = "services.nvd.nist.gov", "/rest/json/cves/2.0", "cveIds"
    elif source == "epss":
        host, path, key = "api.first.org", "/data/v1/epss", "cve"
    else:
        raise ValueError("unknown source")
    conn = http.client.HTTPSConnection(host, timeout=4, context=ssl.create_default_context())
    try:
        conn.request("GET", path + "?" + urlencode({key: ",".join(ids)}), headers={
            "Accept": "application/json", "Accept-Encoding": "identity",
            "User-Agent": "CodeAudit/1.0", "Connection": "close"})
        response = conn.getresponse()
        if response.status != 200 or response.getheader("Content-Encoding", "identity").lower() != "identity":
            raise ValueError("public API unavailable")
        body = response.read(MAX_BYTES + 1)
        if len(body) > MAX_BYTES:
            raise ValueError("public API response exceeds limit")
        return json.loads(body)
    finally:
        conn.close()


def cvss_metrics(cve):
    metrics = cve.get("metrics", {})
    if not isinstance(metrics, dict):
        return None
    # Prefer newest supported version; within that version prefer NVD primary,
    # then another primary, then secondary. Never average competing scores.
    for key, version in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
                         ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        rows = metrics.get(key, [])
        if not isinstance(rows, list):
            continue
        candidates = []
        for row in rows[:30]:
            if not isinstance(row, dict):
                continue
            data = row.get("cvssData")
            if not isinstance(data, dict) or data.get("version") != version:
                continue
            score = number(data.get("baseScore"), 10)
            if score is None:
                continue
            source = row.get("source")
            if not isinstance(source, str) or not re.fullmatch(r"[A-Za-z0-9_.@+-]{1,100}", source):
                source = None
            kind = row.get("type") if row.get("type") in ("Primary", "Secondary") else None
            severity = data.get("baseSeverity", row.get("baseSeverity"))
            if severity not in ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
                severity = None
            rank = 0 if kind == "Primary" and source == "nvd@nist.gov" else 1 if kind == "Primary" else 2
            candidates.append((rank, source or "", score, {"version": version, "score": score,
                               "severity": severity, "source": source, "type": kind}))
        if candidates:
            return sorted(candidates, key=lambda x: x[:3])[0][3]
    return None


def parse_nvd(raw, ids):
    if not isinstance(raw, dict) or not isinstance(raw.get("vulnerabilities"), list):
        raise ValueError("invalid NVD response")
    rows = raw["vulnerabilities"]
    if len(rows) > MAX_CVES or type(raw.get("totalResults")) is not int or raw["totalResults"] != len(rows):
        raise ValueError("incomplete NVD response")
    output = {}
    for row in rows:
        cve = row.get("cve") if isinstance(row, dict) else None
        if not isinstance(cve, dict) or cve.get("id") not in ids or cve["id"] in output:
            raise ValueError("invalid NVD record")
        identifier = cve["id"]
        rejected = cve.get("vulnStatus") == "Rejected"
        added = valid_date(cve.get("cisaExploitAdd"))
        kev_state = ("unknown" if rejected or ("cisaExploitAdd" in cve and not added)
                     else "listed" if added else "not_reported_by_nvd")
        cwes = set()
        weaknesses = cve.get("weaknesses", [])
        if isinstance(weaknesses, list) and not rejected:
            for weakness in weaknesses[:30]:
                if not isinstance(weakness, dict) or not isinstance(weakness.get("description"), list):
                    continue
                for desc in weakness["description"][:30]:
                    v = desc.get("value") if isinstance(desc, dict) else None
                    if isinstance(v, str) and re.fullmatch(r"CWE-[1-9]\d{0,5}", v):
                        cwes.add(v)
        output[identifier] = {"state": "rejected" if rejected else "found",
                              "cvss": None if rejected else cvss_metrics(cve),
                              "kev_state": kev_state, "kev_date_added": added if not rejected else None,
                              "cwes": sorted(cwes)[:20]}
    return output


def parse_epss(raw, ids):
    if not isinstance(raw, dict) or raw.get("status") != "OK" or not isinstance(raw.get("data"), list):
        raise ValueError("invalid EPSS response")
    rows = raw["data"]
    if len(rows) > MAX_CVES or type(raw.get("total")) is not int or raw["total"] != len(rows):
        raise ValueError("incomplete EPSS response")
    output = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("cve") not in ids or row["cve"] in output:
            raise ValueError("invalid EPSS record")
        score, percentile = number(row.get("epss"), 1, True), number(row.get("percentile"), 1, True)
        day = valid_date(row.get("date"))
        if score is None or percentile is None or day is None:
            raise ValueError("invalid EPSS data")
        output[row["cve"]] = {"state": "found", "score": score, "percentile": percentile, "date": day}
    return output


def enrich_risk(report, query=query_public):
    ids = sorted({c for row in report.get("library_lookup", {}).get("packages", [])
                  for a in row["advisories"] for c in a["cves"] if CVE.fullmatch(c)})
    ids = sorted(set(ids) | {c for c in report.get("manual_cves", []) if CVE.fullmatch(c)})
    selected = ids[:MAX_CVES]
    truncated = len(ids) > len(selected)
    results, sources = {}, {}
    if selected:
        for source, parser, url in (("nvd", parse_nvd, NVD), ("epss", parse_epss, EPSS)):
            stamp = timestamp()
            try:
                results[source] = parser(query(source, selected), selected)
                sources[source] = {"state": "ok", "queried_at": stamp, "source": url}
            except ERRORS:
                results[source] = {}
                sources[source] = {"state": "error", "queried_at": stamp, "source": url}
    rows = []
    for c in selected:
        nvd = results["nvd"].get(c, {"state": "error" if sources["nvd"]["state"] == "error" else "not_found",
                                    "cvss": None, "kev_state": "unknown", "kev_date_added": None, "cwes": []})
        epss = results["epss"].get(c, {"state": "error" if sources["epss"]["state"] == "error" else "not_found",
                                      "score": None, "percentile": None, "date": None})
        rows.append({"cve": c, "nvd": nvd, "epss": epss})
    incomplete = truncated or any(r["nvd"]["state"] != "found" or r["epss"]["state"] != "found"
                                  or r["nvd"]["cvss"] is None or r["nvd"]["kev_state"] == "unknown" for r in rows)
    report["risk_lookup"] = {"candidate_count": len(ids), "truncated": truncated, "incomplete": incomplete,
                             "sources": sources, "records": rows, "kev_source": "NVD mirror of CISA KEV"}
    state = "not_tested" if not selected else "error" if incomplete else "pass"
    report["checks"].append({"rule_id": "cve_risk_data", "name": "CVSS・EPSS・KEV公開情報",
        "state": state, "evidence": "CVE候補なし・照会なし" if not selected else
        "公開データの一部未取得（未掲載・上限・通信等）" if incomplete else
        "公開データの取得完了（対象サイトのリスク評価ではありません）",
        "reference_url": "https://nvd.nist.gov/developers/vulnerabilities"})
    return report


def risk_lod_parts(report, audit_id):
    lookup = report.get("risk_lookup", {})
    parts = []
    for row in lookup.get("records", []):
        c = row["cve"]
        nvd, epss = row["nvd"], row["epss"]
        base = audit_id + ":risk:" + c
        nvd_part = {"@id": base + ":nvd", "@type": "schema:Observation",
                    "schema:about": {"@id": "https://www.cve.org/CVERecord?id=" + c},
                    "prov:wasDerivedFrom": {"@id": "https://nvd.nist.gov/vuln/detail/" + c},
                    "schema:dateCreated": lookup["sources"]["nvd"]["queried_at"],
                    "ca:lookupState": nvd["state"], "ca:kevState": nvd["kev_state"],
                    "ca:kevSource": "NVD mirror of CISA KEV"}
        if nvd["cvss"]:
            m = nvd["cvss"]
            nvd_part.update({"ca:cvssVersion": m["version"], "ca:cvssBaseScore": m["score"],
                             "ca:cvssSeverity": m["severity"], "ca:cvssSource": m["source"],
                             "ca:cvssSourceType": m["type"]})
        if nvd["kev_date_added"]:
            nvd_part["ca:kevDateAdded"] = nvd["kev_date_added"]
            nvd_part["dct:references"] = {"@id": KEV}
        if nvd["cwes"]:
            nvd_part["ca:relatedWeakness"] = [{"@id": "https://cwe.mitre.org/data/definitions/" + w[4:] + ".html"} for w in nvd["cwes"]]
        epss_part = {"@id": base + ":epss", "@type": "schema:Observation",
                     "schema:about": nvd_part["schema:about"], "prov:wasDerivedFrom": {"@id": EPSS},
                     "schema:dateCreated": lookup["sources"]["epss"]["queried_at"], "ca:lookupState": epss["state"]}
        if epss["state"] == "found":
            epss_part.update({"ca:epssProbability": epss["score"], "ca:epssPercentile": epss["percentile"],
                              "ca:epssDate": epss["date"]})
        parts.extend([nvd_part, epss_part])
    return parts
