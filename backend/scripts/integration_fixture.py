"""CI-only: run real WebAudit projection with synthetic, injected inputs.

No actual network requests, Gemini calls, database or site data.
"""
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

from pydantic import SecretStr
from app.web_audit import inspect, as_jsonld, VERIFY_PATH
from app.web_html import analyze_html
from app.web_gemini import candidate_data, review

CVE = "CVE-2020-11022"
GHSA = "GHSA-2345-6789-cfgh"
ORIGIN = "https://example.com"
paths = []
calls = []


def fetcher(origin, path, verification=False):
    assert origin == ORIGIN
    paths.append(path)
    if verification:
        return b"proof"
    html = analyze_html(b'<script src="https://code.jquery.com/jquery-3.4.1.min.js"></script><img src="http://external.example/PRIVATE">', "example.com")
    return 200, [("Set-Cookie","session=PRIVATE; Path=/")], "TLSv1.3", None, html


def osv(package, version):
    calls.append(("osv",package,version))
    return {"vulns":[{"id":GHSA,"aliases":[CVE],"details":"PRIVATE"}]}


def risk(source, ids):
    calls.append((source,tuple(ids)))
    if source == "nvd":
        return {"totalResults":1,"vulnerabilities":[{"cve":{"id":CVE,
            "metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary",
                "cvssData":{"version":"3.1","baseScore":6.1,"baseSeverity":"MEDIUM"}}]},
            "weaknesses":[{"description":[{"value":"CWE-79"}]}]}}]}
    return {"status":"OK","total":1,"data":[{"cve":CVE,"epss":"0.0123","percentile":"0.75","date":"2026-11-29"}]}


report = inspect(ORIGIN,"proof",fetcher=fetcher,pause=lambda _:None,query=osv,risk_query=risk)
assert paths == [VERIFY_PATH,"/"]
assert calls == [("osv","jquery","3.4.1"),("nvd",(CVE,)),("epss",(CVE,))]
settings = SimpleNamespace(web_audit_ai_enabled=True,gemini_api_key=SecretStr("test-key"))
choices,_ = candidate_data(report)
review(report,settings,time.time()+60,requester=lambda inputs,key,deadline: ({"ordered_ids":list(choices)[:5]},123))
assert report["ai_review"]["state"] == "completed"
report.update(audit_id="a"*32,origin=ORIGIN,audited_at="2026-11-29T01:00:00Z",audit_status="completed")
assert report["risk_lookup"]["records"][0]["epss"]["score"] == 0.0123
document=as_jsonld(report)
raw=json.dumps(report,ensure_ascii=False)
ld=json.dumps(document,ensure_ascii=False)
assert "PRIVATE" not in raw+ld and "test-key" not in raw+ld
assert "CountermeasureRecommendation" in ld and "ai-recommendation-not-confirmation" in ld
out=Path(sys.argv[1])
out.mkdir(parents=True,exist_ok=True)
(out/"web-integration.json").write_text(raw,encoding="utf-8")
(out/"web-integration.jsonld").write_text(ld,encoding="utf-8")
print("Synthetic WebAudit integration fixture generated; no external calls")
