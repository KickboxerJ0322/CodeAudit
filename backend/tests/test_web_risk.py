import json
import pytest
from app.web_risk import enrich_risk, risk_lod_parts, parse_nvd, parse_epss

C = "CVE-2020-11022"

def report(ids=None):
    return {"checks": [], "library_lookup": {"packages": [{"advisories": [{"cves": ids or [C]}]}]}}

def nvd():
    return {"totalResults": 1, "vulnerabilities": [{"cve": {"id": C,
        "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary",
        "cvssData": {"version": "3.1", "baseScore": 6.1, "baseSeverity": "MEDIUM"}}]},
        "cisaExploitAdd": "2025-01-01",
        "weaknesses": [{"description": [{"value": "CWE-79"}, {"value": "NVD-CWE-noinfo"}]}],
        "descriptions": [{"value": "SECRET"}]}}]}

def epss():
    return {"status":"OK", "total":1, "data":[{"cve":C,"epss":"0.0123","percentile":"0.75","date":"2026-11-29"}]}

def test_metadata_and_export():
    r = report()
    calls = []
    def query(source, ids):
        calls.append((source, ids))
        return nvd() if source == "nvd" else epss()
    enrich_risk(r, query)
    assert calls == [("nvd", [C]), ("epss", [C])]
    data = r["risk_lookup"]["records"][0]
    assert data["nvd"]["kev_state"] == "listed"
    assert data["nvd"]["cvss"]["score"] == 6.1
    assert data["nvd"]["cwes"] == ["CWE-79"]
    assert data["epss"]["score"] == 0.0123
    assert not r["risk_lookup"]["incomplete"]
    exported = json.dumps(risk_lod_parts(r, "urn:test"))
    assert "ca:epssProbability" in exported and "ca:kevDateAdded" in exported
    assert "SECRET" not in json.dumps(r) + exported

def test_missing_and_error_not_zero():
    r = report()
    def query(source, ids):
        if source == "nvd":
            raise OSError("SECRET")
        return {"status":"OK","total":0,"data":[]}
    enrich_risk(r, query)
    row = r["risk_lookup"]["records"][0]
    assert row["nvd"]["kev_state"] == "unknown"
    assert row["nvd"]["cvss"] is None and row["epss"]["score"] is None
    assert r["risk_lookup"]["incomplete"] and "SECRET" not in json.dumps(r)

def test_kev_absence_and_invalid_response():
    raw = nvd()
    del raw["vulnerabilities"][0]["cve"]["cisaExploitAdd"]
    assert parse_nvd(raw, [C])[C]["kev_state"] == "not_reported_by_nvd"
    raw["totalResults"] = 2
    with pytest.raises(ValueError):
        parse_nvd(raw, [C])
    raw = epss()
    raw["data"][0]["epss"] = "NaN"
    with pytest.raises(ValueError):
        parse_epss(raw, [C])

def test_empty_and_cap():
    def never(*args):
        pytest.fail("unexpected API call")
    empty = {"checks": []}
    enrich_risk(empty, never)
    assert empty["checks"][0]["state"] == "not_tested"
    r = report([f"CVE-2020-{1000+i}" for i in range(12)])
    calls = []
    def query(source, ids):
        calls.append(ids)
        return {"vulnerabilities":[], "totalResults":0} if source == "nvd" else {"status":"OK","data":[],"total":0}
    enrich_risk(r, query)
    assert len(calls) == 2 and all(len(x) == 10 for x in calls)
    assert r["risk_lookup"]["truncated"]
