import json
from app.web_defense import attach_defense, defense_lod_parts, NAMESPACE
from app.web_audit import as_jsonld


def test_local_crosswalk_and_graph():
    report = {"audit_id": "test", "origin": "https://example.com", "audited_at": "2026-11-29",
              "scope": "fixture", "findings": [],
              "checks": [{"rule_id": "csp", "state": "review", "name": "CSP", "evidence": "fixed"},
                         {"rule_id": "certificate", "state": "review", "name": "Certificate", "evidence": "fixed"},
                         {"rule_id": "hsts", "state": "pass", "name": "HSTS", "evidence": "fixed"}],
              "library_lookup": {"packages": [{"package": "jquery", "version": "3.7.1", "purl": "pkg:npm/jquery@3.7.1",
                 "state": "match", "queried_at": "2026-11-29",
                 "advisories": [{"id": "GHSA-2345-6789-cfgh", "cves": ["CVE-2020-11022", "CVE-2020-11022"]}]}]}}
    attach_defense(report)
    rows = {x["technique_id"]: x for x in report["defense_lookup"]["recommendations"]}
    assert set(rows) == {"D3-ACH", "D3-ACA", "D3-SWI", "D3-SU"}
    assert rows["D3-ACH"]["evidence_refs"] == [{"kind": "check", "id": "csp"}]
    assert rows["D3-SU"]["evidence_count"] == 2
    assert rows["D3-SU"]["technique_uri"] == NAMESPACE + "SoftwareUpdate"
    doc = as_jsonld(report)
    parts = {x["@id"]: x for x in doc["schema:hasPart"]}
    recommendation = parts["urn:codeaudit:web:test:defense:D3-ACH"]
    assert recommendation["prov:wasDerivedFrom"][0]["@id"] in parts
    assert recommendation["ca:assertionStatus"] == "codeaudit-editorial-recommendation-not-verified"


def test_no_invented_defense_for_pass_or_unavailable():
    report = {"checks": [{"rule_id": "csp", "state": "pass"}, {"rule_id": "cookie_secure", "state": "not_tested"}]}
    attach_defense(report)
    assert report["defense_lookup"]["recommendations"] == []
    assert defense_lod_parts({}, "urn:test") == []


def test_unknown_and_bounded_references():
    report = {"checks": [{"rule_id": "unknown", "state": "review"}],
              "library_lookup": {"packages": [{"advisories": [{"id": "SECRET", "cves": ["SECRET"] + [f"CVE-2020-{1000+i}" for i in range(40)]}]}]}}
    attach_defense(report)
    rows = {x["technique_id"]: x for x in report["defense_lookup"]["recommendations"]}
    assert rows["D3-SU"]["evidence_count"] == 40
    assert rows["D3-SU"]["evidence_truncated"]
    assert len(rows["D3-SU"]["evidence_refs"]) == 30
    assert "SECRET" not in json.dumps(rows)
