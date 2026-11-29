import json
import time
from types import SimpleNamespace

import pytest
from pydantic import SecretStr
from app.web_gemini import candidate_data, review, ai_lod_parts, MODEL


def settings(enabled=True, key="test-key"):
    return SimpleNamespace(web_audit_ai_enabled=enabled, gemini_api_key=SecretStr(key))


def report():
    return {"origin":"https://private.example/SECRET", "html":"SECRET", "html_state":"pass",
            "checks":[{"rule_id":"gemini", "state":"not_tested"},
                      {"rule_id":"hsts", "state":"review", "evidence":"SECRET"},
                      {"rule_id":"cookie_secure", "state":"not_applicable"},
                      {"rule_id":"SECRET", "state":"review"}],
            "risk_lookup":{"records":[{"cve":"CVE-2020-11022",
                "nvd":{"state":"found","cvss":{"score":6.1,"version":"3.1"},"kev_state":"unknown"},
                "epss":{"state":"not_found","score":None}}]},
            "library_lookup":{"packages":[{"advisories":[{"id":"GHSA-2345-6789-cfgh","cves":[]}]}]}}


def test_rank_and_private_projection():
    r = report()
    def request(inputs, key, deadline):
        assert "SECRET" not in json.dumps(inputs) and "private.example" not in json.dumps(inputs)
        assert "test-key" not in json.dumps(inputs)
        return {"ordered_ids":["CVE-2020-11022","hsts","GHSA-2345-6789-cfgh"]}, 300
    review(r, settings(), time.time()+60, request)
    assert r["ai_review"]["state"] == "completed"
    assert r["ai_review"]["model"] == MODEL
    assert [x["rank"] for x in r["ai_review"]["recommendations"]] == [1,2,3]
    assert "ai-recommendation-not-confirmation" in json.dumps(ai_lod_parts(r, "urn:test"))
    assert "SECRET" not in json.dumps(r["ai_review"])


@pytest.mark.parametrize("ids", [["unknown","hsts","CVE-2020-11022"], ["hsts","hsts","CVE-2020-11022"], ["hsts"]])
def test_reject_invented_duplicate_or_incomplete(ids):
    r = report()
    review(r, settings(), time.time()+60, lambda *args: ({"ordered_ids":ids}, 100))
    assert r["ai_review"]["state"] == "error"
    assert not r["ai_review"]["recommendations"]
    assert r["risk_lookup"]["records"]


def test_disabled_missing_key_and_deadline():
    def never(*args):
        pytest.fail("unexpected AI request")
    for config, seconds, state in [(settings(False),60,"disabled"), (settings(key=""),60,"error"), (settings(),1,"error")]:
        r = report()
        review(r, config, time.time()+seconds, never)
        assert r["ai_review"]["state"] == state
    empty = {"checks":[{"rule_id":"gemini","state":"not_tested"}]}
    review(empty, settings(), time.time()+60, never)
    assert empty["ai_review"]["state"] == "not_needed"


def test_response_failure_keeps_observations():
    r = report()
    def fail(*args):
        raise ValueError("SECRET")
    review(r, settings(), time.time()+60, fail)
    assert r["ai_review"]["state"] == "error"
    assert "SECRET" not in json.dumps(r["ai_review"])
    assert r["checks"][1]["state"] == "review"
