import json
from datetime import datetime, timezone
from test_public_audit import setup
from app.store import web_usage_status
from app.web_zap import project
from app.web_audit import as_jsonld

def sample(ref, risk="2", **extra):
    return {"pluginid":ref.split("-")[0],"alertRef":ref,"riskcode":risk,"confidence":"2",
        "instances":[{"evidence":"PRIVATE_SENTINEL"}],"cweid":"693",**extra}

def test_csp_subtypes_keep_separate_details_and_no_remote_text():
    items=project({"site":[{"alerts":[sample("10055-5"),sample("10055-6"),sample("10015","0"),
        sample("10055-5",name="PRIVATE_SENTINEL")]}]})
    assert len(items)==3
    assert [a["count"] for a in items if a["alert_ref"]=="10055-5"]==[2]
    assert "インラインスクリプト" in items[0]["title"]
    assert "nonce" in items[0]["remediation"]
    assert next(a for a in items if a["alert_ref"]=="10015")["risk_label"]=="情報"
    assert "PRIVATE_SENTINEL" not in json.dumps(items)

def test_unknown_rule_and_invalid_reference_do_not_invent_specific_details():
    rows=project({"site":[{"alerts":[sample("12345-2",name="UNTRUSTED NAME"),
        sample("10055-5",alertRef="https://evil.example/")]}]})
    assert "未登録" in rows[0]["description"]
    assert rows[1]["alert_ref"]=="10055"
    assert all(a["reference"].startswith("https://www.zaproxy.org/docs/alerts/") for a in rows)
    assert "UNTRUSTED NAME" not in json.dumps(rows)

def test_detailed_jsonld_preserves_subtype_and_guidance():
    alerts=project({"site":[{"alerts":[sample("10055-5"),sample("10055-6")]}]})
    report={"audit_id":"a"*32,"origin":"https://example.com","audited_at":"2026-12-06T00:00:00Z",
        "scope":"test","findings":[],"zap_review":{"alerts":alerts}}
    parts=as_jsonld(report)["schema:hasPart"]
    assert len({p["@id"] for p in parts})==2
    assert all(p["schema:description"] and p["schema:text"] and p["ca:riskLabel"] for p in parts)

def test_shared_usage_and_jst_reset(settings):
    s=settings.model_copy(update={"daily_limit":3,"temporary_daily_limit":3,"concurrency":1})
    now=datetime(2026,12,6,14,59,59,tzinfo=timezone.utc).timestamp()
    control={"day":"2026-12-06","global_count":7,"active":{"a":now+10,"expired":now-1}}
    r=web_usage_status(s,control,2,now)
    assert (r["global_used"],r["global_remaining"],r["host_used"],r["host_remaining"])==(7,3,2,1)
    assert r["active_audits"]==1 and r["shared_between_modes"]
    assert web_usage_status(s,control,None,now)["host_remaining"] is None
    assert web_usage_status(s,control,0,now+2)["global_used"]==0
    assert web_usage_status(s,{"day":"2026-12-06","global_count":12},4,now)["global_remaining"]==0

def test_both_usage_endpoints_share_one_store_and_validate_target(setup):
    client,db,config,_=setup
    calls=[]
    def usage(origin=None):
        calls.append(origin)
        return {"global_used":7,"host_used":2 if origin else None,"shared_between_modes":True}
    db.web_usage=usage
    for mode in ("public","web"):
        r=client.get("/api/"+mode+"/usage")
        assert r.status_code==200 and r.json()["global_used"]==7
    assert client.get("/api/public/usage",params={"url":"https://example.com/"}).json()["target"]=="https://example.com"
    assert client.get("/api/web/usage",params={"url":"https://only.example.org"}).json()["host_used"]==2
    before=len(calls)
    assert client.get("/api/public/usage",params={"url":"https://127.0.0.1/"}).status_code==400
    assert client.get("/api/web/usage",params={"url":"https://unapproved.example.com"}).status_code==400
    assert len(calls)==before

def test_fixed_name_fallback_preserves_subtypes_when_report_omits_reference():
    rows=project({"site":[{"alerts":[
        sample("10055",name="CSP: script-src unsafe-inline"),
        sample("10055",name="CSP: style-src unsafe-inline")]}]})
    assert {r["alert_ref"] for r in rows}=={"10055-5","10055-6"}
    assert all(r["alert_ref_source"]=="fixed_name_mapping" for r in rows)
