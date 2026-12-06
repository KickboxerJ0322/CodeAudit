import codecs
import json
import time
import pytest
from fastapi.testclient import TestClient
from rdflib import Graph, RDF
from rdflib.compare import isomorphic

from app.api import create_app
from app.report import report_base
from app.audit_exports import render_export, code_jsonld, web_markdown
from app.web_audit import evaluate, issue_challenge
from test_public_audit import setup

FORMATS=("markdown","json","jsonld","ttl")
def check_formats(report,kind):
    outputs={format:render_export(report,kind,format) for format in FORMATS}
    assert outputs["markdown"][0].startswith("\ufeff# ")
    assert not outputs["json"][0].startswith("\ufeff")
    assert json.loads(outputs["json"][0])==report
    left=Graph().parse(data=outputs["jsonld"][0],format="json-ld")
    right=Graph().parse(data=outputs["ttl"][0],format="turtle")
    assert isomorphic(left,right)
    return outputs

def code_report(row):
    report=report_base(row)
    report.update(status="partial",summary="一部未検査です",warnings=["未検査あり"])
    report["findings"]=[dict(source="trivy",rule_id="CVE-2020-11022",severity="high",
        category="configuration",title="依存関係の確認",file="package.json",start_line=1,end_line=1,
        reason="要確認",impact="影響未確認",remediation="版を確認",evidence="<script>![](https://evil.invalid/image)</script>",
        confidence=None,github_url="",evidence_verified=False)]
    return report

def test_code_rdf_preserves_status_original_data_and_cve(settings,monkeypatch):
    def forbidden(*args,**kwargs):
        raise AssertionError("export must not fetch remote contexts")
    monkeypatch.setattr("urllib.request.urlopen",forbidden)
    row={"id":"a"*32,"repository_url":"https://github.com/example/demo","expires_at":time.time()+3600}
    report=code_report(row)
    report["extra"]={"@context":"https://evil.invalid/context"}
    out=check_formats(report,"code")
    doc=json.loads(out["jsonld"][0])
    assert doc["ca:auditStatus"]=="partial"
    assert doc["ca:sourceReport"]["@value"]==report
    assert "https://www.cve.org/CVERecord?id=CVE-2020-11022" in out["jsonld"][0]
    assert "<script>" not in out["markdown"][0]
    assert "\\!\\[" in out["markdown"][0]

@pytest.mark.parametrize("public",[True,False])
def test_web_exports_include_japanese_guidance_and_partial_state(public):
    report=evaluate(200,[],"TLSv1.3",None)
    report.update(audit_id="b"*32,origin="https://example.com",audited_at="2026-12-06T00:00:00Z",
                  audit_status="partial",audit_kind="public" if public else "web")
    report["zap_review"]={"state":"completed","alerts":[{"plugin_id":"10015","alert_ref":"10015",
        "title":"キャッシュ制御の見直し","description":"公開ページは適切な場合もあります",
        "remediation":"用途に応じた保存期間","risk":0,"risk_label":"情報","count":1,
        "reference":"https://www.zaproxy.org/docs/alerts/10015/"}]}
    out=check_formats(report,"web")
    md=out["markdown"][0]
    for text in ("部分監査","キャッシュ制御の見直し","用途に応じた保存期間","重要度：情報"):
        assert text in md
    assert ("PublicAudit" if public else "WebAudit") in md

def test_all_code_downloads_require_token_and_enforce_expiry(settings,monkeypatch):
    class Noop:
        async def submit(self,_): pass
        async def close(self): pass
    with TestClient(create_app(settings,dispatcher=Noop())) as client:
        ticket=client.post("/api/audits",json={"repository_url":"https://github.com/example/demo"}).json()
        store=client.app.state.store
        report=code_report(store.get(ticket["id"]))
        store.update(ticket["id"],status="partial",report=report)
        endpoint="/api/audits/"+ticket["id"]+"/download"
        headers={"X-CodeAudit-View-Token":ticket["view_token"]}
        for format in FORMATS:
            assert client.get(endpoint,params={"format":format}).status_code==404
            r=client.get(endpoint,params={"format":format},headers=headers)
            assert r.status_code==200
            if format=="markdown":
                assert r.content.startswith(codecs.BOM_UTF8)
            if format=="ttl":
                assert "text/turtle" in r.headers["content-type"]
        monkeypatch.setattr("app.store.time.time",lambda:ticket["expires_at"]+1)
        for format in FORMATS:
            assert client.get(endpoint,params={"format":format},headers=headers).status_code==404

def test_both_web_mode_downloads_support_all_formats_and_remain_private(setup):
    client,db,config,_=setup
    for public in (True,False):
        origin="https://example.com" if public else "https://only.example.org"
        ticket=issue_challenge(origin,config.identity_salt.get_secret_value())[0]
        payload={"url":origin,"authorized":True,
            "scope_version":"public-root-1" if public else "https-root-web-2","ticket":ticket}
        prefix="/api/public" if public else "/api/web"
        result=client.post(prefix+"/audits",json=payload)
        assert result.status_code==202
        row=db.get(result.json()["id"])
        report=evaluate(200,[],"TLSv1.3",None)
        report.update(audit_id=row["id"],origin=origin,audited_at="2026-12-06T00:00:00Z",
            audit_status="partial",audit_kind="public" if public else "web")
        row.update(status="partial",report=report)
        endpoint=prefix+"/audits/"+row["id"]+"/download"
        headers={"X-CodeAudit-View-Token":"token"}
        for format in FORMATS:
            assert client.get(endpoint,params={"format":format}).status_code==404
            response=client.get(endpoint,params={"format":format},headers=headers)
            assert response.status_code==200
            assert "no-store" in response.headers.get("cache-control","no-store")
            if format=="markdown":
                assert response.content.startswith(codecs.BOM_UTF8)
            if format=="ttl":
                Graph().parse(data=response.text,format="turtle")
        row["expires_at"]=0
        for format in FORMATS:
            assert client.get(endpoint,params={"format":format},headers=headers).status_code==404

def test_markdown_escapes_multiline_table_cells_and_active_content():
    report={"origin":"https://example.com","checks":[{"name":"a|b","state":"review",
        "evidence":"line1\n<script>![](https://evil.invalid)</script>"}]}
    text=web_markdown(report)
    assert "a\\|b" in text and "line1 / " in text
    assert "<script>" not in text and "![](" not in text
