import json
import time
import pytest
from test_public_audit import setup
from app.web_audit import issue_challenge, read_challenge, MAX_CHALLENGE_AGE, WebAuditError, inspect
from app.web_html import analyze_html
from app.web_zap import passive, snapshot
from app.web_risk import enrich_risk

def test_ninety_day_signature_expiry():
    assert MAX_CHALLENGE_AGE == 90*86400
    ticket, body, expiry = issue_challenge("https://example.com","secret",now=1000)
    assert read_challenge(ticket,"https://example.com","secret",now=expiry-1)==body
    with pytest.raises(WebAuditError):
        read_challenge(ticket,"https://example.com","secret",now=expiry)
    with pytest.raises(WebAuditError):
        read_challenge(ticket,"https://different.example.com","secret",now=1001)

def test_restore_does_not_extend_expiry_or_contact_target(setup):
    client, db, config, dispatched = setup
    issued = client.post("/api/web/challenge",json={"url":"https://only.example.org"}).json()
    assert 89*86400 < issued["expires_at"]-time.time() <= 90*86400
    request = {"url":issued["origin"],"ticket":issued["ticket"],"authorized":True}
    restored = client.post("/api/web/challenge/restore",json=request)
    assert restored.status_code == 200
    assert restored.json()==issued
    assert not dispatched and not db.calls
    assert client.post("/api/web/challenge/restore",json=request|{"ticket":"tampered"}).status_code==400

def test_manual_candidates_bound_and_not_accepted_by_public(setup):
    client, db, config, dispatched = setup
    issued = client.post("/api/web/challenge",json={"url":"https://only.example.org"}).json()
    data = {"url":issued["origin"],"ticket":issued["ticket"],"authorized":True,
            "scope_version":"https-root-web-2","libraries":[{"package":"jquery","version":"3.4.1"}],
            "cves":["CVE-2020-11022"]}
    response=client.post("/api/web/audits",json=data)
    assert response.status_code==202
    row=db.get(response.json()["id"])
    assert row["manual_libraries"]==data["libraries"] and row["manual_cves"]==data["cves"]
    assert client.post("/api/web/audits",json=data|{"cves":["not-a-cve"]}).status_code==400
    assert client.post("/api/web/audits",json=data|{"libraries":[{"package":"arbitrary","version":"x"}]}).status_code==422
    assert client.post("/api/public/audits",json=data|{"scope_version":"public-root-1"}).status_code==400

def test_zap_status_no_secret_in_output():
    html=analyze_html(b"<html/>","example.com")
    html["_zap_body"]="<html/>"
    response=(200,[("Set-Cookie","secretSession=secretValue; Secure; HttpOnly")],"TLSv1.3",None,html)
    cleaned=json.dumps(snapshot(response))
    assert "secretSession" not in cleaned and "secretValue" not in cleaned
    report={"http_status":200,"html_state":"pass","checks":[{"rule_id":"zap"}]}
    passive(report,response,executor=lambda _:[])
    assert report["zap_review"]["state"]=="completed" and report["checks"][0]["state"]=="pass"
    def broken(_):
        raise OSError("PRIVATE_SENTINEL")
    passive(report,response,executor=broken)
    assert report["checks"][0]["state"]=="error"
    assert "PRIVATE_SENTINEL" not in json.dumps(report)

def test_response_body_is_not_retained_in_report():
    html=analyze_html(b"<html/>","example.com")
    html["_zap_body"]="<html>SECRET</html>"
    def fetcher(origin,path,verification=False):
        return b"expected" if verification else (200,[],"TLSv1.3",None,html)
    result=inspect("https://example.com","expected",fetcher=fetcher,pause=lambda _:None,
                   zap_runner=lambda report,response:None)
    assert "_zap_body" not in html and "SECRET" not in json.dumps(result)

def test_manual_and_detected_libraries_are_deduplicated():
    html=analyze_html(b'<script src="https://code.jquery.com/jquery-3.4.1.min.js"></script>',"example.com")
    def fetcher(origin,path,verification=False):
        return b"expected" if verification else (200,[],"TLSv1.3",None,html)
    queried=[]
    def query(package,version):
        queried.append((package,version))
        return {"vulns":[]}
    result=inspect("https://example.com","expected",fetcher=fetcher,pause=lambda _:None,
        libraries=[{"package":"jquery","version":"3.4.1"}],query=query)
    assert queried==[("jquery","3.4.1")]
    assert result["library_lookup"]["packages"][0]["evidence"]=="manual_unverified"
