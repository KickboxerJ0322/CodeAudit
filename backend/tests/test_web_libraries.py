import json
import pytest
from app.web_libraries import identify, project_response, enrich
from app.web_html import analyze_html
from app.web_audit import inspect, VERIFY_PATH, as_jsonld

@pytest.mark.parametrize("url, expected", [
    ("https://code.jquery.com/jquery-3.7.1.min.js", ("jquery", "3.7.1")),
    ("https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js", ("jquery", "3.7.1")),
    ("https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js", ("bootstrap", "5.3.3")),
    ("https://unpkg.com/axios@1.7.9/dist/axios.min.js", ("axios", "1.7.9")),
    ("https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js", ("jquery", "3.7.1")),
    ("https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.29.4/moment.min.js", ("moment", "2.29.4")),
    ("https://code.jquery.com.evil.example/jquery-3.7.1.min.js", None),
    ("https://code.jquery.com:443/jquery-3.7.1.min.js", None),
    ("https://code.jquery.com/jquery-3.7.1.min.js?secret=1", None),
    ("https://cdn.jsdelivr.net/npm/jquery@latest/dist/jquery.min.js", None),
    ("https://example.com/jquery-3.7.1.min.js", None),
    ("https://cdn.jsdelivr.net/npm/jquery@3.7.1/other.js", None),
])
def test_identify(url, expected):
    assert identify(url) == expected

def test_caps_and_no_raw_urls():
    body = "".join(f'<script src="https://code.jquery.com/jquery-3.7.{i}.min.js"></script>' for i in range(5))
    result = analyze_html(body.encode(), "example.com")
    assert len(result["library_candidates"]) == 3 and result["library_candidates_truncated"]
    assert "code.jquery.com" not in json.dumps(result)

def test_response_projection():
    raw = {"vulns": [{"id": "GHSA-abcd-efgh-ijkl"}, {"id": "CVE-2020-11022", "aliases": ["CVE-2020-11023"], "details": "SECRET"},
                     {"id": "CVE-2020-11024", "withdrawn": "2020-01-01"}], "next_page_token": "ignored"}
    rows, partial = project_response(raw)
    assert partial
    assert rows == [{"id":"CVE-2020-11022", "cves":["CVE-2020-11022","CVE-2020-11023"]}]
    assert project_response({}) == ([], False)
    with pytest.raises(ValueError):
        project_response({"error":"failure"})

def test_only_two_target_requests_then_package_query():
    paths, queries = [], []
    def fetcher(origin, path, verification=False):
        paths.append(path)
        if verification:
            return b"proof"
        html = analyze_html(b'<script src="https://code.jquery.com/jquery-3.7.1.min.js"></script>', "example.com")
        return 200, [], "TLSv1.3", None, html
    def query(package, version):
        queries.append((package, version))
        return {"vulns": [{"id":"GHSA-2345-6789-cfgh", "aliases":["CVE-2020-11022"], "details":"SECRET"}]}
    report = inspect("https://example.com", "proof", fetcher=fetcher, pause=lambda _:None, query=query, risk_query=lambda source, ids: {"vulnerabilities": [], "totalResults": 0} if source == "nvd" else {"status":"OK", "data":[], "total":0})
    assert paths == [VERIFY_PATH, "/"]
    assert queries == [("jquery", "3.7.1")]
    assert report["library_lookup"]["packages"][0]["state"] == "match"
    report.update(audit_id="test", origin="https://example.com", audited_at="2026-11-29")
    out = json.dumps(as_jsonld(report))
    assert "pkg:npm/jquery@3.7.1" in out and "CVE-2020-11022" in out
    assert "unverified-cdn-reference" in out and "SECRET" not in out

def test_failed_query_is_incomplete():
    r = {"checks":[{"rule_id":"cve"}], "library_candidates":[{"package":"jquery","version":"3.7.1"}]}
    def fail(*args):
        raise OSError("private error")
    enrich(r, query=fail)
    assert r["library_lookup"]["incomplete"]
    assert r["checks"][0]["state"] == "error"
    assert "private error" not in json.dumps(r)
