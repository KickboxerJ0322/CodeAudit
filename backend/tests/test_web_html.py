import json
from app.web_html import analyze_html, checks, read_html, MAX_HTML_BYTES
from app.web_audit import inspect, VERIFY_PATH, as_jsonld

def test_offline_counts_only():
    body = b"""<html><script src="https://external.example/SECRET"></script>
    <script src="https://own.example/self.js"></script>
    <img src="http://external.example/SECRET">
    <form action="http://external.example/SECRET"><input value="SECRET"></form>
    <!-- <img src="http://ignored.example"> --></html>"""
    summary = analyze_html(body, "own.example")
    assert summary["state"] == "pass"
    assert summary["http_resources"] == summary["http_forms"] == summary["no_integrity"] == 1
    assert summary["external_scripts"] == 1
    assert all(c["state"] == "review" for c in checks(summary))
    assert "SECRET" not in json.dumps(summary) and "external.example" not in json.dumps(summary)

def test_no_external_is_not_applicable():
    s = analyze_html(b"<script src='/app.js'></script>", "own.example")
    assert [c["state"] for c in checks(s)] == ["pass", "pass", "not_applicable"]

class Response:
    status = 200
    def __init__(self, headers, body):
        self.headers, self.body, self.reads = headers, body, []
    def getheader(self, key, default=None):
        return self.headers.get(key, default)
    def read(self, length):
        self.reads.append(length)
        return self.body[:length]

def test_body_bounds_and_skip():
    for headers in [{"Content-Type": "application/json"}, {"Content-Type":"text/html", "Content-Encoding":"gzip"}, {"Content-Type":"text/html", "Content-Length":str(MAX_HTML_BYTES+1)}]:
        r = Response(headers, b"secret")
        assert read_html(r, "own.example")["state"] != "pass"
        assert r.reads == []
    r = Response({"Content-Type":"text/html"}, b"x"*(MAX_HTML_BYTES+1))
    assert read_html(r, "own.example")["state"] == "not_tested"
    assert r.reads == [MAX_HTML_BYTES+1]
    r = Response({"Content-Type":"text/html", "Content-Length":"100"}, b"x")
    assert read_html(r, "own.example")["state"] == "error"

def test_two_requests_and_export():
    paths = []
    def fetcher(origin, path, verification=False):
        paths.append(path)
        if verification:
            return b"proof"
        return 200, [], "TLSv1.3", None, analyze_html(b'<img src="http://external.example/SECRET">', "own.example")
    report = inspect("https://own.example", "proof", fetcher=fetcher, pause=lambda _: None)
    assert paths == [VERIFY_PATH, "/"]
    report.update(audit_id="test", origin="https://own.example", audited_at="2026-11-29")
    exported = json.dumps(as_jsonld(report))
    assert "Mixed_content" in exported and "html_http_resources" in exported
    assert "SECRET" not in exported and "external.example" not in exported
