import base64
import hashlib
from html.parser import HTMLParser
from collections import Counter

from app.public_lod import DOC, BASE, RESOURCES, public_response
from app.public_explorer import SCRIPT, CSS, CSP


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.cards = []
        self.links = []
        self.ids = set()
        self.inline = {}
        self.tag = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            assert attrs["id"] not in self.ids
            self.ids.add(attrs["id"])
        if tag == "article":
            self.cards.append(attrs)
        if tag == "a":
            self.links.append(attrs)
        if tag in ("script", "style"):
            self.tag = tag
            self.inline[tag] = ""

    def handle_endtag(self, tag):
        if tag == self.tag:
            self.tag = None

    def handle_data(self, data):
        if self.tag:
            self.inline[self.tag] += data


def test_explorer_projects_fixed_graph_and_resolves_links():
    page = Page()
    page.feed(RESOURCES["/lod/explore"][1].decode())
    assert len(DOC["@graph"]) == 42
    assert len(page.cards) == 49
    assert Counter(c["data-kind"] for c in page.cards) == {
        "dataset": 1, "distribution": 2, "rule": 7, "scenario": 4,
        "observation": 28, "cwe": 6, "defense": 1}
    observations = [c for c in page.cards if c["data-kind"] == "observation"]
    assert Counter(c["data-state"] for c in observations) == {
        "review": 7, "pass": 11, "not_applicable": 3, "not_tested": 7}
    assert len([c for c in observations if "CWE-319" in c["data-search"]]) == 4
    for a in page.links:
        href = a["href"]
        if href.startswith("#"):
            assert href[1:] in page.ids
            assert a["data-node"] == href[1:]
        elif href.startswith(BASE+"/"):
            assert href[len(BASE):] in RESOURCES
        else:
            assert href.startswith(("https://","/lod","/vocab"))
    assert page.inline == {"style":CSS,"script":SCRIPT}
    for code in page.inline.values():
        assert "'sha256-"+base64.b64encode(hashlib.sha256(code.encode()).digest()).decode()+"'" in CSP
    assert "connect-src 'none'" in CSP and "'unsafe-inline'" not in CSP


def test_explorer_exact_public_path_and_no_request_input():
    response = public_response("GET","/lod/explore")
    assert response.status_code == 200
    assert response.headers["content-security-policy"] == CSP
    assert b"OPEN LOD EXPLORER" in response.body
    assert public_response("HEAD","/lod/explore").body == b""
    for path in ("/lod/explore/","/lod/explore/private","/lod/explore/../api/limits"):
        assert public_response("GET",path) is None
    assert public_response("POST","/lod/explore") is None
    assert public_response("GET","/lod").headers["content-security-policy"] != CSP
