from html.parser import HTMLParser
from app.public_lod import RESOURCES, public_response, RISK_DOC, BASE
from app.public_use_cases import render, bindings
from app.public_theme import CSP
from rdflib import Graph


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.ids = set()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.add(a["id"])
        if tag == "a":
            self.links.append(a["href"])
        assert tag not in {"script", "iframe", "form"}


def test_use_cases_links_and_data():
    response = public_response("GET", "/lod/use-cases")
    assert response.status_code == 200
    body = response.body.decode()
    page = Page()
    page.feed(body)
    assert {"improvement", "priority", "trace"} <= page.ids
    for key in ("review", "comparison", "cwe", "epss", "cvss", "defense"):
        assert "/lod/sparql/" + key + ".rq" in page.links
        assert "/lod/sparql/" + key + ".json" in page.links
    for href in page.links:
        if href.startswith("#"):
            assert href[1:] in page.ids
        elif href.startswith(BASE + "/"):
            assert href[len(BASE):] in RESOURCES
        elif href.startswith("/"):
            assert href.split("#")[0] in RESOURCES
    assert "99.215%" in body and "2026-11-26" in body
    assert "6.1" in body and "6.9" in body
    assert "NVDの掲載情報なし" in body
    assert "<strong>7</strong>review → pass" in body
    assert "実際の監査結果は非公開" in body
    assert response.headers["content-security-policy"] == CSP
    assert public_response("POST", "/lod/use-cases") is None
    assert public_response("GET", "/lod/use-cases/unknown") is None


def test_derived_results_not_hardcoded_and_no_query_execution(monkeypatch):
    def never(*args, **kwargs):
        raise AssertionError("Use case must not execute a new query")
    monkeypatch.setattr(Graph, "query", never)
    resources = {p: (mime, data.decode()) for p, (mime, data) in RESOURCES.items()
                 if p.startswith("/lod/sparql/") and p.endswith(".json")}
    import json
    path = "/lod/sparql/comparison.json"
    mime, value = resources[path]
    parsed = json.loads(value)
    parsed["results"]["bindings"] = parsed["results"]["bindings"][:1]
    resources[path] = (mime, json.dumps(parsed))
    assert len(bindings(resources, "comparison")) == 1
    assert "<strong>1</strong>review → pass" in render(resources, RISK_DOC)
