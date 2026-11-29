import json
from html.parser import HTMLParser

from rdflib import Graph
from app.public_lod import DOC, RISK_DOC, RESOURCES, public_response, turtle
from app.public_sparql import QUERIES, PREFIXES, CSP, build_resources


def rows(key):
    data=json.loads(RESOURCES["/lod/sparql/"+key+".json"][1])
    return [{k:v["value"] for k,v in row.items()} for row in data["results"]["bindings"]]


def test_query_results_from_actual_public_graph():
    assert len(rows("review"))==7
    assert len(rows("cwe"))==1 and rows("cwe")[0]["name"]=="HSTS"
    assert rows("cwe")[0]["weakness"].endswith("/319.html")
    assert len(rows("comparison"))==7
    assert all(r["before"]=="review" and r["after"]=="pass" for r in rows("comparison"))
    assert len(rows("epss"))==1
    epss=rows("epss")[0]
    assert epss["probability"]=="0.992150000" and epss["date"]=="2026-11-26"
    assert epss["source"].startswith("https://api.first.org/")
    assert {r["score"] for r in rows("cvss")}=={"6.1","6.9"}
    assert len({r["source"] for r in rows("cvss")})==2
    assert len(rows("defense"))==1
    assert rows("defense")[0]["technique"].endswith("#SoftwareUpdate")
    assert rows("defense")[0]["cve"].endswith("CVE-2020-11022")


def test_downloads_reproducible_with_rdf_graph():
    graph=Graph()
    for document in (DOC,RISK_DOC):
        graph.parse(data=turtle(document),format="turtle")
    for key,_,_,body in QUERIES:
        mime,query=RESOURCES["/lod/sparql/"+key+".rq"]
        assert mime=="application/sparql-query"
        assert query.decode()==PREFIXES+body+"\n"
        computed=json.loads(graph.query(query.decode()).serialize(format="json"))
        mime,content=RESOURCES["/lod/sparql/"+key+".json"]
        assert mime=="application/sparql-results+json"
        assert computed==json.loads(content)
        assert b"view_token" not in content and b"urn:codeaudit:web:" not in content


def test_fixed_resources_no_query_execution_per_request(monkeypatch):
    def never(*args,**kwargs):
        raise AssertionError("HTTP request must not run SPARQL")
    monkeypatch.setattr(Graph,"query",never)
    page=public_response("GET","/lod/sparql")
    assert page.status_code==200 and b"SPARQL LAB" in page.body
    assert page.headers["content-security-policy"]==CSP
    for key,_,_,_ in QUERIES:
        for ext in (".rq",".json"):
            path="/lod/sparql/"+key+ext
            assert public_response("GET",path).status_code==200
            assert public_response("HEAD",path).body==b""
            assert public_response("POST",path) is None
    for path in ("/lod/sparql/","/lod/sparql/unknown.json","/lod/sparql/../api/limits"):
        assert public_response("GET",path) is None
    assert public_response("POST","/lod/sparql") is None
    assert "connect-src 'none'" in CSP and "script-src" not in CSP


def test_queries_are_bounded_and_page_links_resolve():
    class Page(HTMLParser):
        def __init__(self):
            super().__init__();self.ids=set();self.links=[]
        def handle_starttag(self,tag,attrs):
            a=dict(attrs)
            if "id" in a:self.ids.add(a["id"])
            if tag=="a":self.links.append(a["href"])
    page=Page()
    page.feed(RESOURCES["/lod/sparql"][1].decode())
    for link in page.links:
        if link.startswith("#"):assert link[1:] in page.ids
        elif link.startswith("/"):assert link in RESOURCES
    for _,_,_,q in QUERIES:
        assert q.startswith("SELECT ") and q.endswith("LIMIT 100")
        assert not any(word in q.upper().split() for word in ("SERVICE","FROM","LOAD","INSERT","DELETE"))
