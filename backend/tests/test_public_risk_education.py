import json
from collections import Counter
from html.parser import HTMLParser
from app.public_lod import BASE, DOC, RISK_DOC, VOCAB, RESOURCES, public_response
from app.public_risk_education import CVE, EPSS_DATE, EPSS, NVD, OSV, D3, EXTERNAL


def test_risk_graph_has_separate_provenance_and_immutable_header_dataset():
    nodes = {n["@id"]:n for n in RISK_DOC["@graph"]}
    assert len(DOC["@graph"]) == 42
    assert len(nodes) == 12
    assert not set(nodes) & {n["@id"] for n in DOC["@graph"]}
    assert Counter(n["@type"] for n in nodes.values())["ca:PublicRiskSnapshot"] == 4
    snapshots = [n for n in nodes.values() if n["@type"]=="ca:PublicRiskSnapshot"]
    assert all(n["schema:about"]=={"@id":CVE} for n in snapshots)
    assert {n["ca:metricValue"] for n in snapshots if n["ca:riskMetric"]=="CVSS"}=={"6.1","6.9"}
    epss = next(n for n in snapshots if n["ca:riskMetric"]=="EPSS")
    assert epss["ca:metricDate"] == EPSS_DATE
    assert epss["prov:wasDerivedFrom"] == {"@id":EPSS}
    assert epss["ca:metricValue"]=="0.992150000"
    kev = next(n for n in snapshots if n["ca:riskMetric"]=="KEV")
    assert kev["ca:lookupState"]=="not-reported-by-nvd" and "ca:metricValue" not in kev
    assert kev["prov:wasDerivedFrom"]=={"@id":NVD}
    for n in nodes.values():
        assert n["@id"][len(BASE):] in RESOURCES
        if n["@type"]=="ca:LibraryReferenceExample":
            assert n["ca:assertionStatus"]=="synthetic-example"
    assert any(n.get("ca:suggestedTechnique")=={"@id":D3} for n in nodes.values())
    assert any(n.get("prov:wasDerivedFrom")=={"@id":OSV} for n in nodes.values())
    assert "urn:codeaudit:web:" not in json.dumps(RISK_DOC)
    assert "view_token" not in json.dumps(RISK_DOC)
    assert "audit_id" not in json.dumps(RISK_DOC)
    vocab={n["@id"] for n in VOCAB["@graph"]}
    for n in nodes.values():
        for key in n:
            if key.startswith("ca:"):
                assert BASE+"/vocab#"+key[3:] in vocab


class Cards(HTMLParser):
    def __init__(self):
        super().__init__()
        self.cards=[]
        self.ids=set()
        self.links=[]
    def handle_starttag(self,tag,attrs):
        attrs=dict(attrs)
        if "id" in attrs: self.ids.add(attrs["id"])
        if tag=="article": self.cards.append(attrs)
        if tag=="a": self.links.append(attrs["href"])


def test_explorer_and_exact_routes():
    page=Cards()
    page.feed(RESOURCES["/lod/risk/explore"][1].decode())
    assert len(page.cards)==len(RISK_DOC["@graph"])+len(EXTERNAL)
    assert sum(c["data-kind"]=="metric" for c in page.cards)==4
    assert any("CVE-2020-11022" in c["data-search"] for c in page.cards)
    for link in page.links:
        if link.startswith("#"): assert link[1:] in page.ids
        elif link.startswith(BASE+"/"): assert link[len(BASE):] in RESOURCES
        elif link.startswith("/"): assert link in RESOURCES
    assert public_response("GET","/lod/risk/explore").headers["content-security-policy"]==public_response("GET","/lod/explore").headers["content-security-policy"]
    assert public_response("POST","/lod/risk") is None
    assert public_response("GET","/lod/risk/unknown") is None
