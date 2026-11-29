import pytest

rdflib = pytest.importorskip("rdflib")
from rdflib.compare import isomorphic
from app.public_lod import BASE, DOC, RISK_DOC, VOCAB, jsonld, turtle


def test_public_rdf_equivalence():
    for document in (DOC,RISK_DOC,VOCAB):
        a=rdflib.Graph().parse(data=jsonld(document),format="json-ld")
        b=rdflib.Graph().parse(data=turtle(document),format="turtle")
        assert len(a)>0 and isomorphic(a,b)
    g=rdflib.Graph().parse(data=jsonld(DOC),format="json-ld")
    ns=rdflib.Namespace(BASE+"/vocab#")
    assert len(set(g.subjects(rdflib.RDF.type,ns.EducationalObservation)))==28
    assert len(set(g.subjects(rdflib.RDF.type,ns.AuditRule)))==7
    assert len(set(g.subjects(rdflib.RDF.type,ns.EducationalScenario)))==4
    assert len(set(g.subjects(ns.checkState,rdflib.Literal("review"))))==7
