import json
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.api import create_app
from app.public_lod import BASE, DATASET, DOC, EXAMPLES, RULES, RESOURCES, public_response
from app.web_audit import evaluate, RULESET_VERSION, RULES as EVALUATOR_RULES


class NoopDispatcher:
    async def submit(self, audit_id):
        raise AssertionError("public request cannot start audits")
    async def close(self):
        pass


def test_synthetic_states_match_evaluator():
    # All fixtures stay in tests, not in the dataset. No actual network request.
    assert RULESET_VERSION == "https-root-1.6", "Review and version the public dataset before changing its evaluator"
    good = [("Strict-Transport-Security","max-age=31536000"),
            ("X-Content-Type-Options","nosniff"),
            ("Content-Security-Policy","default-src 'self'; frame-ancestors 'none'")]
    cases = {"before": (200, [("Set-Cookie","sample=fiction")]),
             "after": (200, good+[("Set-Cookie","sample=fiction; Secure; HttpOnly; SameSite=Lax")]),
             "no-cookie": (200, good), "non-success": (403, [])}
    for key,_,_,states in EXAMPLES:
        status,headers=cases[key]
        evaluated=evaluate(status,headers,None,None)
        actual={c["rule_id"]:c["state"] for c in evaluated["checks"]}
        assert tuple(actual[r[0]] for r in RULES)==states
    for key,_,cwe,_ in RULES:
        assert EVALUATOR_RULES[key][1]==cwe


def test_data_shape_and_no_actual_audit_content():
    nodes={n["@id"]:n for n in DOC["@graph"]}
    assert len(nodes)==42
    assert sum(n["@type"]=="ca:EducationalObservation" for n in nodes.values())==28
    assert all(n["ca:assertionStatus"]=="synthetic-expected" for n in nodes.values()
               if n["@type"]=="ca:EducationalObservation")
    assert DATASET in nodes
    serialized=json.dumps(DOC)
    for word in ("urn:codeaudit:web:", "sample=fiction", "view_token", "secret", "audit_id", "CVE-"):
        assert word not in serialized
    # Every internal resource URI in the dataset is resolvable.
    def walk(x):
        if isinstance(x,dict):
            if "@id" in x and x["@id"].startswith(BASE+"/id/"):
                assert x["@id"][len(BASE):] in RESOURCES
            for v in x.values():
                walk(v)
        elif isinstance(x,list):
            for v in x:
                walk(v)
    walk(DOC)


def test_public_exact_paths_and_private_auth(settings):
    settings.basic_auth_password=SecretStr("test-secret-password")
    client=TestClient(create_app(settings, dispatcher=NoopDispatcher()))
    before=client.app.state.store.usage("testclient")
    for path,(mime,body) in RESOURCES.items():
        r=client.get(path)
        assert r.status_code==200 and r.content==body
        assert r.headers["content-type"].startswith(mime)
        assert r.headers["access-control-allow-origin"]=="*"
        assert "set-cookie" not in r.headers and "www-authenticate" not in r.headers
        assert "test-secret-password" not in r.text
        head=client.head(path)
        assert head.status_code==200 and head.content==b""
        assert int(head.headers["content-length"])==len(body)
    for path in ("/","/api/limits","/api/usage","/api/audits/123","/api/web/config",
                 "/api/web/audits/123/download","/docs","/openapi.json","/assets/x.js",
                 "/lod/unknown","/lod/dataset.jsonld/","/id/rule/unknown","/vocab/unknown"):
        r=client.get(path)
        assert r.status_code==401 and r.headers["cache-control"]=="no-store"
        assert "access-control-allow-origin" not in r.headers
    for path in ("/lod","/lod/dataset.jsonld","/api/audits","/api/web/challenge","/api/web/audits"):
        assert client.post(path,json={}).status_code==401
    assert public_response("GET","/lod/../api/limits") is None
    assert public_response("POST","/lod") is None
    after=client.app.state.store.usage("testclient")
    assert before==after
