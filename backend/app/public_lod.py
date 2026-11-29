"""Closed, synthetic educational RDF dataset. No audit store or user input.

The version-1 observations are independently checked against the WebAudit
header evaluator using synthetic fixtures in CI. No real site was scanned.
This module never reads environment variables, logs, reports or databases.
"""
import html
import json
from fastapi.responses import Response
from app.public_explorer import render as render_explorer, CSP as EXPLORER_CSP
from app import public_risk_education as risk_education
from app.public_sparql import build_resources as sparql_resources, CSP as SPARQL_CSP

BASE = "https://codeaudit-331230486346.asia-northeast1.run.app"
NS = BASE + "/vocab#"
LICENSE = "https://creativecommons.org/licenses/by/4.0/"
D3 = "http://d3fend.mitre.org/ontologies/d3fend.owl#ApplicationConfigurationHardening"
CONTEXT = {"schema": "https://schema.org/", "dct": "http://purl.org/dc/terms/",
           "dcat": "http://www.w3.org/ns/dcat#", "prov": "http://www.w3.org/ns/prov#",
           "rdfs": "http://www.w3.org/2000/01/rdf-schema#", "rdf": "http://www.w3.org/1999/02/22-rdf-syntax-ns#",
           "owl": "http://www.w3.org/2002/07/owl#", "ca": NS}
VERSION = "1.0"
RULESET = "https-root-1.6"
DATASET = BASE + "/id/dataset/header-education-v1"
# Original Japanese explanations; CWE numbers follow the CodeAudit v1.6
# reference classification, not an official CWE-to-D3FEND mapping.
RULES = (
    ("hsts", "HSTS", 319, "正のmax-ageを持つHSTSヘッダーを確認する。"),
    ("nosniff", "MIME型保護", 16, "nosniffの指定を確認する。"),
    ("csp", "Content Security Policy", 16, "空でない強制CSPヘッダーを確認する。内容の安全性は評価しない。"),
    ("frame", "フレーム埋め込み制御", 1021, "frame-ancestorsまたは対応するX-Frame-Optionsの指定を確認する。"),
    ("cookie_secure", "Cookie Secure", 614, "応答CookieのSecure属性を確認する。"),
    ("cookie_httponly", "Cookie HttpOnly", 1004, "応答CookieのHttpOnly属性を確認する。"),
    ("cookie_samesite", "Cookie SameSite", 1275, "応答CookieのSameSite属性の存在を確認する。"),
)
# Deliberately constructed expected states, not anonymized real observations.
EXAMPLES = (
    ("before", "修正前の教材", "架空の成功応答。対象ヘッダーとCookie保護属性が不足する例。", ("review",)*7),
    ("after", "修正後の教材", "架空の成功応答。7項目の指定条件を満たす例。", ("pass",)*7),
    ("no-cookie", "Cookieなしの教材", "架空の成功応答。Cookieは発行されない。", ("pass",)*4+("not_applicable",)*3),
    ("non-success", "非成功応答の教材", "架空のHTTP 403応答。ヘッダー判定を実施しない例。", ("not_tested",)*7),
)
STATES = {"review": "要確認", "pass": "指定条件確認済み", "not_applicable": "対象外", "not_tested": "未検査"}
TERMS = {
    "EducationalScenario": ("class", "架空の検査教材"),
    "AuditRule": ("class", "検査ルール"),
    "EducationalObservation": ("class", "教材における限定検査の観測"),
    "assertionStatus": ("property", "主張の種類。synthetic-expectedは架空教材の期待判定を示す。"),
    "rulesetVersion": ("property", "教材で参照する検査ルールの版。"),
    "relatedWeakness": ("property", "CodeAuditの参考弱点分類。脆弱性を確定しない。"),
    "suggestedTechnique": ("property", "CodeAudit独自の参考防御技術。公式の直接対応や効果保証ではない。"),
    "mappingMethod": ("property", "関連付けの作成方法。"),
    "scenario": ("property", "観測が属する架空教材。"),
    "rule": ("property", "観測に使用する検査ルール。"),
    "checkState": ("property", "限定された検査項目の判定。"),
    "comparisonBaseline": ("property", "修正前後を比較する際の架空の基準教材。"),
}
def ref(uri):
    return {"@id": uri}


def build():
    nodes = []
    def add(uri, kind, **fields):
        nodes.append({"@id": uri, "@type": kind, **fields})
    def rule_uri(key):
        return BASE + "/id/rule/header-v1-" + key
    def example_uri(key):
        return BASE + "/id/example/header-v1-" + key
    def observation_uri(example, key):
        return BASE + "/id/observation/header-v1-" + example + "-" + key
    distributions = [BASE + "/id/distribution/header-education-v1-" + ext for ext in ("jsonld", "ttl")]
    add(DATASET, "dcat:Dataset", **{
        "dct:title": "CodeAudit 公開Web安全設定教材LOD",
        "dct:description": "架空HTTP応答4種類と限定ヘッダー検査7項目の期待判定。実サイトの監査結果ではない。",
        "dct:creator": "CodeAudit contributors", "dct:license": ref(LICENSE),
        "dct:language": "ja", "owl:versionInfo": VERSION, "ca:rulesetVersion": RULESET,
        "ca:assertionStatus": "synthetic-expected",
        "dcat:landingPage": ref(BASE + "/lod"),
        "dcat:distribution": [ref(uri) for uri in distributions],
        "schema:hasPart": [ref(rule_uri(k)) for k,*_ in RULES] + [ref(example_uri(k)) for k,*_ in EXAMPLES]})
    for ext, mime, uri in zip(("jsonld","ttl"), ("application/ld+json","text/turtle"), distributions):
        add(uri, "dcat:Distribution", **{"dct:title": mime, "dct:license": ref(LICENSE),
            "dcat:downloadURL": ref(BASE+"/lod/v1/dataset."+ext),
            "dcat:mediaType": ref("https://www.iana.org/assignments/media-types/"+mime)})
    for key, name, cwe, description in RULES:
        add(rule_uri(key), "ca:AuditRule", **{"rdfs:label": name, "dct:description": description,
            "ca:rulesetVersion": RULESET, "ca:relatedWeakness": ref(f"https://cwe.mitre.org/data/definitions/{cwe}.html"),
            "ca:suggestedTechnique": ref(D3), "ca:mappingMethod": "CodeAudit editorial crosswalk; not an official MITRE mapping",
            "dct:references": ref("https://d3fend.mitre.org/technique/d3f:ApplicationConfigurationHardening/")})
    for example, label, description, states in EXAMPLES:
        extra = {"ca:comparisonBaseline": ref(example_uri("before"))} if example == "after" else {}
        add(example_uri(example), "ca:EducationalScenario", **{"rdfs:label": label, "dct:description": description,
            "ca:assertionStatus": "synthetic-expected",
            "schema:hasPart": [ref(observation_uri(example,k)) for k,*_ in RULES], **extra})
        for (key,name,_,_), state in zip(RULES, states):
            add(observation_uri(example,key), "ca:EducationalObservation", **{
                "rdfs:label": label+" / "+name, "ca:scenario": ref(example_uri(example)),
                "ca:rule": ref(rule_uri(key)), "ca:checkState": state,
                "ca:assertionStatus": "synthetic-expected", "ca:rulesetVersion": RULESET,
                "prov:wasDerivedFrom": ref(example_uri(example))})
    return {"@context": CONTEXT, "@graph": nodes}


def vocabulary():
    return {"@context": CONTEXT, "@graph": [
        {"@id": BASE+"/vocab", "@type": "owl:Ontology", "rdfs:label": "CodeAudit public educational vocabulary",
         "dct:description": "公開教材で使用する語彙の第1.1版。非公開監査用語彙全体の定義ではない。",
         "owl:versionInfo": "1.1", "dct:license": ref(LICENSE)},
        *[{"@id": NS+key, "@type": "rdfs:Class" if kind=="class" else "rdf:Property",
           "rdfs:label": key, "rdfs:comment": description, "rdfs:isDefinedBy": ref(BASE+"/vocab")}
          for key,(kind,description) in {**TERMS, **risk_education.TERMS}.items()]]}


def jsonld(document):
    return json.dumps(document, ensure_ascii=False, indent=2) + "\n"


def turtle(document):
    # Only fixed, locally authored graph nodes. All values are literal strings
    # or explicit absolute URI references. No generic RDF ingestion.
    lines = [f"@prefix {k}: <{v}> ." for k,v in CONTEXT.items()]
    lines.append("")
    for node in document["@graph"]:
        subject = "<"+node["@id"]+">"
        for key, value in node.items():
            if key == "@id":
                continue
            for item in value if isinstance(value,list) else [value]:
                if key == "@type":
                    predicate, term = "a", item
                else:
                    predicate = key
                    term = "<"+item["@id"]+">" if isinstance(item,dict) else json.dumps(item,ensure_ascii=False)
                lines.append(f"{subject} {predicate} {term} .")
    return "\n".join(lines)+"\n"


DOC = build()
RISK_DOC = risk_education.build(BASE, CONTEXT, LICENSE)
VOCAB = vocabulary()
HTML = """<!doctype html><html lang="ja"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CodeAudit 公開LOD教材</title>
<h1>CodeAudit 公開Web安全設定教材LOD</h1>
<p>架空のHTTP応答4種類・7検査項目・28観測。実サイトへの検査は行っていません。
通常の監査結果や個人情報は含みません。指定条件確認済みは安全性の保証ではありません。</p>
<p>データセット版1.0 / 検査ルール版 https-root-1.6</p>
<p><a href="/lod/v1/dataset.jsonld">JSON-LD</a> |
<a href="/lod/v1/dataset.ttl">Turtle (.ttl)</a> |
<a href="/id/dataset/header-education-v1">DCATメタデータ</a> |
<a href="/vocab">語彙（JSON-LD）</a></p>
<p>ライセンス：<a href="https://creativecommons.org/licenses/by/4.0/">CC BY 4.0</a>。
CodeAudit contributors に帰属表示してください。独自の教材・対応表のみが対象で、
参照先の第三者データにはそれぞれの条件が適用されます。</p>
<p>CWEは参考分類、D3FENDは独自の対策提案。CVEの存在や実際の防御効果は推定しません。</p>
<p><a href="/lod/explore">OPEN LOD EXPLORER — 公開データを検索・探索</a></p>
<p><a href="/lod/risk">公開脆弱性連携教材 — OSV・CVE・CVSS・EPSS・KEV・D3FEND</a></p>
<p><a href="/lod/sparql">SPARQL LAB — RDF問い合わせの実行例</a></p>
<h2>教材別の判定</h2>
<table><thead><tr><th>検査ルール</th>"""+"".join(
    f'<th><a href="/id/example/header-v1-{key}">{html.escape(label)}</a></th>'
    for key,label,*_ in EXAMPLES)+"""</tr></thead><tbody>"""+ "".join(
    f'<tr><th><a href="/id/rule/header-v1-{rule[0]}">{html.escape(rule[1])}</a></th>'+ "".join(
        f'<td><a href="/id/observation/header-v1-{example[0]}-{rule[0]}">{STATES[example[3][i]]}</a></td>'
        for example in EXAMPLES)+"</tr>" for i,rule in enumerate(RULES)
)+"""</tbody></table><p><a href="/">CodeAudit（監査機能は認証が必要）</a></p></html>"""


# Exact, immutable path -> static bytes. No wildcard/prefix auth exemption.
# These responses are returned directly by middleware; no private route is
# dispatched as a result of a public path.
def _resources():
    resources = {"/lod": ("text/html", HTML),
                 "/lod/explore": ("text/html", render_explorer(DOC, BASE, STATES)),
                 "/lod/risk": ("text/html", risk_education.HTML),
                 "/lod/risk/explore": ("text/html", render_explorer(RISK_DOC, BASE, STATES, risk_education.EXTERNAL)),
                 "/lod/risk/v1/dataset.jsonld": ("application/ld+json", jsonld(RISK_DOC)),
                 "/lod/risk/v1/dataset.ttl": ("text/turtle", turtle(RISK_DOC)),
                 "/lod/dataset.jsonld": ("application/ld+json", jsonld(DOC)),
                 "/lod/dataset.ttl": ("text/turtle", turtle(DOC)),
                 "/lod/v1/dataset.jsonld": ("application/ld+json", jsonld(DOC)),
                 "/lod/v1/dataset.ttl": ("text/turtle", turtle(DOC)),
                 "/vocab": ("application/ld+json", jsonld(VOCAB))}
    for node in DOC["@graph"] + RISK_DOC["@graph"]:
        path = node["@id"][len(BASE):]
        resources[path] = ("application/ld+json", jsonld({"@context": CONTEXT, **node}))
    resources.update(sparql_resources(turtle(DOC), turtle(RISK_DOC)))
    return {path: (mime, value.encode("utf-8")) for path,(mime,value) in resources.items()}


RESOURCES = _resources()


def public_response(method, path):
    if method not in {"GET", "HEAD"} or path not in RESOURCES:
        return None
    mime, body = RESOURCES[path]
    return Response(body if method == "GET" else b"", media_type=mime, headers={
        "Content-Length": str(len(body)), "Cache-Control": "public, max-age=300",
        "Access-Control-Allow-Origin": "*", "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
        "Content-Security-Policy": SPARQL_CSP if path == "/lod/sparql" else EXPLORER_CSP if path in {"/lod/explore", "/lod/risk/explore"} else "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    })
