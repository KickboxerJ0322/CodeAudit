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
from app.public_theme import start as page_start, footer as page_footer, CSP as PUBLIC_CSP
from app.public_use_cases import render as render_use_cases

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
HTML = page_start("OPEN LOD DATASET", "/lod") + """<main><div class="hero">
<p class="eyebrow">SECURITY KNOWLEDGE AS LINKED OPEN DATA</p>
<h1>OPEN LOD DATASET</h1>
<p>CodeAuditの限定Web監査から生まれた教材を、再利用可能なLinked Open Dataとして公開します。
検査ルール、弱点分類、公開脆弱性情報、防御技術の関係を、データの出典と限界を確認しながら学べます。</p></div>
<p class="notice">認証不要の教材専用ページです。通常の監査結果や個人情報は含みません。
架空の期待判定は実サイトの安全性を証明しません。</p>
<div class="stats"><div><strong>2</strong>公開データセット</div><div><strong>54</strong>教材RDFリソース</div><div><strong>6</strong>SPARQL実行例</div></div>
<h2>教材・データを選ぶ</h2>
<div class="cards">
<section class="tile"><p class="eyebrow">01 / HEADER EDUCATION</p><h3>Web安全設定教材</h3>
<p>4種類の架空HTTP応答、7検査項目、28期待観測。修正前後や対象外・未検査を比較できます。</p>
<div class="actions"><a href="#comparison">判定比較</a><a href="/lod/explore">データ探索</a><a href="/lod/v1/dataset.jsonld">JSON-LD</a><a href="/lod/v1/dataset.ttl">Turtle</a></div>
<p><a href="/id/dataset/header-education-v1">DCATメタデータ</a></p></section>
<section class="tile"><p class="eyebrow">02 / VULNERABILITY EDUCATION</p><h3>公開脆弱性連携教材</h3>
<p>架空のライブラリ参照と出典付きOSV・CVE・CVSS・EPSS・KEV情報、独自のD3FEND提案を区別します。</p>
<div class="actions"><a href="/lod/risk">教材を見る</a><a href="/lod/risk/explore">データ探索</a><a href="/lod/risk/v1/dataset.jsonld">JSON-LD</a><a href="/lod/risk/v1/dataset.ttl">Turtle</a></div>
<p><a href="/id/dataset/risk-education-v1">DCATメタデータ</a></p></section>
<section class="tile"><p class="eyebrow">03 / REUSE</p><h3>SPARQL LAB</h3>
<p>2つのRDFを結合した固定SELECT例6種類。クエリ原文と結果を取得して外部ツールで再現できます。</p>
<div class="actions"><a href="/lod/sparql">問い合わせ例</a><a href="/vocab">公開語彙</a></div></section>
<section class="tile"><p class="eyebrow">04 / USE CASES</p><h3>LOD USE CASES</h3><p>設定改善、対策の優先順位、根拠の追跡を3つの事例で学びます。</p><div class="actions"><a href="/lod/use-cases">活用事例を読む</a></div></section></div>
<section class="panel" id="comparison"><h2>Web安全設定教材 — 判定比較</h2>
<p class="muted">教材版1.0 / 検査ルール版 https-root-1.6。CWEは参考分類、D3FENDは独自提案です。</p>
<div class="table-wrap" tabindex="0" role="region" aria-label="教材別の判定比較"><table><thead><tr><th scope="col">検査ルール</th>"""+ "".join(
    f'<th scope="col"><a href="/id/example/header-v1-{key}">{html.escape(label)}</a></th>'
    for key,label,*_ in EXAMPLES)+"""</tr></thead><tbody>"""+ "".join(
    f'<tr><th scope="row"><a href="/id/rule/header-v1-{rule[0]}">{html.escape(rule[1])}</a></th>'+ "".join(
        f'<td class="state-{example[3][i]}"><a href="/id/observation/header-v1-{example[0]}-{rule[0]}">{STATES[example[3][i]]}</a></td>'
        for example in EXAMPLES)+"</tr>" for i,rule in enumerate(RULES)
)+"""</tbody></table></div></section>
<section class="panel"><h2>再利用とライセンス</h2><p>独自教材・対応表・公開語彙はCC BY 4.0。CodeAudit contributors、データセットURI、ライセンス、変更した場合はその旨を表示してください。
第三者の参照データには各提供元の条件が適用されます。</p>
<p><a href="/">通常のCodeAudit監査画面（Basic認証が必要）</a></p></section></main>"""+page_footer()+"</body></html>"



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
    resources['/lod/use-cases'] = ('text/html', render_use_cases(resources, RISK_DOC))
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
        "Content-Security-Policy": SPARQL_CSP if path == "/lod/sparql" else EXPLORER_CSP if path in {"/lod/explore", "/lod/risk/explore"} else PUBLIC_CSP if mime == "text/html" else "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    })
