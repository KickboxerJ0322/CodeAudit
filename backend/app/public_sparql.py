"""Fixed SPARQL 1.1 SELECT examples against the local public teaching graph.

Queries and graph are authored by CodeAudit. Results are computed once when
the public resources are built, not on HTTP requests. No user-supplied
SPARQL, SERVICE, FROM, updates, remote parsing or private data access.
"""
import base64
import hashlib
import html
import json

from rdflib import Graph

PREFIXES = """PREFIX ca: <https://codeaudit-331230486346.asia-northeast1.run.app/vocab#>
PREFIX schema: <https://schema.org/>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
PREFIX prov: <http://www.w3.org/ns/prov#>
PREFIX xsd: <http://www.w3.org/2001/XMLSchema#>

"""
# Only these reviewed, bounded SELECT queries are executed.
QUERIES = (
    ("review", "要確認のヘッダー検査", "架空教材の要確認観測とルールを取得する。",
     """SELECT ?observation ?rule ?name WHERE {
  ?observation a ca:EducationalObservation ;
    ca:checkState "review" ; ca:rule ?rule .
  ?rule rdfs:label ?name .
}
ORDER BY ?observation
LIMIT 100"""),
    ("cwe", "CWE-319に関連する検査ルール", "ルールから記録された参考弱点分類へのURIを検索する。",
     """SELECT ?rule ?name ?weakness WHERE {
  ?rule a ca:AuditRule ; rdfs:label ?name ;
    ca:relatedWeakness ?weakness .
  FILTER (?weakness = <https://cwe.mitre.org/data/definitions/319.html>)
}
ORDER BY ?rule
LIMIT 100"""),
    ("comparison", "修正前後の期待判定を比較", "同じルールを介して架空の修正前後の判定を結合する。",
     """SELECT ?rule ?name ?before ?after WHERE {
  ?later a ca:EducationalScenario ; ca:comparisonBaseline ?earlier .
  ?previous a ca:EducationalObservation ;
    ca:scenario ?earlier ; ca:rule ?rule ; ca:checkState ?before .
  ?current a ca:EducationalObservation ;
    ca:scenario ?later ; ca:rule ?rule ; ca:checkState ?after .
  ?rule rdfs:label ?name .
}
ORDER BY ?rule
LIMIT 100"""),
    ("epss", "EPSSが50%以上の公開記録", "固定スナップショットの十進文字列を数値に変換して絞り込む。現時点の値ではない。",
     """SELECT ?cve ?probability ?date ?source WHERE {
  ?snapshot a ca:PublicRiskSnapshot ;
    ca:riskMetric "EPSS" ; schema:about ?cve ;
    ca:metricValue ?probability ; ca:metricDate ?date ;
    prov:wasDerivedFrom ?source .
  FILTER (xsd:decimal(?probability) >= 0.5)
}
ORDER BY DESC(xsd:decimal(?probability)) ?cve
LIMIT 100"""),
    ("cvss", "CVSSの評価元別比較", "同じCVEに対する評価元・版・基本値を区別し、平均化しない。",
     """SELECT ?cve ?version ?score ?source WHERE {
  ?snapshot a ca:PublicRiskSnapshot ;
    ca:riskMetric "CVSS" ; schema:about ?cve ;
    ca:metricVersion ?version ; ca:metricValue ?score ;
    prov:wasDerivedFrom ?source .
}
ORDER BY ?cve ?source
LIMIT 100"""),
    ("defense", "CVE候補とD3FENDの対策提案", "アドバイザリを介してCodeAudit独自の参考対策を検索する。防御効果の証明ではない。",
     """SELECT ?cve ?advisory ?recommendation ?technique WHERE {
  ?recommendation a ca:CountermeasureExample ;
    prov:wasDerivedFrom ?advisory ;
    ca:suggestedTechnique ?technique .
  ?advisory a ca:PublicAdvisoryReference ; ca:cveAlias ?cve .
}
ORDER BY ?cve ?technique
LIMIT 100"""),
)

CSS = """
:root{color-scheme:dark;background:#0d1119;color:#e5eef9;font-family:system-ui,sans-serif}
body{max-width:1100px;margin:auto;padding:24px;line-height:1.6}a{color:#91c8ed;overflow-wrap:anywhere}
nav{display:flex;flex-wrap:wrap;gap:16px}h1,h2{line-height:1.3}h1{font-size:clamp(1.45rem,3vw,2.15rem)}
section{background:#141c28;border:1px solid #30445e;border-radius:10px;padding:18px;margin:16px 0}
section:target{border-color:#8bcfff}pre{background:#0d141e;padding:12px;border-radius:6px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere}
.table-wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:.9rem}th,td{text-align:left;padding:9px;border-bottom:1px solid #30445e;vertical-align:top;overflow-wrap:anywhere}
td{min-width:95px}th{color:#a7c5e4}summary{cursor:pointer}.muted{color:#b1c2d6}
@media(max-width:500px){body{padding:12px}section{padding:12px}}
""".strip()
STYLE_HASH = base64.b64encode(hashlib.sha256(CSS.encode("utf-8")).digest()).decode("ascii")
CSP = ("default-src 'none'; style-src 'sha256-" + STYLE_HASH +
       "'; connect-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")

def esc(value):
    return html.escape(str(value), quote=True)


def build_resources(header_turtle, risk_turtle):
    """Load only the two trusted, in-memory Turtle strings supplied by public_lod."""
    graph = Graph()
    for data in (header_turtle, risk_turtle):
        graph.parse(data=data, format="turtle")
    resources = {}
    sections = []
    links = []
    for key, title, description, body in QUERIES:
        query = PREFIXES + body + "\n"
        # Only constant queries; external IRIs are terms, not fetch targets.
        result = graph.query(query, use_store_provided=False)
        if result.type != "SELECT":
            raise ValueError("Unexpected public query form")
        encoded = result.serialize(format="json")
        if isinstance(encoded, bytes):
            encoded = encoded.decode("utf-8")
        parsed = json.loads(encoded)
        columns = parsed["head"]["vars"]
        rows = parsed["results"]["bindings"]
        if len(rows) > 100 or len(encoded.encode("utf-8")) > 256 * 1024:
            raise ValueError("Public query result exceeds bound")
        path = "/lod/sparql/" + key
        resources[path + ".rq"] = ("application/sparql-query", query)
        resources[path + ".json"] = ("application/sparql-results+json", encoded)
        links.append(f'<li><a href="#{key}">{esc(title)}</a></li>')
        head = "".join(f'<th scope="col">{esc(c)}</th>' for c in columns)
        cells = "".join("<tr>"+"".join(
            "<td>"+esc(row.get(c,{}).get("value","未記録"))+"</td>" for c in columns
        )+"</tr>" for row in rows)
        sections.append(f'<section id="{key}"><h2>{esc(title)}</h2><p>{esc(description)}</p>'
                        f'<p>{len(rows)} 件（最大100件）</p><nav>'
                        f'<a href="{path}.rq">SPARQLクエリ (.rq)</a>'
                        f'<a href="{path}.json">SPARQL Results JSON</a></nav>'
                        f'<details><summary>クエリを表示</summary><pre>{esc(query)}</pre></details>'
                        f'<div class="table-wrap"><table><thead><tr>{head}</tr></thead>'
                        f'<tbody>{cells}</tbody></table></div></section>')
    page = """<!doctype html><html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CodeAudit | SPARQL LAB</title><style>"""+CSS+"""</style></head><body>
<nav><a href="/lod">Web安全設定教材</a><a href="/lod/risk">脆弱性連携教材</a>
<a href="/lod/explore">LOD探索</a><a href="/lod/risk/explore">脆弱性LOD探索</a></nav>
<p class="muted">CodeAudit / PUBLIC EDUCATIONAL DATA · SPARQL 1.1</p>
<h1>SPARQL LAB</h1>
<p>公開教材の2つのRDFグラフを結合し、RDFLibで実際に実行した6種類のSELECTクエリと結果を公開します。</p>
<p class="muted">結果は起動時に固定データから計算し、読み取り専用で配信します。任意のSPARQL入力、外部サービスへの問い合わせ、監査DBの検索はできません。
架空の教材と出典付き公開指標を区別しています。EPSSは記録された日付時点の値であり、現在の評価ではありません。</p>
<p>再現するには <a href="/lod/v1/dataset.ttl">ヘッダー教材 Turtle</a> と
<a href="/lod/risk/v1/dataset.ttl">脆弱性教材 Turtle</a> を同じデフォルトグラフへ読み込み、.rqファイルを実行してください。
外部参照URIの取得は不要です。</p>
<p>クエリ構文：<a href="https://www.w3.org/TR/sparql11-query/" rel="noreferrer">W3C SPARQL 1.1</a></p>
<ol>"""+ "".join(links)+"""</ol><main>"""+ "".join(sections)+"""</main>
<footer><p>独自教材：CC BY 4.0 · CodeAudit contributors。第三者情報は元の利用条件に従います。</p></footer></body></html>"""
    resources["/lod/sparql"] = ("text/html", page)
    return resources
