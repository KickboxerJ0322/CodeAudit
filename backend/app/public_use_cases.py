"""Read-only learning guide derived from the existing public RDF query results.

No private reports, HTTP requests, input parameters, or additional query execution.
"""
import html
import json
from decimal import Decimal

from app.public_theme import start, footer

STATE = {"review": "要確認", "pass": "指定条件確認済み",
         "not_applicable": "対象外", "not_tested": "未検査", "error": "失敗"}


def esc(value):
    return html.escape(str(value), quote=True)


def bindings(resources, name):
    mime, value = resources["/lod/sparql/" + name + ".json"]
    if mime != "application/sparql-results+json":
        raise ValueError("Unexpected public query result")
    return [{key: term["value"] for key, term in row.items()}
            for row in json.loads(value)["results"]["bindings"]]


def link(uri, label=None):
    # Only fixed public RDF/SELECT results and constant local routes are passed.
    if not uri.startswith(("https://", "http://", "/lod/", "/id/")):
        raise ValueError("Unexpected teaching link")
    return f'<a href="{esc(uri)}" rel="noreferrer">{esc(label if label is not None else uri)}</a>'


def query_links(key):
    return ('<div class="actions">' + link("/lod/sparql#" + key, "SPARQLの結果を確認") +
            link("/lod/sparql/" + key + ".rq", "クエリ原文 (.rq)") +
            link("/lod/sparql/" + key + ".json", "結果 JSON") + "</div>")


def table(title, headers, rows):
    return (f'<div class="table-wrap" tabindex="0" role="region" aria-label="{esc(title)}"><table><thead><tr>'
            + "".join(f'<th scope="col">{esc(h)}</th>' for h in headers)
            + "</tr></thead><tbody>" + "".join("<tr>" + "".join("<td>"+cell+"</td>" for cell in row)
                                               + "</tr>" for row in rows)
            + "</tbody></table></div>")


def render(resources, risk_document):
    reviews = bindings(resources, "review")
    comparison = bindings(resources, "comparison")
    cwes = bindings(resources, "cwe")
    epss = bindings(resources, "epss")
    cvss = bindings(resources, "cvss")
    defense = bindings(resources, "defense")
    improved = sum(r["before"] == "review" and r["after"] == "pass" for r in comparison)
    before = sum(r["before"] == "review" for r in comparison)
    after = sum(r["after"] == "review" for r in comparison)
    comparison_table = table("修正前後の期待判定", ("ルール", "修正前", "修正後"), [
        (link(row["rule"], row["name"]),
         '<span class="state-'+esc(row["before"])+'">'+esc(STATE[row["before"]])+"</span>",
         '<span class="state-'+esc(row["after"])+'">'+esc(STATE[row["after"]])+"</span>")
        for row in comparison])
    epss_table = table("EPSSの固定記録", ("CVE", "予測確率", "データ日付", "出典"), [
        (link(r["cve"], r["cve"].split("=")[-1]),
         esc(format(Decimal(r["probability"])*100, "f").rstrip("0").rstrip(".")+"%"),
         esc(r["date"]), link(r["source"], "FIRST EPSS"))
        for r in epss])
    cvss_table = table("評価元別のCVSS", ("CVE", "CVSS版", "基本値", "出典"), [
        (link(r["cve"], r["cve"].split("=")[-1]), esc(r["version"]), esc(r["score"]),
         link(r["source"], "NIST NVD" if r["source"].startswith("https://nvd.nist.gov/") else "OSV掲載情報"))
        for r in cvss])
    kev = [n for n in risk_document["@graph"] if n.get("ca:riskMetric") == "KEV"]
    kev_text = "".join("<p>"+link(n["@id"], n["rdfs:label"])+ " — "+esc(n["dct:description"])+"</p>" for n in kev)
    cwe_table = table("参考弱点分類からルールへ", ("弱点分類", "検査ルール"), [
        (link(r["weakness"], "CWE-"+r["weakness"].split("/")[-1].split(".")[0]), link(r["rule"], r["name"]))
        for r in cwes])
    defense_table = table("CVEと独自の対策提案", ("CVE", "アドバイザリ", "対策提案", "技術URI"), [
        (link(r["cve"], r["cve"].split("=")[-1]), link(r["advisory"], "公開情報の参照"),
         link(r["recommendation"], "更新の検討"), link(r["technique"], "Software Update"))
        for r in defense])
    return start("LOD USE CASES", "/lod/use-cases") + """<main><div class="hero">
<p class="eyebrow">FROM OBSERVATION TO EXPLANATION</p><h1>LOD USE CASES</h1>
<p>異なるセキュリティ情報をURIで結ぶと、何が分かるのか。公開教材で3つの活用方法を体験できます。</p></div>
<p class="notice">公開教材の固定データと既存SPARQLの実行結果だけを使用しています。実サイトの監査・現在の脆弱性評価・対策効果の証明ではありません。</p>
<div class="actions"><a href="#improvement">01 設定の改善</a><a href="#priority">02 優先順位の検討</a><a href="#trace">03 根拠と対策の追跡</a></div>
<section class="query-panel" id="improvement"><p class="eyebrow">CASE 01 / COMPARE</p>
<h2>設定を変更したとき、どの検査結果が変化するか</h2>
<p>課題：指摘一覧だけでは修正前後の対応関係が分かりにくい。同じ検査ルールURIで2つの教材観測を結合します。</p>
<div class="stats"><div><strong>"""+str(before)+"""</strong>修正前の要確認</div><div><strong>"""+str(after)+"""</strong>修正後の要確認</div><div><strong>"""+str(improved)+"""</strong>review → pass</div></div>
<p>要確認の観測を検索すると """+str(len(reviews))+""" 件。次に同じルールで比較した結果が以下です。</p>
"""+comparison_table+query_links("review")+query_links("comparison")+"""
<p>活用：再検査の比較表や改善記録を作成する際、項目名の表記ではなくURIで照合できます。passは限定された設定条件の確認であって、サイト全体の安全性の保証ではありません。</p>
</section>
<section class="query-panel" id="priority"><p class="eyebrow">CASE 02 / PRIORITIZE</p>
<h2>深刻度だけでなく、悪用予測も確認する</h2>
<p>課題：CVSSだけでは対策の優先順位を決めきれない。同じCVEを識別子として、評価元別のCVSSと日付付きEPSSを確認します。</p>
<h3>評価元別のCVSS</h3>"""+cvss_table+query_links("cvss")+"""
<h3>EPSS 50%以上の記録</h3>"""+epss_table+query_links("epss")+"""
<h3>KEV情報の限界</h3>"""+kev_text+"""
<p>活用：複数の指標を手掛かりに、実際の導入版、露出、資産の重要性、修正可否を調べる順番を検討します。CVSSとEPSSは別の尺度なので平均化しません。EPSSは記録日から30日間の悪用観測予測であり、特定サイトの被害確率ではありません。上記は固定教材の値です。</p>
</section>
<section class="query-panel" id="trace"><p class="eyebrow">CASE 03 / TRACE</p>
<h2>検査・公開情報から、根拠や対策の候補へたどる</h2>
<p>課題：検査ツールの指摘がどの分類・対策と関連するかを別々に調べる必要がある。教材の記録済み関係をたどります。</p>
<h3>CWEから検査ルールを探す</h3>"""+cwe_table+query_links("cwe")+"""
<h3>CVEからCodeAuditの独自対策提案を探す</h3>"""+defense_table+query_links("defense")+"""
<p>活用：参照先のURIや来歴を保ったまま、別の教材・資料に再利用できます。CWEは参考分類であり、D3FENDとの関連はCodeAudit独自の提案です。CWEとCVEの間に記録されていない関係は推定しません。</p>
</section>
<section class="panel"><h2>外部ツールでも再現する</h2>
<ol><li>2つの版固定Turtleを同じデフォルトグラフへ読み込む。</li><li>各事例の .rq をSPARQL 1.1対応ツールで実行する。</li><li>公開結果JSONと照合し、出典・時点・主張の種類を確認する。</li></ol>
<div class="actions"><a href="/lod/v1/dataset.ttl">設定教材 Turtle</a><a href="/lod/risk/v1/dataset.ttl">脆弱性教材 Turtle</a><a href="/lod/sparql">SPARQL LAB</a><a href="/lod/explore">設定データ探索</a><a href="/lod/risk/explore">脆弱性データ探索</a></div>
<p class="muted">任意クエリの受付や外部RDFの自動取得はありません。実際の監査結果は非公開です。</p></section></main>"""+footer()+"</body></html>"
