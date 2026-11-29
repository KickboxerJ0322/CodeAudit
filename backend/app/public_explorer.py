"""Static, browser-only exploration of the fixed public teaching graph.

No request data, private audit data, remote contexts, or network requests.
All relationships are projected from the existing public JSON-LD document.
"""
import base64
import hashlib
import html
import re
from collections import defaultdict

CSS = """
:root{color-scheme:dark;font-family:system-ui,sans-serif;background:#0d1119;color:#e5eef9}
body{max-width:1100px;margin:auto;padding:24px;line-height:1.6}
h1,h2,h3{line-height:1.3}h1{font-size:clamp(1.45rem,3vw,2.15rem)}
a{color:#91c8ed;overflow-wrap:anywhere}a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid #91c8ed;outline-offset:3px}
nav{display:flex;flex-wrap:wrap;gap:18px}p{overflow-wrap:anywhere}.muted{color:#b1c2d6}
.filters,.node{border:1px solid #30445e;border-radius:10px;background:#141c28;padding:16px;margin:14px 0}
.filters{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
label{display:block;font-size:.9rem}input,select,button{box-sizing:border-box;width:100%;padding:9px;border:1px solid #526780;border-radius:6px;background:#172335;color:#f1f6ff;font:inherit}
button{cursor:pointer}button:hover{background:#243951}.node h3{margin:0}.node:target{border-color:#8bcfff;box-shadow:0 0 0 2px #8bcfff}
.node[hidden]{display:none}.tag{font-size:.85rem;color:#a7c5e4}.state-review{color:#ffcf9c}.state-pass{color:#a1e2ce}
.node ul{padding-left:22px}.node li{margin:.3em 0}.node code{font-size:.85rem;overflow-wrap:anywhere}
details{margin:10px 0}summary{cursor:pointer}.relations{display:grid;grid-template-columns:repeat(auto-fit,minmax(235px,1fr));gap:16px}
.stats{display:flex;flex-wrap:wrap;gap:20px}.stats strong{display:block;font-size:1.5rem}
@media(max-width:500px){body{padding:12px}.node,.filters{padding:12px}}
""".strip()

SCRIPT = """
(() => {
  'use strict';
  const cards = Array.from(document.querySelectorAll('[data-kind]'));
  const query = document.getElementById('query');
  const kind = document.getElementById('kind');
  const state = document.getElementById('state');
  const scenario = document.getElementById('scenario');
  const count = document.getElementById('count');
  const empty = document.getElementById('empty');
  const normalize = s => s.normalize('NFKC').toLocaleLowerCase('ja').trim();
  function apply() {
    const words = normalize(query.value).split(/\\s+/).filter(Boolean);
    let visible = 0;
    for (const card of cards) {
      const d = card.dataset;
      const match = (!kind.value || d.kind === kind.value) &&
        (!state.value || d.state === state.value) &&
        (!scenario.value || d.scenario === scenario.value) &&
        words.every(word => normalize(d.search).includes(word));
      card.hidden = !match;
      if (match) visible++;
    }
    count.textContent = visible + ' / ' + cards.length + ' 件';
    empty.hidden = visible !== 0;
  }
  function clear() {
    query.value = ''; kind.value = ''; state.value = ''; scenario.value = '';
    apply();
  }
  query.addEventListener('input', apply);
  for (const control of [kind, state, scenario]) control.addEventListener('change', apply);
  document.getElementById('reset').addEventListener('click', clear);
  document.getElementById('review-preset').addEventListener('click', () => {
    clear(); kind.value = 'observation'; state.value = 'review'; apply();
  });
  document.addEventListener('click', event => {
    const link = event.target.closest('a[data-node]');
    if (!link) return;
    const target = document.getElementById(link.dataset.node);
    if (target && target.hidden) clear();
  });
  window.addEventListener('hashchange', () => {
    const target = document.getElementById(location.hash.slice(1));
    if (target && target.hidden) clear();
  });
  apply();
})();
""".strip()

def _hash(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii") + "'"

CSP = ("default-src 'none'; script-src " + _hash(SCRIPT) + "; style-src " + _hash(CSS)
       + "; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; connect-src 'none'")

KINDS = {"dcat:Dataset": ("dataset", "データセット"), "dcat:Distribution": ("distribution", "配布形式"),
         "ca:AuditRule": ("rule", "検査ルール"), "ca:EducationalScenario": ("scenario", "教材"),
         "ca:EducationalObservation": ("observation", "観測")}
RELATIONS = {"schema:hasPart": "構成要素", "dcat:distribution": "配布形式",
             "ca:scenario": "教材", "ca:rule": "検査ルール",
             "ca:relatedWeakness": "参考弱点分類", "ca:suggestedTechnique": "独自の参考対策",
             "ca:comparisonBaseline": "比較基準", "prov:wasDerivedFrom": "由来",
             "dct:references": "参考資料", "dct:license": "ライセンス",
             "dcat:landingPage": "公開ページ", "dcat:downloadURL": "ダウンロード",
             "dcat:mediaType": "メディア型"}
def esc(value):
    return html.escape(str(value), quote=True)

def render(document, base, states, external=None):
    graph = document["@graph"]
    nodes = {n["@id"]: n for n in graph}
    # External resources are only the fixed CWE and D3FEND references in the graph.
    for node in graph:
        for predicate in ("ca:relatedWeakness", "ca:suggestedTechnique"):
            uri = node.get(predicate, {}).get("@id")
            if not uri or uri in nodes:
                continue
            cwe = re.fullmatch(r"https://cwe\.mitre\.org/data/definitions/(\d+)\.html", uri)
            if cwe:
                nodes[uri] = {"@id": uri, "@type": "external:CWE", "rdfs:label": "CWE-" + cwe[1],
                              "dct:description": "CodeAuditのルールから参照される弱点分類。"}
            elif uri == "http://d3fend.mitre.org/ontologies/d3fend.owl#ApplicationConfigurationHardening":
                nodes[uri] = {"@id": uri, "@type": "external:D3FEND", "rdfs:label": "D3-ACH / Application Configuration Hardening",
                              "dct:description": "設定の強化。CodeAudit独自の参考提案であり、公式の直接対応ではない。"}
    external = external or {}
    for uri,(key,kind,label,official) in external.items():
        nodes[uri] = {"@id": uri, "@type": "external:"+key, "rdfs:label": label,
                      "dct:description": "公開情報への参照。外部データ全体は取り込まない。"}
    ids = {uri: "node-" + str(i+1) for i,uri in enumerate(nodes)}
    labels = {uri: n.get("rdfs:label", n.get("dct:title", uri)) for uri,n in nodes.items()}
    kinds = {**KINDS, "external:CWE": ("cwe","CWE"), "external:D3FEND": ("defense","D3FEND")}
    kinds.update({"ca:LibraryReferenceExample": ("library","ライブラリ参照例"),
                  "ca:PublicAdvisoryReference": ("advisory_record","アドバイザリ参照"),
                  "ca:PublicRiskSnapshot": ("metric","公開指標"),
                  "ca:CountermeasureExample": ("recommendation","対策提案")})
    kinds.update({"external:"+key: (key,kind) for key,kind,_,_ in external.values()})
    relations_map = {**RELATIONS, "ca:packageIdentifier":"PURL", "ca:advisoryCandidate":"照合候補",
                     "ca:fixedForAdvisory":"当該アドバイザリの修正版", "ca:cveAlias":"CVE別名", "schema:about":"対象"}
    incoming = defaultdict(list)
    outgoing = defaultdict(list)
    for uri,node in nodes.items():
        for key,label in relations_map.items():
            value = node.get(key, [])
            for item in value if isinstance(value,list) else [value]:
                if isinstance(item,dict) and "@id" in item:
                    dest = item["@id"]
                    outgoing[uri].append((label,dest))
                    if dest in nodes:
                        incoming[dest].append((label,uri))
    def link(uri):
        label = labels.get(uri,uri)
        if uri in ids:
            return f'<a data-node="{ids[uri]}" href="#{ids[uri]}">{esc(label)}</a>'
        # All links are from fixed RDF; never synthesize links from search inputs.
        if uri.startswith("https://"):
            return f'<a href="{esc(uri)}" rel="noreferrer">{esc(label)}</a>'
        return esc(label)
    def relations(rows, direction):
        if not rows:
            return '<p class="muted">記録なし</p>'
        return '<ul>'+''.join(f'<li>{esc(direction)} {esc(label)}：{link(uri)}</li>' for label,uri in rows)+'</ul>'
    scenario_options = "".join(f'<option value="{esc(uri)}">{esc(labels[uri])}</option>'
                               for uri,n in nodes.items() if n["@type"]=="ca:EducationalScenario")
    used_types = {n["@type"] for n in nodes.values()}
    kind_options = "".join(f'<option value="{key}">{label}</option>' for type_,(key,label) in kinds.items() if type_ in used_types)
    state_options = "".join(f'<option value="{key}">{esc(label)}</option>' for key,label in states.items())
    cards = []
    for uri,node in nodes.items():
        kind,kind_label = kinds[node["@type"]]
        label = labels[uri]
        description = node.get("dct:description","")
        state = node.get("ca:checkState","")
        scenario = node.get("ca:scenario",{}).get("@id","")
        rule = node.get("ca:rule",{}).get("@id","")
        # Include exact one-hop recorded relationships in keyword search. For
        # observations include their rule's reference classifications too.
        search_refs = [v for _,v in outgoing[uri]+incoming[uri]]
        if rule in nodes:
            search_refs.extend(v for _,v in outgoing[rule])
        search = " ".join([label,description,uri,kind_label,state,states.get(state,"")]
                          + [labels.get(v,v)+" "+v for v in search_refs])
        official = ("https://d3fend.mitre.org/technique/d3f:ApplicationConfigurationHardening/"
                    if kind=="defense" else uri)
        if uri in external:
            official = external[uri][3]
        source_link = f'<a href="{esc(official)}" rel="noreferrer">{"公式参照ページ" if uri in external or kind in ("cwe","defense") else "個別JSON-LD"}</a>'
        badge = f'<p class="state-{esc(state)}">期待判定：{esc(states.get(state,state))}</p>' if state else ""
        cards.append(f'<article class="node" id="{ids[uri]}" data-kind="{kind}" data-state="{esc(state)}" '
                     f'data-scenario="{esc(scenario)}" data-search="{esc(search)}">'
                     f'<div class="tag">{esc(kind_label)}</div><h3>{esc(label)}</h3>'
                     f'<p>{esc(description)}</p>{badge}<p>{source_link}</p>'
                     f'<details><summary>URIと記録済みの関係（{len(outgoing[uri])+len(incoming[uri])}件）</summary>'
                     f'<p><code>{esc(uri)}</code></p><div class="relations"><section><h4>このリソースから</h4>'
                     f'{relations(outgoing[uri],"→")}</section><section><h4>このリソースへの参照</h4>'
                     f'{relations(incoming[uri],"←")}</section></div></details></article>')
    result = """<!doctype html><html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CodeAudit | OPEN LOD EXPLORER</title><style>"""+CSS+"""</style></head><body>
<nav><a href="/lod">教材比較へ</a><a href="/lod/v1/dataset.jsonld">JSON-LD</a>
<a href="/lod/v1/dataset.ttl">Turtle</a><a href="/vocab">語彙</a></nav>
<p class="muted">CodeAudit / PUBLIC EDUCATIONAL DATA · v1.0</p>
<h1>OPEN LOD EXPLORER</h1>
<p>公開教材のリソースを検索し、記録済みの関係を双方向にたどることができます。</p>
<p class="muted">架空の期待判定であり、実サイトの監査ではありません。CWEは参考分類、D3FENDは独自提案です。
「確認済み」は安全性を保証しません。外部データの自動取得・推論は行いません。</p>
<div class="stats"><div><strong>42</strong>教材RDFリソース</div><div><strong>28</strong>期待観測</div><div><strong>7</strong>外部参照先（CWE 6・D3FEND 1）</div></div>
<div class="filters"><div><label for="query">キーワード・識別子</label><input id="query" type="search" maxlength="160" placeholder="CWE-319、Cookie、HSTS など"></div>
<div><label for="kind">リソース種別</label><select id="kind"><option value="">すべて</option>"""+kind_options+"""</select></div>
<div><label for="state">期待判定（観測のみ）</label><select id="state"><option value="">すべて</option>"""+state_options+"""</select></div>
<div><label for="scenario">教材（観測のみ）</label><select id="scenario"><option value="">すべて</option>"""+scenario_options+"""</select></div>
<div><button id="review-preset" type="button">要確認の観測を表示</button></div>
<div><button id="reset" type="button">条件をリセット</button></div></div>
<p id="count" role="status" aria-live="polite">49 / 49 件</p><p id="empty" hidden>一致するリソースがありません。</p>
<noscript>JavaScriptが無効のため絞り込みはできません。以下の全リソースと関係は閲覧できます。</noscript>
<main>"""+''.join(cards)+"""</main>
<footer><p>独自教材・対応表：<a href="https://creativecommons.org/licenses/by/4.0/">CC BY 4.0</a> · CodeAudit contributors</p></footer>
<script>"""+SCRIPT+"""</script></body></html>"""

    if external:
        result = result.replace('href="/lod">教材比較へ', 'href="/lod/risk">脆弱性教材へ')
        result = result.replace('/lod/v1/dataset.', '/lod/risk/v1/dataset.')
        result = result.replace('架空の期待判定であり、実サイトの監査ではありません。CWEは参考分類、D3FENDは独自提案です。',
                                '架空の参照例と出典付き公開情報を区別しています。D3FENDは独自提案です。')
        result = result.replace('<div class="stats"><div><strong>42</strong>教材RDFリソース</div><div><strong>28</strong>期待観測</div><div><strong>7</strong>外部参照先（CWE 6・D3FEND 1）</div></div>',
                                f'<div class="stats"><div><strong>{len(graph)}</strong>教材RDFリソース</div><div><strong>{len(nodes)-len(graph)}</strong>外部参照先</div></div>')
        result = result.replace('49 / 49 件', f'{len(nodes)} / {len(nodes)} 件')
        result = result.replace('CWE-319、Cookie、HSTS など', 'jQuery、CVE、EPSS など')
        # The header-only state preset is irrelevant here. Disable it, and
        # retain the same fixed CSP-hashed script for both pages.
        result = result.replace('id="review-preset" type="button"', 'id="review-preset" type="button" disabled')
        result = result.replace('id="state"', 'id="state" disabled')
        result = result.replace('id="scenario"', 'id="scenario" disabled')
        result = result.replace('要確認の観測を表示</button>', '期待判定フィルター対象外</button>')
        result = result.replace('「確認済み」は安全性を保証しません。', '公開指標は保存時点の値であり、現時点の評価ではありません。')
    return result
