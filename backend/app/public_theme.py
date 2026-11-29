"""Shared, static public LOD presentation. No request-dependent content."""
import base64
import hashlib
import html

CSS = """
:root{color-scheme:dark;--bg:#0d1119;--surface:#141e2b;--border:#30445e;--text:#e5eef9;--muted:#b1c2d6;--accent:#91c8ed;--green:#a1e2ce;--amber:#ffcf9c;font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:var(--bg);color:var(--text)}
*{box-sizing:border-box}body{max-width:1180px;margin:auto;padding:24px 28px;line-height:1.65}h1,h2,h3,h4{line-height:1.3;margin-top:0}h1{font-size:clamp(1.65rem,4vw,2.6rem);letter-spacing:.01em;margin-bottom:.7rem}h2{font-size:1.3rem}h3{font-size:1.05rem}p{overflow-wrap:anywhere;margin:.6em 0 1em}
a{color:var(--accent);overflow-wrap:anywhere;text-underline-offset:3px}a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
.brandbar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;padding:4px 0 16px;border-bottom:1px solid var(--border)}.brand{font-size:1.6rem;font-weight:750;letter-spacing:-.04em;text-decoration:none;color:var(--text)}.brand span{color:var(--accent)}.eyebrow{color:var(--accent);font-size:.78rem;font-weight:650;letter-spacing:.12em}
nav{display:flex;flex-wrap:wrap;align-items:center;gap:12px}.site-nav{gap:6px;padding:14px 0 24px}.site-nav a{border:1px solid transparent;border-radius:7px;padding:8px 12px;text-decoration:none;color:var(--muted);font-size:.88rem}.site-nav a:hover,.site-nav a[aria-current="page"]{background:#20364d;border-color:#527698;color:#e5f5ff}
.hero{padding:22px 0 12px;max-width:860px}.muted{color:var(--muted)}.notice{border-left:3px solid #7296ba;padding:9px 14px;background:#152232;color:var(--muted);border-radius:0 7px 7px 0}
.cards,.stats,.relations{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,230px),1fr));gap:14px;margin:16px 0}
.tile,.panel,.node,.filters,.query-panel{border:1px solid var(--border);border-radius:10px;background:var(--surface);padding:18px;min-width:0}.tile h2,.tile h3{margin:8px 0}.tile p{color:var(--muted)}.stats>div{background:#111a27;border:1px solid var(--border);border-radius:9px;padding:14px;color:var(--muted)}.stats strong{display:block;color:var(--text);font-size:1.55rem;font-variant-numeric:tabular-nums}
.actions{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0}.actions a,.button-link{display:inline-block;background:#20354a;border:1px solid #45627e;color:#d9efff;text-decoration:none;padding:8px 12px;border-radius:7px;font-size:.88rem;font-weight:600}.actions a:hover,.button-link:hover{background:#294660}
.table-wrap{overflow-x:auto;border:1px solid var(--border);border-radius:9px;background:var(--surface);margin:12px 0}table{border-collapse:collapse;width:100%;font-size:.9rem}th,td{text-align:left;padding:11px 12px;border-bottom:1px solid var(--border);vertical-align:top;overflow-wrap:anywhere}th{color:#b9d4ef}thead{background:#1a2a3d}tbody tr:last-child>*{border-bottom:none}td{min-width:95px}.state-pass,.state-pass a{color:var(--green)}.state-review,.state-review a{color:var(--amber)}.state-not_applicable,.state-not_tested,.state-not_applicable a,.state-not_tested a{color:var(--muted)}
.filters{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,180px),1fr));gap:12px;margin:14px 0}label{display:block;font-size:.9rem}input,select,button{width:100%;padding:10px;border:1px solid #526780;border-radius:6px;background:#172335;color:#f1f6ff;font:inherit}button{cursor:pointer}button:hover:not(:disabled){background:#243951}button:disabled,select:disabled{opacity:.65;cursor:not-allowed}
.node,.query-panel{margin:14px 0;scroll-margin-top:16px}.node h3{margin:0}.node:target,.query-panel:target{border-color:var(--accent);box-shadow:0 0 0 2px var(--accent)}[hidden]{display:none!important}.tag{font-size:.8rem;color:#a7c5e4;letter-spacing:.03em}.node ul{padding-left:22px}.node li{margin:.3em 0}code{font-size:.85rem;overflow-wrap:anywhere}details{margin:10px 0}summary{cursor:pointer}pre{background:#0d141e;padding:12px;border-radius:6px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere}
footer{border-top:1px solid var(--border);margin-top:30px;padding:18px 0;color:var(--muted);font-size:.85rem}
@media(max-width:600px){body{padding:12px}.tile,.panel,.node,.filters,.query-panel{padding:12px}.site-nav a{font-size:.78rem;padding:7px 8px}.hero{padding:12px 0}.brandbar{padding-bottom:10px}.stats{gap:8px}th,td{padding:9px}.table-wrap table{min-width:520px}}
""".strip()

def csp_hash(value):
    return "'sha256-" + base64.b64encode(hashlib.sha256(value.encode("utf-8")).digest()).decode("ascii") + "'"

def policy(script=None):
    directives = ["default-src 'none'", "style-src " + csp_hash(CSS),
                  "connect-src 'none'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'"]
    if script is not None:
        directives.append("script-src " + csp_hash(script))
    return "; ".join(directives)

CSP = policy()

NAV = (("/lod", "公開LOD"), ("/lod/risk", "脆弱性教材"), ("/lod/explore", "設定データ探索"),
       ("/lod/risk/explore", "脆弱性データ探索"), ("/lod/sparql", "SPARQL LAB"), ("/lod/use-cases", "活用事例"))

def header(active):
    links = "".join(
        '<a href="'+path+'"'+(' aria-current="page"' if active==path else '')+'>'+html.escape(label)+'</a>'
        for path,label in NAV)
    return ('<header class="brandbar"><a class="brand" href="/lod">Code<span>Audit2</span></a>'
            '<span class="eyebrow">OPEN LOD / PUBLIC EDUCATIONAL DATA</span></header>'
            '<nav class="site-nav" aria-label="公開LODナビゲーション">'+links+'</nav>')

def start(title, active):
    return ('<!doctype html><html lang="ja"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>CodeAudit2 | '+html.escape(title)+'</title><style>'+CSS+'</style></head><body>'+header(active))

def footer():
    return ('<footer>CodeAudit contributors · 独自教材 <a href="https://creativecommons.org/licenses/by/4.0/">CC BY 4.0</a>'
            ' · <a href="/vocab">公開語彙</a><p>通常の監査結果は非公開です。第三者情報は元の利用条件に従います。</p></footer>')
