"""Fixed teaching graph combining fictional observations and sourced facts.

No real audited site, network, database, secret or user-supplied input.
Only the original editorial material is CC BY 4.0; third-party facts retain
their source attribution. Scores are historical, not refreshed at runtime.
"""
CVE = "https://www.cve.org/CVERecord?id=CVE-2020-11022"
OSV = "https://osv.dev/vulnerability/GHSA-gxr4-xjj5-5px2"
GHSA = "https://github.com/advisories/GHSA-gxr4-xjj5-5px2"
NVD = "https://nvd.nist.gov/vuln/detail/CVE-2020-11022"
EPSS = "https://api.first.org/data/v1/epss?cve=CVE-2020-11022"
KEV = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
D3 = "http://d3fend.mitre.org/ontologies/d3fend.owl#SoftwareUpdate"
D3_PAGE = "https://d3fend.mitre.org/technique/d3f:SoftwareUpdate/"
PURL_OLD = "pkg:npm/jquery@3.4.1"
PURL_FIXED = "pkg:npm/jquery@3.5.0"
REVIEWED = "2026-11-29"
EPSS_DATE = "2026-11-26"
TERMS = {
    "LibraryReferenceExample": ("class", "架空のライブラリ参照例。実際の導入や検査を示さない。"),
    "PublicAdvisoryReference": ("class", "公開アドバイザリへの出典付き参照。"),
    "PublicRiskSnapshot": ("class", "出典・時点を明記した公開指標の記録。"),
    "CountermeasureExample": ("class", "独自の対策検討例。対策済みの証明ではない。"),
    "packageIdentifier": ("property", "参照候補のPackage URL。"),
    "advisoryCandidate": ("property", "参照バージョンと照合される候補アドバイザリ。"),
    "fixedForAdvisory": ("property", "当該アドバイザリで修正版として記載されたバージョン。全脆弱性の解消を示さない。"),
    "cveAlias": ("property", "出典が示すCVE識別子。"),
    "affectedRange": ("property", "出典に基づく対象npmバージョン範囲。"),
    "riskMetric": ("property", "指標の種類。"),
    "metricValue": ("property", "出典の値を表す十進文字列。単位はmetricUnitで明示。"),
    "metricUnit": ("property", "指標の単位または尺度。"),
    "metricVersion": ("property", "指標の版。"),
    "metricDate": ("property", "出典のデータ日付。"),
    "sourceReviewedDate": ("property", "教材作成時の出典確認日。"),
    "lookupState": ("property", "取得・掲載情報の確認状態。"),
    "epssPercentile": ("property", "EPSSパーセンタイルの0〜1十進文字列。"),
}
EXTERNAL = {
    OSV: ("advisory", "OSV", "GHSA-gxr4-xjj5-5px2（OSV）", OSV),
    GHSA: ("ghsa", "GHSA", "GHSA-gxr4-xjj5-5px2（GitHub）", GHSA),
    CVE: ("cve", "CVE", "CVE-2020-11022", CVE),
    NVD: ("source", "公開情報源", "NIST NVD", NVD),
    EPSS: ("source", "公開情報源", "FIRST EPSS", EPSS),
    KEV: ("source", "公開情報源", "CISA KEV", KEV),
    D3: ("defense", "D3FEND", "D3-SU / Software Update", D3_PAGE),
    PURL_OLD: ("package", "PURL", "pkg:npm/jquery@3.4.1", "https://www.npmjs.com/package/jquery/v/3.4.1"),
    PURL_FIXED: ("package", "PURL", "pkg:npm/jquery@3.5.0", "https://www.npmjs.com/package/jquery/v/3.5.0"),
}


def build(base, context, license_uri):
    def uri(kind, key):
        return base + "/id/" + kind + "/risk-education-v1-" + key

    def ref(value):
        return {"@id": value}

    nodes = []
    def add(id_, type_, label, description, **fields):
        nodes.append({"@id": id_, "@type": type_, "rdfs:label": label,
                      "dct:description": description, **fields})

    dataset = base + "/id/dataset/risk-education-v1"
    scenario, old, fixed = uri("example", "jquery"), uri("library", "before"), uri("library", "fixed")
    advisory = uri("advisory", "jquery-11022")
    nvd, ghsa, epss, kev = (uri("metric", k) for k in ("nvd-cvss","osv-cvss","epss","kev"))
    defense = uri("defense", "update")
    distributions = [uri("distribution", ext) for ext in ("jsonld","ttl")]
    add(dataset, "dcat:Dataset", "CodeAudit 公開脆弱性連携教材LOD",
        "架空のライブラリ参照と出典付き公開情報の関係を学ぶ教材。実サイトの監査結果ではない。",
        **{"dct:title": "CodeAudit 公開脆弱性連携教材LOD", "dct:creator": "CodeAudit contributors",
           "dct:license": ref(license_uri), "dct:language": "ja", "owl:versionInfo":"1.0",
           "ca:assertionStatus":"mixed-synthetic-and-sourced-facts",
           "dcat:landingPage":ref(base+"/lod/risk"), "dcat:distribution":[ref(d) for d in distributions],
           "schema:hasPart":[ref(x) for x in (scenario,old,fixed,advisory,nvd,ghsa,epss,kev,defense)]})
    for ext,mime,id_ in zip(("jsonld","ttl"),("application/ld+json","text/turtle"),distributions):
        add(id_,"dcat:Distribution",mime,"版固定の教材配布形式。",
            **{"dct:license":ref(license_uri),"dcat:downloadURL":ref(base+"/lod/risk/v1/dataset."+ext),
               "dcat:mediaType":ref("https://www.iana.org/assignments/media-types/"+mime)})
    add(scenario,"ca:EducationalScenario","jQueryの更新を検討する架空教材",
        "架空の参照バージョンを出発点に、公開情報の確認と更新の検討を学ぶ。実サイト、実ファイル、実行状況は未確認。",
        **{"ca:assertionStatus":"synthetic-example","schema:hasPart":[ref(old),ref(fixed),ref(defense)]})
    add(old,"ca:LibraryReferenceExample","架空の参照候補：jQuery 3.4.1",
        "この版を参照する仮想的な例。影響条件や実際の利用状況は別途確認する。",
        **{"ca:assertionStatus":"synthetic-example","ca:scenario":ref(scenario),
           "ca:packageIdentifier":ref(PURL_OLD),"schema:version":"3.4.1",
           "ca:advisoryCandidate":ref(advisory)})
    add(fixed,"ca:LibraryReferenceExample","当該CVEの修正版の例：jQuery 3.5.0",
        "この特定のアドバイザリの歴史的な修正版。現在推奨される最新版や他の脆弱性の解消を意味しない。",
        **{"ca:assertionStatus":"synthetic-example","ca:scenario":ref(scenario),
           "ca:packageIdentifier":ref(PURL_FIXED),"schema:version":"3.5.0",
           "ca:fixedForAdvisory":ref(advisory),"ca:comparisonBaseline":ref(old)})
    add(advisory,"ca:PublicAdvisoryReference","jQuery / CVE-2020-11022",
        "OSVのnpm向け対象範囲とCVE別名の参照。対象の版が範囲に入ることと、実環境で影響を受けることは別である。",
        **{"ca:assertionStatus":"source-referenced-fact","ca:affectedRange":">=1.12.0, <3.5.0",
           "ca:cveAlias":ref(CVE),"prov:wasDerivedFrom":ref(OSV),"dct:references":[ref(OSV),ref(GHSA),ref(NVD)],
           "ca:sourceReviewedDate":REVIEWED,"schema:hasPart":[ref(x) for x in (nvd,ghsa,epss,kev)]})
    def metric(id_,label,description,source,**fields):
        add(id_,"ca:PublicRiskSnapshot",label,description,
            **{"ca:assertionStatus":"source-referenced-snapshot","schema:about":ref(CVE),
               "prov:wasDerivedFrom":ref(source),"ca:sourceReviewedDate":REVIEWED,**fields})
    metric(nvd,"NIST NVD CVSS 3.1：6.1","NISTが提示する基本値。サイト固有の被害確率ではない。",NVD,
           **{"ca:riskMetric":"CVSS","ca:metricValue":"6.1","ca:metricUnit":"0–10","ca:metricVersion":"3.1"})
    metric(ghsa,"OSV掲載 CVSS 3.1：6.9","OSVに掲載された別の評価値。評価元を区別し、平均化しない。",OSV,
           **{"ca:riskMetric":"CVSS","ca:metricValue":"6.9","ca:metricUnit":"0–10","ca:metricVersion":"3.1"})
    metric(epss,"FIRST EPSS：99.215%（2026-11-26）",
           "FIRST APIの2026-11-26付スナップショット。30日間の実環境での悪用観測予測であり、この教材サイトの被害確率ではない。",EPSS,
           **{"ca:riskMetric":"EPSS","ca:metricValue":"0.992150000","ca:metricUnit":"probability 0–1",
              "ca:metricDate":EPSS_DATE,"ca:epssPercentile":"0.999640000"})
    metric(kev,"KEV：NVDの掲載情報なし",
           "確認したNVDの公開情報ではKEV欄が空欄。CISAカタログの直接照会による現時点の非掲載確認ではない。悪用されていない証明ではない。",NVD,
           **{"ca:riskMetric":"KEV","ca:lookupState":"not-reported-by-nvd","dct:references":ref(KEV)})
    add(defense,"ca:CountermeasureExample","D3-SU：ソフトウェア更新の検討",
        "実際の導入版と影響条件を確認し、公式の修正情報とサポート状況を踏まえた更新を検討する。",
        **{"ca:assertionStatus":"codeaudit-editorial-recommendation-not-verified",
           "ca:suggestedTechnique":ref(D3),"ca:mappingMethod":"CodeAudit editorial crosswalk; not an official MITRE mapping",
           "prov:wasDerivedFrom":[ref(old),ref(advisory)],"dct:references":ref(D3_PAGE)})
    return {"@context":context,"@graph":nodes}


from app.public_theme import start as page_start, footer as page_footer

HTML = page_start("公開脆弱性連携教材", "/lod/risk") + """<main><div class="hero"><p class="eyebrow">VULNERABILITY EDUCATION / SOURCE-REFERENCED DATA</p><h1>公開脆弱性連携教材LOD</h1><p>架空のライブラリ参照例と、実在する公開アドバイザリ・指標を区別して収録しています。実サイトの監査結果は含みません。</p></div><p class="notice">公開指標は固定スナップショットです。架空の参照候補は実際の導入・悪用可能性を示しません。</p>
<div class="actions"><a href="/lod/risk/explore">公開脆弱性LODを探索</a>
<a href="/lod/risk/v1/dataset.jsonld">JSON-LD</a><a href="/lod/risk/v1/dataset.ttl">Turtle</a>
<a href="/id/dataset/risk-education-v1">DCAT</a><a href="/vocab">語彙</a></div>
<p><a href="/lod/sparql">SPARQL LAB — RDF問い合わせの実行例</a></p>
<h2>jQueryの架空参照候補 → 公開情報 → 更新の検討</h2>
<div class="table-wrap" tabindex="0" role="region" aria-label="公開脆弱性情報の比較"><table><thead><tr><th>情報</th><th>記録</th><th>意味</th></tr></thead><tbody>
<tr><th>架空の参照版</th><td>jQuery 3.4.1</td><td>実際の導入は未検証</td></tr>
<tr><th>OSV / CVE</th><td><a href="https://osv.dev/vulnerability/GHSA-gxr4-xjj5-5px2">GHSA-gxr4-xjj5-5px2</a> / CVE-2020-11022</td><td>対象npm版の範囲を照合</td></tr>
<tr><th>CVSS 3.1</th><td><a href="https://nvd.nist.gov/vuln/detail/CVE-2020-11022">NIST 6.1</a> / OSV掲載 6.9</td><td>異なる評価元の技術的深刻度</td></tr>
<tr><th>EPSS</th><td><a href="https://api.first.org/data/v1/epss?cve=CVE-2020-11022">99.215%</a>（2026-11-26）</td><td>出典の日付時点の予測確率。現時点の値ではない</td></tr>
<tr><th>KEV</th><td>NVD掲載情報なし</td><td><a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA</a>直接確認なし。悪用の不存在を示さない</td></tr>
<tr><th>防御技術</th><td><a href="https://d3fend.mitre.org/technique/d3f:SoftwareUpdate/">D3-SU</a></td><td>CodeAudit独自の更新検討提案</td></tr>
</tbody></table></div>
<p>当該CVEの歴史的修正版は3.5.0。現時点の最新版推奨ではありません。公開情報の確認日：2026-11-29（EPSSのデータ日付は上記）。</p>
<p>独自教材は<a href="https://creativecommons.org/licenses/by/4.0/">CC BY 4.0</a>（CodeAudit contributors）。
第三者情報は出典を明示し、元の利用条件に従います。EPSSはFIRST EPSS SIG / Empirical Securityの公開データです。
This product uses data from the NVD API but is not endorsed or certified by the NVD.</p>
<p><a href="/lod">公開LOD教材に戻る</a></p></main>"""+page_footer()+"</body></html>"
