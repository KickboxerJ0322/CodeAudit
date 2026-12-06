"""Private, authenticated report exports. No remote contexts or network lookups."""
import json
import re

from rdflib import Graph
from app.report import markdown as code_markdown, STATUS
from app.web_audit import as_jsonld as web_jsonld

CONTEXT = {"schema":"https://schema.org/", "dct":"http://purl.org/dc/terms/",
           "prov":"http://www.w3.org/ns/prov#",
           "ca":"https://codeaudit-331230486346.asia-northeast1.run.app/vocab#"}
FORMATS = {"markdown":("md","text/markdown; charset=utf-8"),
           "json":("json","application/json"),
           "jsonld":("jsonld","application/ld+json"),
           "ttl":("ttl","text/turtle; charset=utf-8")}
STATES = {"pass":"確認済み","review":"要確認","not_applicable":"対象外",
          "not_tested":"未検査","error":"検査失敗","disabled":"無効","completed":"完了",
          "not_needed":"対象候補なし","match":"候補あり","no_match":"一致なし",
          "partial":"一部未完了","found":"取得済み","not_found":"未掲載",
          "listed":"掲載あり","not_listed":"掲載情報なし","unknown":"不明"}

def plain(value):
    value = str(value if value is not None else "未記録").replace("\r","")
    for char in "\\`*_{}[]<>()!#|~":
        value = value.replace(char,"\\"+char)
    return value

def cell(value):
    return plain(value).replace("\n"," / ")

def label(value):
    if value is None:
        return "未記録"
    return STATES.get(str(value),str(value))

def code_jsonld(report):
    root = "urn:codeaudit:code:"+report["audit_id"]
    parts = []
    for index, finding in enumerate(report.get("findings",[])):
        refs = []
        # Refer to explicit scanner identifiers only, not guessed IDs from prose.
        for cve in re.findall(r"\bCVE-[0-9]{4}-[0-9]{4,12}\b",str(finding.get("rule_id",""))):
            refs.append({"@id":"https://www.cve.org/CVERecord?id="+cve})
        for cwe in re.findall(r"\bCWE-([1-9][0-9]{0,5})\b",str(finding.get("cwe",""))):
            refs.append({"@id":"https://cwe.mitre.org/data/definitions/"+cwe+".html"})
        parts.append({"@id":root+":finding:"+str(index),"@type":"schema:CreativeWork",
            "schema:name":finding.get("title",""),"schema:description":finding.get("reason",""),
            "schema:text":finding.get("remediation",""),"ca:impact":finding.get("impact",""),
            "ca:evidence":finding.get("evidence",""),"ca:evidenceVerified":finding.get("evidence_verified",False),
            "ca:severity":finding.get("severity","unknown"),"ca:category":finding.get("category",""),
            "ca:source":finding.get("source",""),"ca:file":finding.get("file",""),
            "ca:startLine":finding.get("start_line"),"ca:endLine":finding.get("end_line"),
            "dct:references":refs})
    for index, tool in enumerate(report.get("tools",[])):
        parts.append({"@id":root+":tool:"+str(index),"@type":"schema:PropertyValue",
            "schema:propertyID":tool.get("tool","unknown"),"schema:value":tool.get("status","unknown"),
            "schema:description":tool.get("message","")})
    return {"@context":CONTEXT,"@id":root,"@type":"schema:Report","schema:name":"CodeAudit",
        "schema:about":{"@id":report["repository_url"]},"schema:dateCreated":report.get("audited_at"),
        "schema:description":report.get("summary",""),"ca:auditStatus":report.get("status","unknown"),
        "ca:commitSha":report.get("commit_sha"),"ca:disclaimer":report.get("disclaimer",""),
        "ca:publicationStatus":"private","schema:hasPart":parts,
        # JSON literal keeps all original metrics, exclusions and AI decisions.
        # Its nested keys are data; they cannot introduce a JSON-LD context.
        "ca:sourceReport":{"@value":report,"@type":"@json"}}

def web_markdown(report):
    name = "PublicAudit" if report.get("audit_kind") == "public" else "WebAudit"
    state = report.get("audit_status","unknown")
    lines = ["# "+name+" 監査レポート","",
        "- 対象："+plain(report.get("origin")),
        "- 監査日時："+plain(report.get("audited_at")),
        "- 状態："+plain(STATUS.get(state,state)),
        "- 検査範囲："+plain(report.get("scope")),
        "- 判定ルール："+plain(report.get("ruleset_version")),"",
        "問題が検出されなくても、安全性を保証しません。未検査・失敗・対象外も確認してください。",
        "", "## 検査項目別の結果","",
        "| 項目 | 判定 | 根拠・説明 |","|---|---|---|"]
    for check in report.get("checks",[]):
        lines.append("| "+ " | ".join(cell(v) for v in (check.get("name"),label(check.get("state")),check.get("evidence"))) +" |")
    if not report.get("checks"):
        lines.append("個別判定は未記録です。")
    lines += ["","## 設定確認の指摘・改善案"]
    for finding in report.get("findings",[]):
        lines += ["","### "+plain(finding.get("title")),plain(finding.get("evidence")),
                  "", "**改善案**",plain(finding.get("remediation")),
                  "- 弱点分類（参考）："+plain(finding.get("cwe")),
                  "- 出典："+plain(finding.get("cwe_url"))]
    if not report.get("findings"):
        lines.append("設定指摘はありません。未検査・部分監査の場合は十分に判断できません。")
    zap = report.get("zap_review",{})
    lines += ["","## ZAPパッシブ解析","- 実行状態："+plain(label(zap.get("state","not_tested")))]
    for alert in zap.get("alerts",[]):
        lines += ["","### "+plain(alert.get("title","ZAP "+str(alert.get("alert_ref",alert.get("plugin_id"))))),
            "- 重要度："+plain(alert.get("risk_label",str(alert.get("risk","未記録")))),
            "- 確信度："+plain(alert.get("confidence_label")),
            "- 件数："+plain(alert.get("count")),
            plain(alert.get("description","旧レポートには詳細がありません。")),
            "", "**改善案**",plain(alert.get("remediation")),
            "- 公式資料："+plain(alert.get("reference"))]
    lines += ["","## ライブラリ・OSV照合",
        "CDN参照または利用者指定の未検証候補です。実体・実行・悪用可能性は未確認です。"]
    lookup = report.get("library_lookup",{})
    if lookup.get("incomplete"):
        lines.append("照合に未完了項目があります。")
    for row in lookup.get("packages",[]):
        lines += ["","### "+plain(row.get("package"))+" "+plain(row.get("version")),
            "- 判定："+plain(label(row.get("state"))),
            "- 候補の由来："+("利用者指定・未検証" if row.get("evidence")=="manual_unverified" else "CDN参照・未検証"),
            "- 照会日時："+plain(row.get("queried_at"))]
        for advisory in row.get("advisories",[]):
            lines.append("- アドバイザリ："+plain(advisory.get("id"))+" / "+plain(", ".join(advisory.get("cves",[]))))
    if not lookup.get("packages"):
        lines.append("照合対象のライブラリ候補は記録されていません。安全性を意味しません。")
    lines += ["","## CVSS・EPSS・KEV",
        "公開脆弱性情報であり、対象サイトの被害確率・悪用可能性を証明しません。KEVはNVD経由の掲載情報です。",
        "", "| CVE | CVSS（版・評価元） | EPSS（確率・日付） | KEV |","|---|---|---|---|"]
    risk = report.get("risk_lookup",{})
    notes = []
    for row in risk.get("records",[]):
        nvd, epss = row.get("nvd",{}),row.get("epss",{})
        cvss = nvd.get("cvss") or {}
        score = "不明" if cvss.get("score") is None else str(cvss["score"])
        probability = "不明" if epss.get("score") is None else str(epss["score"])
        values = (row.get("cve"), score+" / "+str(cvss.get("version") or "未記録")+" / "+str(cvss.get("source") or "未記録"),
                  probability+" / "+str(epss.get("date") or "未記録"), label(nvd.get("kev_state","unknown")))
        lines.append("| "+" | ".join(cell(v) for v in values)+" |")
        notes.append("- "+plain(row.get("cve"))+" の取得状態：NVD "+plain(label(nvd.get("state","unknown")))+" / EPSS "+plain(label(epss.get("state","unknown"))))
    lines += [""] + notes
    if risk.get("incomplete"):
        lines.append("公開リスク情報に未取得・未掲載等の未完了項目があります。")
    if not risk.get("records"):
        lines.append("CVE情報は記録されていません。候補なし・未検査等を確認してください。")
    if report.get("manual_cves"):
        lines.append("- 利用者指定の未検証CVE候補："+plain(", ".join(report["manual_cves"])))
    for source, meta in risk.get("sources",{}).items():
        lines.append("- "+plain(source)+" 出典："+plain(meta.get("source"))+" / 照会日時："+plain(meta.get("queried_at")))
    ai = report.get("ai_review",{})
    lines += ["","## Geminiによる改善優先順位",
        "- 実行状態："+plain(label(ai.get("state","not_tested"))),plain(ai.get("message","AI分析は未記録です。")),
        "- モデル："+plain(ai.get("model"))+" / トークン："+plain(ai.get("tokens"))+" / 提案日時："+plain(ai.get("generated_at"))]
    for rec in ai.get("recommendations",[]):
        lines += ["", "### "+plain(rec.get("rank"))+". "+plain(rec.get("title")),plain(rec.get("guidance"))]
    lines += ["","## 防御技術の参考提案",
        "D3FENDとの関連付けはCodeAudit独自の提案です。公式の対応関係や対策効果を保証しません。"]
    for rec in report.get("defense_lookup",{}).get("recommendations",[]):
        lines += ["","### "+plain(rec.get("label_ja",rec.get("name"))),
                  plain(rec.get("guidance")),"- 出典："+plain(rec.get("source_url"))]
    lines += ["","## 検査の限界"]+["- "+plain(v) for v in report.get("limitations",[])]
    return "\n".join(lines)+"\n"

def render_export(report, kind, format):
    if kind not in {"code","web"} or format not in FORMATS:
        raise ValueError("unsupported export")
    ext,mime = FORMATS[format]
    if format == "json":
        content=json.dumps(report,ensure_ascii=False,indent=2)
    elif format == "markdown":
        content="\ufeff"+(code_markdown(report) if kind=="code" else web_markdown(report)).lstrip("\ufeff")
    else:
        document=code_jsonld(report) if kind=="code" else web_jsonld(report)
        if format=="jsonld":
            content=json.dumps(document,ensure_ascii=False,indent=2)
        else:
            # All contexts are constants built in this process. No user-supplied
            # JSON-LD or external context is parsed here.
            content=Graph().parse(data=json.dumps(document),format="json-ld").serialize(format="turtle")
    return content,ext,mime
