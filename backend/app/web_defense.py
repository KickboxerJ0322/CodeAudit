"""Local, versioned crosswalk to MITRE D3FEND 1.6.0.

The technique identities are official. Every observation-to-technique edge
is an editorial CodeAudit recommendation, NOT an official MITRE CWE/CVE
mapping, inference, verified mitigation or claim of implementation.
No outbound request or remote ontology parsing is performed.
"""
from app.web_libraries import ADVISORY, CVE

VERSION = "2026-11-29.1"
ONTOLOGY_VERSION = "1.6.0"
NAMESPACE = "http://d3fend.mitre.org/ontologies/d3fend.owl#"
PAGES = "https://d3fend.mitre.org/technique/d3f:"
SOURCE = "https://d3fend.mitre.org/resources/ontology/"
TECHNIQUES = {
    "D3-ACH": ("ApplicationConfigurationHardening", "Application Configuration Hardening", "アプリケーション設定の強化",
               "アプリケーションの設定を点検し、用途に合わせて必要な保護設定を適用する。"),
    "D3-ACA": ("ActiveCertificateAnalysis", "Active Certificate Analysis", "サーバー証明書の分析",
               "既存のTLS検査結果を起点に、証明書の有効期限・更新管理・検証方法を確認する。"),
    "D3-SWI": ("SoftwareInventory", "Software Inventory", "ソフトウェア資産の把握",
               "管理者側の依存関係一覧やSBOMと照合し、実際に使用するライブラリとバージョンを確認する。"),
    "D3-SU": ("SoftwareUpdate", "Software Update", "ソフトウェア更新",
               "実際の利用バージョンと影響条件が一致する場合に、公式の修正情報を確認して更新を検討する。"),
}
CONFIG_RULES = {
    "hsts", "nosniff", "frame", "csp", "cookie_secure", "cookie_httponly",
    "cookie_samesite", "html_http_resources", "html_http_forms", "html_script_integrity",
}


def attach_defense(report):
    """Group recommendations by known technique and deduplicate local references."""
    groups = {}

    def add(technique, kind, identifier):
        groups.setdefault(technique, set()).add((kind, identifier))

    for check in report.get("checks", []):
        key = check.get("rule_id")
        if check.get("state") != "review":
            continue
        if key in CONFIG_RULES:
            add("D3-ACH", "check", key)
        elif key == "certificate":
            add("D3-ACA", "check", key)

    # References are to existing report nodes, not new vulnerabilities.
    for index, row in enumerate(report.get("library_lookup", {}).get("packages", [])[:3]):
        add("D3-SWI", "library", str(index))
        for advisory in row.get("advisories", [])[:50]:
            identifier = advisory.get("id")
            if isinstance(identifier, str) and ADVISORY.fullmatch(identifier):
                add("D3-SU", "advisory", identifier)
            for cve in advisory.get("cves", [])[:100]:
                if isinstance(cve, str) and CVE.fullmatch(cve):
                    add("D3-SU", "cve", cve)

    recommendations = []
    for technique, refs in sorted(groups.items()):
        local, name, ja, guidance = TECHNIQUES[technique]
        ordered = sorted(refs)
        recommendations.append({"technique_id": technique, "name": name, "label_ja": ja,
            "technique_uri": NAMESPACE + local, "source_url": PAGES + local + "/",
            "guidance": guidance, "relation": "codeaudit_suggested_countermeasure",
            "evidence_count": len(ordered), "evidence_truncated": len(ordered) > 30,
            "evidence_refs": [{"kind": kind, "id": identifier} for kind, identifier in ordered[:30]]})
    report["defense_lookup"] = {"mapping_version": VERSION, "ontology_version": ONTOLOGY_VERSION,
                                "source": SOURCE, "relation": "codeaudit_editorial_crosswalk",
                                "recommendations": recommendations}
    return report


def defense_lod_parts(report, audit_id):
    lookup = report.get("defense_lookup")
    if not lookup:
        return []
    result = []
    for row in lookup["recommendations"]:
        evidence = []
        for ref in row["evidence_refs"]:
            kind, key = ref["kind"], ref["id"]
            uri = (audit_id + ":check:" + key if kind == "check" else
                   audit_id + ":library:" + key if kind == "library" else
                   "https://osv.dev/vulnerability/" + key if kind == "advisory" else
                   "https://www.cve.org/CVERecord?id=" + key)
            evidence.append({"@id": uri})
        result.append({"@id": audit_id + ":defense:" + row["technique_id"],
            "@type": "ca:CountermeasureRecommendation",
            "schema:name": row["name"], "schema:description": row["guidance"],
            "schema:version": lookup["mapping_version"],
            "ca:d3fendOntologyVersion": lookup["ontology_version"],
            "ca:assertionStatus": "codeaudit-editorial-recommendation-not-verified",
            "ca:suggestedTechnique": {"@id": row["technique_uri"]},
            "ca:evidenceCount": row["evidence_count"],
            "ca:evidenceTruncated": row["evidence_truncated"],
            "prov:wasDerivedFrom": evidence,
            "dct:references": {"@id": row["source_url"]}})
    return result
