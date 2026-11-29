# MITRE D3FEND参照対応表（CodeAudit独自）

対応表版: 2026-11-29.1 / 参照オントロジー版: 1.6.0（2026-08-31リリース）。公式版確認: https://d3fend.mitre.org/version/ 。名前空間: http://d3fend.mitre.org/ontologies/d3fend.owl# （公式技術JSON-LDのd3fコンテキスト）。公式リソース: https://d3fend.mitre.org/resources/ontology/ 。

| 公式ID | 公式ページ | CodeAuditで関連付ける根拠 |
|---|---|---|
| D3-ACH | https://d3fend.mitre.org/technique/d3f:ApplicationConfigurationHardening/ | ヘッダー・Cookie・HTML設定の要確認 |
| D3-ACA | https://d3fend.mitre.org/technique/d3f:ActiveCertificateAnalysis/ | 既存HTTPS検査で証明書期限が要確認 |
| D3-SWI | https://d3fend.mitre.org/technique/d3f:SoftwareInventory/ | CDNライブラリ参照候補の実体・版の確認 |
| D3-SU | https://d3fend.mitre.org/technique/d3f:SoftwareUpdate/ | OSVアドバイザリ・CVE候補の影響確認後の更新検討 |

公式の技術ID・英語名・URIを参照する。関連付けと日本語説明はCodeAuditによる独自の編集上の提案であり、MITRE公式のCWE/CVE対応表・推論結果・認証済み対策ではない。CWEとCVEの関係は既存のNVD等の観測を介して参照する。CWE番号だけで新たなCVEや防御効果を推定しない。D3-ACAへの関連付けは既存TLS観測への参考であり、新しい能動検査や接続を意味しない。

監査結果のJSON/JSON-LDに対応表版、技術のRDF URI、公式技術ページ、根拠となった検査ノード・ライブラリノード・OSV/CVE URI、独自提案であることを記録。技術ごとに集約し、根拠は重複排除後最大30件（全件数と打切り状態を保持）。未選択・提案なし・未検査を安全とは判定しない。旧レポートは遡及生成しない。対応表は実行時に外部へ取得しない。新しい外部送信、追加対象通信、追加APIキー、IAM変更なし。公式データセット全体を再配布しない。公開LODのライセンスと公開範囲は別途審査する。
