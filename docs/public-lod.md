# CodeAudit 公開Web安全設定教材LOD v1.0

## 公開目的・根拠
限定Web監査で得られる判定と公開セキュリティ技術の関係を学ぶための架空教材。4種類の架空応答（修正前・修正後・Cookieなし・非成功応答）、7ルール、28期待観測。実サイトの検査、匿名化された顧客データ、実測の脆弱性、CVEの推測は含まない。CIで固定の合成ヘッダーを現行のevaluate関数に渡し、期待判定・CWE参考分類が一致することを確認する。実HTTP/TLS接続は行わない。データ版1.0、ルール版https-root-1.6。既存の判定ロジック変更時には教材版を見直し、旧版URIの意味を維持する。

## 公開URL（デプロイ後）
基準URI: https://codeaudit-331230486346.asia-northeast1.run.app

- /lod — 人間向け教材一覧と判定比較
- /lod/v1/dataset.jsonld、/lod/v1/dataset.ttl — 版固定のダウンロード
- /lod/dataset.jsonld、/lod/dataset.ttl — 現行版の別名
- /id/dataset/header-education-v1 — DCATデータセットのメタデータ
- /id/distribution/header-education-v1-jsonld、/id/distribution/header-education-v1-ttl
- /id/rule/header-v1-hsts 等 — 7個のルールのJSON-LD
- /id/example/header-v1-before 等 — 4個の教材
- /id/observation/header-v1-before-hsts 等 — 28個の観測
- /vocab — 教材に利用する独自語彙の定義（非公開出力の全語彙ではない）

DCAT、DCTERMS、Schema.org、PROV-O、RDFS、OWLを使用する。公式CWE URIとD3FENDの技術URIに接続するが、対応関係はCodeAudit独自の編集上の参考分類・提案。安全性・防御効果やMITRE公式対応を保証しない。JSON-LDとTurtleのRDFグラフの同値性はテスト専用RDFLibで確認する。

## 公開境界・ライセンス
公開対象は固定の合成データのみ。公開パスはGET/HEADの完全一致で直接応答し、既存APIへ転送しない。任意のファイルパス解決、Firestore読取、実監査の参照、AI、外部API、入力によるデータ生成なし。公開データに限りCORSのワイルドカードを許可。Basic認証、閲覧トークン、24時間制限、監査API・UIは変更しない。既存Cloud Runを利用し、新規IAMやSecretは不要。Cloud Run自体の公開設定が変更されていれば外部利用可能性の再確認が必要。

独自教材・独自対応表・語彙はCC BY 4.0（https://creativecommons.org/licenses/by/4.0/）。帰属表示は CodeAudit contributors、データセットURI、ライセンス、変更した場合はその旨。既存ソフトウェアはMIT。第三者のURIを参照するだけであり、第三者のデータや説明の再ライセンスは行わない。マージ前に運営者が公開内容・ライセンスを確認する。ユーザーの通常の監査結果を公開する機能は存在しない。公開URLの永続性には運営者による継続的な管理が必要。

## デプロイ後の確認
認証情報なしの別ブラウザまたはcurlで /lod、版固定の2形式、個別URIが200、/api/limits と /api/web/config が401であることを確認する。ダウンロードファイルに実監査データがないことを確認。公開教材を使ったLODの再利用例やコンテスト応募文書は別段階。実環境での確認が済むまで公開成功とは扱わない。
