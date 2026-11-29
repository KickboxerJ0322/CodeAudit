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

## OPEN LOD EXPLORER

`/lod/explore` は公開教材だけを対象とする検索・探索画面。42の公開RDFリソースと、記録された外部参照先7件（CWE 6・D3FEND 1）を表示する。日本語・識別子によるキーワード検索（複数語AND）、種別、期待判定、教材の絞り込み、要確認プリセット、個別URI、記録済みの出方向・入方向の参照をたどる機能を持つ。キーワードには隣接する関係と観測のルールに記録された参照先を含める。期待判定・教材フィルターは観測のみ対象。CWE/D3FENDは公式ページへの参照であり外部RDFの取り込み・推論ではない。外部リンクは利用者が選ぶ場合だけ開く。

既存の固定JSON-LDからHTMLを生成し、検索はブラウザのメモリで実行する。入力をサーバーへ送らず、外部通信・永続保存・任意のSPARQL・実監査参照を行わない。GET/HEADの完全一致のみ公開し、CSPはこの画面限定の固定スクリプト・スタイルのハッシュを許可し、connect-srcはnone。既存データセット・URI・ライセンス・認証は変更しない。テストでノード数、判定数、参照リンク、CSPハッシュを検証。実ブラウザ操作と本番公開は要確認。

## 公開脆弱性連携教材 v1.0（別データセット）

既存のヘッダー教材42リソース・版固定URI・別名は変更せず、第2データセットを追加する。/lod/risk、/lod/risk/explore、/lod/risk/v1/dataset.jsonld、/lod/risk/v1/dataset.ttl、/id/dataset/risk-education-v1 と個別URI。12リソース・外部参照9件。語彙は既存定義を維持し1.1へ拡張。探索は固定グラフのみ、認証免除は完全一致GET/HEADのみ。

架空のjQuery 3.4.1参照例と、当該アドバイザリの歴史的修正版3.5.0を比較する。実サイト・実ファイル・導入状況の観測ではない。公開情報の確認日2026-11-29。OSVのnpm対象範囲と別名、NISTのCVSS 3.1 6.1、OSV掲載CVSS 3.1 6.9、FIRST APIの2026-11-26付EPSS 0.992150000/パーセンタイル0.999640000を出典付きで記録する。KEVはNVD検索欄に掲載情報なしという記録であり、CISAへの直接確認や最新状態の保証ではない。D3-SUとの関係は独自提案。評価値は十進文字列と単位を明示し、静的教材として保持。将来の更新は新規版URIで行う。外部情報の全文は転載せず、独自教材のCC BY 4.0と第三者情報の利用条件を区別する。

出典：
- https://osv.dev/vulnerability/GHSA-gxr4-xjj5-5px2
- https://github.com/advisories/GHSA-gxr4-xjj5-5px2
- https://nvd.nist.gov/vuln/detail/CVE-2020-11022
- https://api.first.org/data/v1/epss?cve=CVE-2020-11022 （データ日付2026-11-26、FIRST EPSS SIG / Empirical Security）
- https://nvd.nist.gov/vuln/search?cpeFilterMode=cpe&cpeName=cpe%3A2.3%3Aa%3Ajquery%3Ajquery%3A3.4.1%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A&resultType=records （CISA KEV Info欄）
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- https://d3fend.mitre.org/technique/d3f:SoftwareUpdate/

値は固定スナップショットであり、実APIによる定期取得・監査・外部RDF推論はしない。一般公開に先立ち運営者が第三者データの条件と帰属表示を確認する。公開データの構造、参照、認証境界、RDF同値性をCIで確認する。

## SPARQL LAB

/lod/sparqlに公開教材2データセットのRDFを結合したSELECT例6種類を追加。RDFLib 7.1.4で起動時に2つの固定Turtle文字列を同じメモリ上のデフォルトグラフに読み込み、実際のSPARQL 1.1 SELECTを実行する。各例はLIMIT 100、結果256KiB上限。固定結果をHTMLの表、.rqのクエリ原文、application/sparql-results+jsonの結果で提供。例IDは review、cwe、comparison、epss、cvss、defense。EPSSの十進文字列はxsd:decimalへ変換して数値比較する。CVSSは評価元別に表示する。教材の判定と実在する公開情報を区別し、EPSS日付と出典を保持する。

GET/HEADの完全一致だけで既存の固定公開リソースとして配信。利用者の任意クエリ、入力パラメータによる実行、SERVICE、FROM、更新、外部コンテキスト、監査DBへのアクセスを提供しない。HTTPリクエストごとのSPARQL実行もない。汎用SPARQL Protocolエンドポイントではない。外部ツールでは2つの版固定Turtleを同じデフォルトグラフに読み込み、.rqを実行して再現できる。CSPは固定CSSハッシュのみ許可し、スクリプト・接続は許可しない。既存データセット、URI、通常の認証を維持。CIで全結果の期待値、再実行との一致、固定公開境界、リンクを検証する。新規Cloud Shell設定なし。本番表示は別途確認。

仕様: https://www.w3.org/TR/sparql11-query/

## 公開ページの統一UI

/lod を公開教材の総合入口として再構成。設定教材、脆弱性教材、両方の探索画面、SPARQL LABの5ページで共通のダークテーマと現在位置付きナビゲーションを使用する。比較表は状態ごとに文字・色で区別し、狭い画面で横スクロール可能。ダウンロード・DCAT・語彙へのリンクを明示。固定CSSのCSPハッシュを使用し、探索ページだけ固定スクリプトを許可する。外部スタイル・フォント・APIへの自動接続なし。既存公開パス、RDF、クエリ、通常の認証は変更しない。共通ナビゲーション、リンク、CSPの回帰テストを追加。本番ブラウザ・スマートフォンでの表示は別途確認する。

## LOD USE CASES

`/lod/use-cases` は公開教材の3つの活用事例（修正前後の比較、CVSS/EPSS/KEVによる優先順位の検討、CWE/CVEから参照ルール・独自対策提案への追跡）を案内する。既存の6つのSPARQL Results JSONと固定の脆弱性教材のKEV記録から起動時にHTMLを生成する。追加クエリ実行や外部通信なし。クエリ・結果・版固定Turtle・個別URIへのリンクを提供。データセット自体、既存URI、認証は変更しない。公開は固定GET/HEAD経路のみ。実サイトの安全性、実際の悪用、対策効果を保証しない。ブラウザでの表示確認は別途必要。
