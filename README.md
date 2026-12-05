# CodeAudit

**コードとWebサイトの安全設定を確認し、公開セキュリティデータと結び付ける監査・LOD学習アプリです。**

- [CodeAudit（監査画面）](https://codeaudit-331230486346.asia-northeast1.run.app/) — Basic認証なしで利用できます。
- [公開LOD教材](https://codeaudit-331230486346.asia-northeast1.run.app/lod) · [OPEN LOD EXPLORER](https://codeaudit-331230486346.asia-northeast1.run.app/lod/explore) — 認証不要の教材専用ページです。公開LODトップから両教材、データ探索、SPARQL LAB、[LOD USE CASES](https://codeaudit-331230486346.asia-northeast1.run.app/lod/use-cases)、データダウンロードに移動できます。活用事例では設定改善・優先順位の検討・根拠追跡を、既存SPARQL結果と個別URIを使って説明します。

ブラウザで利用します。利用者自身のAPIキーやソフトの導入は不要です。監査画面は一般公開し、個別の監査結果は閲覧トークンで保護します。公開教材とは分離しています。稼働状況・設定・利用上限は実際の環境に依存します。

## 機能一覧

| 機能 | 内容 | 出力 |
|---|---|---|
| CODE AUDIT | 公開GitHubリポジトリの静的解析・任意AI分析 | JSON / Markdown |
| PUBLIC AUDIT | 確認コード不要の公開HTTPSトップページ限定チェック | JSON / JSON-LD / Turtle |
| WEB AUDIT | 管理権限を確認したHTTPSサイトの限定検査・公開データ照合 | JSON / JSON-LD / Turtle |
| ZAP IMPORT | 別途取得したZAP Traditional JSONの限定取込 | JSON-LD / Turtle |
| AUDIT HISTORY | 手元の監査結果の時系列比較・一括要約 | JSON-LD / Turtle |
| LOD RELATIONSHIP GRAPH | 記録済みのデータ関係をたどる | 画面表示 |
| OPEN LOD DATASET / EXPLORER | 架空教材の公開・検索・関係探索 | JSON-LD / Turtle / 個別URI |

## CODE AUDIT：ソースコードを調べる

1. 公開GitHubリポジトリのURL（例：`https://github.com/KickboxerJ0322/rain-map`）を入力。
2. 監査を開始し、GitHub取得、静的解析、Gemini全体分析、レポート生成を確認。
3. 指摘内容・対象ファイル・行番号・根拠・修正方法を確認し、JSONまたはMarkdownを保存。

Gitleaksは秘密情報らしい値、Semgrepは危険なコードの書き方、Trivyは依存関係・構成の既知の問題を調べます。Gemini 3.5 Flash-Liteは対象テキストを分割分析し、横断統合と必要に応じた追加調査を行います。AI指摘の位置・引用を実在コードと照合します。除外・失敗・未検査はレポートに記録します。コード・インストールスクリプト・コンテナイメージは実行しません。非公開リポジトリ・Git履歴・コンテナ実体は対象外です。

## PUBLIC AUDIT：公開情報を確認する

PUBLIC AUDITはCODE AUDITとWEB AUDITの間にあります。確認コード・確認ファイルの配置は不要です。公開HTTPSのホストURLを入力し、範囲を確認して開始します。パス・クエリ・ポート・認証付きURLは受け付けません。

対象への通信はトップページの通常GET 1回のみ。公開IPv4検証・接続先固定・TLS検証を使用し、非公開IP、リダイレクト追跡、巡回、ログイン、フォーム送信、JavaScript実行、攻撃的検査を行いません。サイトの利用条件を尊重してください。確認コード不要であることは、あらゆる対象・用途への法的許可を保証しません。

既存のOSV・NVD・FIRST EPSS照合、NVD経由KEV参照、CWE/D3FEND参考分類を利用。Geminiは専用Jobの既存AI設定が有効な場合だけ、既存候補の優先順位と固定の日本語改善案を提示します。自由なAI総合診断ではありません。版を特定できないライブラリは照合対象外で、脆弱性や安全性を断定しません。

専用WebAudit JobとFirestoreを再利用し、WebAuditと合算して対象ホストごと1日3回、全体1日10回、同時1件。結果は閲覧トークンで保護し最大24時間、JSON/JSON-LD/Turtleで非公開保存できます。自動公開しません。WebAuditの許可ホスト・確認ファイル方式は維持します。PublicAuditも既存WebAudit実行基盤が有効な場合に受付し、CODEAUDIT_PUBLIC_AUDIT_ENABLED=falseをAPI・Jobに設定すれば個別停止できます。新規IAM・DB・Jobは不要です。

## WEB AUDIT：Webサイトの限定検査

管理者の許可ホスト登録、専用Cloud Run JobとFirestoreが必要です。管理権限の確認は法的・契約上の許可の代わりにはなりません。

1. 管理者から明示的な検査許可を得て、登録済みHTTPSホストを入力。
2. 確認コードを発行し、確認ファイルを指定URLに配置（GitHubへの保存だけでは不可）。
3. 画面を維持したまま検査範囲へ同意し、検査開始。
4. 項目別判定、公開脆弱性候補、対策提案を確認し、JSON・JSON-LD・Turtleを保存。

対象サイトへの通信は確認ファイルとトップページのGET最大2回。リダイレクト追跡、巡回、ログイン、フォーム送信、JavaScript実行、攻撃的検査は行いません。

| 検査・データ | 内容 |
|---|---|
| HTTPS / TLS / HTTP | 証明書・接続・応答状態 |
| ヘッダー・Cookie | HSTS、CSP、nosniff、フレーム制御、Cookie属性 |
| HTML | 最大256KiBの限定静的解析。HTTP参照、フォーム送信先、SRI属性 |
| JavaScript | 対応CDNの明示バージョン候補（jQuery、Bootstrap、Lodash、Moment、Axios） |
| OSV / CVE / GHSA | 最大3組のnpm名・版でアドバイザリ照合 |
| NVD / CVSS / EPSS / KEV | 最大10 CVEの公開情報。KEVはNVD経由 |
| Gemini | 管理者が有効化した場合だけ既存改善候補の優先順位を提案 |
| MITRE CWE / D3FEND | 参考分類、独自の防御技術対応表 |

参照候補から実際のライブラリの実体・利用状況・悪用可能性は確定しません。CVSS・EPSS・KEVはサイト固有のリスクを証明しません。対象URL・HTML本文・Cookie値は外部脆弱性APIやGeminiへ送信しません。詳細は[WebAudit仕様](docs/web-audit.md)と[D3FEND対応表](docs/d3fend-crosswalk.md)。

## ZAP IMPORT / AUDIT HISTORY

ZAP IMPORTは管理者の許可を得て別途取得したTraditional JSONをブラウザ内で処理し、対応するパッシブルール14種類を参考分類と関連付けます。WEB AUDITのZAP HANDOFFでは、記録済みCSP・nosniff判定だけを架空HARに再構成できます。元のURL・ヘッダー値・HTML・認証情報は出力しません。独立した再検査ではありません。クラウドでZAP本体を自動実行する機能は未実装です。開発用の [ZAP OFFLINE LAB](docs/zap-offline-lab.md) では、ネットワーク遮断CIで固定の架空HARを自動解析し、取り込み・LOD出力を検証します。実サイトには接続しません。

AUDIT HISTORYではCODE AUDITのJSON、WEB AUDITのJSON・JSON-LDを最大20件読み込みます（1件2MiB、一括10MiB）。同じ対象・ルール版・項目集合・完了状態のWebAuditだけ個別判定を比較します。履歴は要約であり、元レポート全文の統合ではありません。元ファイルを保存してください。Turtle・一括履歴・ZAP出力の再取込は未対応です。

読み込んだデータはブラウザ内メモリのみで扱い、サーバーに送信しません。画面内のタブ移動では保持しますが、ページ再読み込み・終了で消えます。履歴は消去ボタンでも削除できます。詳細は[履歴・LOD設計](docs/audit-history-lod.md)と[ZAP IMPORT](docs/zap-import.md)。

## 公開LOD教材（CC BY 4.0）

架空のHTTP応答4種類、7検査ルール、28期待観測、配布メタデータを含む42 RDFリソースを公開します。探索画面ではこれらと外部参照先7件を検索できます。実サイトの監査結果や個人情報は含みません。

| リソース | URL |
|---|---|
| 教材比較 | [/lod](https://codeaudit-331230486346.asia-northeast1.run.app/lod) |
| 検索・探索 | [/lod/explore](https://codeaudit-331230486346.asia-northeast1.run.app/lod/explore) |
| JSON-LD | [/lod/v1/dataset.jsonld](https://codeaudit-331230486346.asia-northeast1.run.app/lod/v1/dataset.jsonld) |
| Turtle | [/lod/v1/dataset.ttl](https://codeaudit-331230486346.asia-northeast1.run.app/lod/v1/dataset.ttl) |
| DCAT | [/id/dataset/header-education-v1](https://codeaudit-331230486346.asia-northeast1.run.app/id/dataset/header-education-v1) |
| 語彙 | [/vocab](https://codeaudit-331230486346.asia-northeast1.run.app/vocab) |

データはDCAT、DCTERMS、Schema.org、PROV-O、RDFS、OWLと独自語彙を使用。CWE/D3FENDへの関係は独自の参考付けであり、公式の直接対応や防御効果の保証ではありません。公開データと監査DBは分離しています。固定のSPARQL SELECT例に対応します。任意SPARQLや外部RDFの自動取得は未実装です。詳細は[公開LOD仕様](docs/public-lod.md)。

### 公開脆弱性連携教材（第2データセット）

[教材](https://codeaudit-331230486346.asia-northeast1.run.app/lod/risk) · [探索](https://codeaudit-331230486346.asia-northeast1.run.app/lod/risk/explore) · [JSON-LD](https://codeaudit-331230486346.asia-northeast1.run.app/lod/risk/v1/dataset.jsonld) · [Turtle](https://codeaudit-331230486346.asia-northeast1.run.app/lod/risk/v1/dataset.ttl)

既存のヘッダー教材と別に、架空のjQuery参照例とCVE-2020-11022の公開情報を結び付ける教材を追加。12の教材RDFリソース・9の外部参照先。OSVの対象範囲、NIST/OSVのCVSS、2026-11-26のFIRST EPSS、NVD経由のKEV掲載情報、D3FENDの独自提案を出典付きで区別。現時点のリスク評価ではありません。既存のv1 URIとデータは維持します。

### SPARQL LAB

[SPARQL LAB](https://codeaudit-331230486346.asia-northeast1.run.app/lod/sparql) では公開教材2データセットに対してRDFLibで実行した6つのSELECT例と結果を表示します。クエリ原文（.rq）とSPARQL Results JSONを取得できます。起動時の固定結果を配信する読み取り専用教材で、任意クエリの受付・外部問い合わせ・監査DB検索は行いません。

## 利用制限と保存

以下はリポジトリで定義されている既定値・配備設定です。実稼働時の設定は管理者と画面表示で確認してください。

| 項目 | CODE AUDIT | WEB AUDIT |
|---|---|---|
| 日次上限 | 20回/接続元ネットワーク | 3回/ホスト、全体10回 |
| 同時実行 | 全体2件 | 全体1件 |
| 対象 | 公開GitHub、20MB、2,000ファイル、1ファイル512,000バイト | 許可済みHTTPSホスト、トップページのみ |
| 時間 | 13分の処理上限 | 60秒の処理設定＋30秒の受付期限余裕、Job上限は配備設定を参照 |
| AI | 720,000トークン・64生成・4 USDの費用判定上限 | 任意有効化、入力3,000トークン・出力512・生成1回 |
| 結果 | 最大24時間・非公開 | 最大24時間・非公開 |

CODE AUDITの日次予算既定80 USD、配備時の保守的な単価5 USD/100万トークンで受付時に予算を予約します。実際の請求や無料枠を保証しません。Gemini料金は[公式料金表](https://ai.google.dev/gemini-api/docs/pricing)を確認してください。WebAuditのAIは別設定であり、コード監査の予算予約とは独立です。

閲覧トークンはブラウザのメモリにのみ保持し、永続保存しません。ページ再読み込み・終了前に必ず必要なレポートをダウンロードしてください。サンプルは架空データです。指摘ゼロ・監査完了は安全性の保証ではありません。

## 開発・運用

React / TypeScript、FastAPI、Cloud Run、専用Cloud Run Jobs、Firestore、Secret Manager、GitHub Actions、Cloud Build。mainのCI成功後に自動デプロイ。手動デプロイはDEPLOY確認が必要です。WIFを使い、長期サービスアカウントキーを保存しません。既存WebAudit許可設定はデプロイ時に一致確認できた場合のみ維持します。

[設計](docs/architecture.md) · [セキュリティ](docs/security.md) · [デプロイ](docs/deployment.md) · [テスト履歴](docs/testing.md) · [依存ライセンス](docs/dependencies.md)

## 本番配備後の確認

デプロイ後に別Jobの読み取り専用スモークテストを実行する設計です。公開LOD・配布ファイル・SPARQL結果・認証境界を確認します。監査の起動や認証情報の使用はありません。手動確認は [CodeAudit Production Smoke](https://github.com/KickboxerJ0322/CodeAudit/actions/workflows/production-smoke.yml)（mainと本番が一致している場合）から実行できます。詳細は[テスト手順](docs/testing.md)を参照してください。

## ライセンス

プログラムはMIT。独自公開教材・対応表・公開用語彙はCC BY 4.0（CodeAudit contributors、データセットURI、ライセンス、変更の明示）。外部参照データには各提供元の条件が適用されます。利用者の監査結果は公開ライセンスの対象ではありません。
