# CodeAudit+ v2.0

公開ソースコードとWebサイトの安全設定を確認し、公開脆弱性データと照合するアプリです。

https://codeaudit-331230486346.asia-northeast1.run.app/

| 機能 | 対象 | 特徴 |
|---|---|---|
| CODE AUDIT | GitHub公開リポジトリ | Gitleaks・Semgrep CE・TrivyとGeminiによる静的解析 |
| PUBLIC AUDIT | 公開HTTPSトップページ | 確認コード不要、通常GET 1回の限定チェック |
| WEB AUDIT | 管理者が許可したHTTPSトップページ | 確認ファイル照合、ZAPパッシブ解析、公開データ照合、設定時のGemini提案 |

AUDIT HISTORYと公開LOD教材の提供は廃止しました。旧 /lod・/id・/vocab 配下は410を返します。個別監査結果のJSON・JSON-LD・Turtle保存と関係グラフは利用できます。監査結果を自動公開しません。

## WebAuditの90日間再利用コード

1. 許可済みホストの確認コードを発行します。
2. 確認ファイルを指定URLで配信します。
3. 「90日間再利用コードを保存」でJSONを手元へ保存します。
4. 後日はそのJSONを画面から読み込み、範囲へ同意して再検査します。

再利用コードは発行から90日間。読み込みで期限は延長しません。ホスト・署名・期限・検査範囲をサーバーで検証し、各検査で確認ファイルを照合します。旧範囲のコードは再発行してください。再利用JSONは公開せず手元に保管します。監査結果の閲覧期限は別途最大24時間です。

## Web系検査とオープンデータ

HTTPS・TLS・HTTP、HSTS・CSP・フレーム制御・nosniff・Cookie属性、UTF-8/非圧縮/256KiB以下のHTMLを限定確認します。巡回、ログイン、フォーム送信、JavaScript実行、攻撃的検査は行いません。公開IPv4検証・接続先固定・TLS証明書検証・リダイレクト拒否を使用します。

OSVへ最大3組のライブラリ名・版、NVD/FIRST EPSSへ最大10件のCVEを照会します。KEV情報はNVD経由、CWE/D3FENDは参考分類です。WebAuditではjquery/bootstrap/lodash/moment/axiosの名前・版とCVE番号を任意補足できます。手動指定は未検証候補であり、実在する脆弱性とは断定しません。取得不能・未掲載・候補なしは区別します。

Geminiは専用Jobの CODEAUDIT_WEB_AUDIT_AI_ENABLED と GEMINI_API_KEY が必要です。既存候補から改善の優先順位を選び、固定の日本語改善案を提示します。サイトURL・本文・Cookie値は送信せず、固定項目ID・判定・公開識別子・リスク値だけを送信します。キー不足・API失敗は未完了として表示します。

## ZAPパッシブ解析

WebAuditでは検証後に取得したトップページ応答を、ダイジェスト固定のZAPへHARとして渡します。sendRequests=false、1応答、Spider/Active Scan/ブラウザ/追加取得なし。Javaと子プロセスにはLinux seccompでconnect/sendto/sendmsg/sendmmsg/io_uring_setupを拒否します。遮断が利用できない環境ではZAPを実行しません。Secret・認証情報を子プロセス環境へ渡さず、Cookie名・値を除去し、非公開一時領域のHAR・生レポートを終了時に削除します。出力は検証したルールID・リスク区分・件数・CWE等のみ。結果は確認候補であり安全性の保証ではありません。

WebAudit専用Jobは2GiB、180秒、再試行なし。PublicAuditは従来通りZAPを起動しません。両機能でホストごと1日3回、全体10回、同時1件の上限を共有します。

## 開発・配備

正本: https://github.com/KickboxerJ0322/CodeAudit
Google Cloud: jumpeicloud / asia-northeast1。Cloud Run・専用Jobs・Firestoreを使用します。mainのCI成功後に既存ワークフローで配備。手動DEPLOY確認も維持します。ZAP実機と通信遮断のコンテナテストをCI・Cloud Buildで実行します。

Gemini未設定の場合は、管理者が専用workerに codeaudit-gemini-key のSecret読み取り権限を付与し、専用Jobへ GEMINI_API_KEY の参照と CODEAUDIT_WEB_AUDIT_AI_ENABLED=true を設定してください。Secret値をコードに保存しません。

## ライセンス

プログラムはMIT。外部データと依存ソフトウェアは各提供元の利用条件に従います。廃止した独自教材の既存CC BY 4.0指定は過去の配布物について維持します。利用者の監査結果を公開ライセンスの対象にはしません。

## ZAPの詳細と日次使用回数

新しいZAP結果は細分類のalertRefごとに区別し、日本語の指摘名・説明・改善案、重要度・確信度・件数・公式参照を画面とJSON/JSON-LD/Turtleに出力します。日本語説明はCodeAudit独自の案内です。未登録ルールはその旨を表示し、過去のレポートの詳細を推測して補いません。生の応答、ZAPの証拠文字列、Cookie等は出力しません。

PublicAudit/WebAuditの画面には、同じ専用DBの受付カウンターを使ったサービス全体（10回/日）と入力ホスト（3回/日）の使用回数・残り回数を表示します。失敗も含む受付数であり、両機能は上限を共有します。日本時間0時で集計日が変わり、30秒ごと・開始後・完了後・手動操作で再取得します。取得失敗時に0回と表示しません。 /api/public/usage と /api/web/usage は読み取り専用で、対象への通信や監査起動は行いません。

## 共通のレポート保存形式

CodeAudit・PublicAudit・WebAuditの実結果と画面サンプルは、Markdown（.md）、JSON（.json）、JSON-LD（.jsonld）、Turtle（.ttl）に対応します。実結果のダウンロードAPIはformat=markdown/json/jsonld/ttlを受け付け、既存の閲覧トークン・期限を全形式に適用します。Markdownは日本語の文字化けを避けるUTF-8 BOM付き、JSON系・TurtleはBOMなしです。

Web系Markdownには個別判定、改善案、ZAP詳細、OSV、CVSS/EPSS/KEV、Gemini、防御技術、未検査・限界を記載します。CodeAuditのJSON-LDは指摘と明示的なCVE/CWE識別子を関連付け、原本JSONをJSONリテラルとして保持します。Turtleはサーバー内の固定コンテキストだけでJSON-LDと同じRDFを生成します。外部コンテキスト取得や追加の監査・AI実行は行いません。サンプルは架空・未実行と明記します。

INFOは3機能それぞれの対象・確認できること・利用例・限界を説明するパネルと、共通保存形式の案内に整理しました。
