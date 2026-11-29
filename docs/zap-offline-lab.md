# ZAP OFFLINE LAB — 本番統合前の隔離検証

GitHub Actions専用の実験。Cloud RunやWebAuditにZAPを導入しない。従来の許可ホスト・GET最大2回・専用Job・機密保持・料金設定は変更しない。

## 実行方法

Actionsの **ZAP Offline Lab** ワークフローで固定の架空HARを自動生成する。関連ファイルのPR・mainへのpushで実行し、マージ後は手動実行も可能。ユーザーのURL・HAR・認証情報は受け付けない。通常のTest CodeAuditとは別のワークフローなので、既存の自動デプロイを止めるゲートにはならない。

ZAP Automation FrameworkのimportジョブでHARを読み込み、sendRequests=false、maxMessages=2とする。passiveScan-waitで待ち、traditional-jsonを生成。Spider、requestor、Active Scan、ブラウザ実行はなし。架空ホストは.invalid。実サイトへの接続・再送・探索は行わない。

コンテナはDocker network none、cap-drop ALL、no-new-privileges、CPU2、メモリ2GiB、PID上限512、外部タイムアウト240秒。入力は読み取り専用、専用一時出力だけ書き込み可能。クラウドSecret、サービスアカウント、Dockerソケットは渡さない。イメージは成功したrun 46212999189で取得したdigest sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af に固定し、隔離前に取得する。更新時はdigestをレビューして再検証する。

## 検証内容

固定GET応答2件を作成し、/beforeではCSPとnosniffを欠かし、/afterでは設定済みとする。実ZAP結果の10038-1、10021が/beforeだけを指摘することを確認する。条件を満たさない場合は失敗。既存ZAP IMPORTのパーサーとRDF出力も使用。成功した場合のみ、検証した2種類のルールに限定した取り込み用JSON・JSON-LD・Turtle・実行来歴をActions artifactへ保存（7日）。元のZAP生レポートはアップロードしない。全ZAPルールや実サイトの安全性を確認するものではない。ZAP IMPORTでは取り込み・未検証と表示する。

## 本番統合の条件

実サイトのHTTP記録を扱う前に、強制的な出口遮断（クラウドメタデータサービスへの到達も含む）、機密情報除外、入力・出力制限、Jobの時間・コスト、検証済みイメージdigest固定、ライセンス、失敗状態、検査範囲への同意を確認する。Cloud RunにDocker network noneをそのまま適用できるわけではない。本番自動実行は未実装。

公式資料:
- https://www.zaproxy.org/docs/desktop/addons/import-export/automation/
- https://www.zaproxy.org/docs/desktop/addons/automation-framework/job-pscanwait/
- https://www.zaproxy.org/docs/desktop/addons/report-generation/automation/
- https://www.zaproxy.org/docs/docker/about/
- https://www.zaproxy.org/docs/alerts/10021/
- https://www.zaproxy.org/docs/alerts/10038-1/

## ZAP HANDOFF（ブラウザ内の限定再構成）

WEB AUDITの結果から、既知のルール版https-root-1.6、成功HTTP応答、verificationとhttpのpass、CSP/nosniffそれぞれ一意のpass/review判定を満たす場合のみ、架空HARを保存できる。実際のURL、時刻、HTTPステータス、ヘッダー値、Cookie、HTML、監査ID、閲覧トークン等をコピーしない。予約.invalidホストと固定の応答に2判定を反映するだけであり、実通信の匿名化・復元ではない。その他の値・ZAPアラートは実監査の根拠にできない。再構成結果も非公開で扱う。CIは同じTypeScript変換関数で架空の修正前後HARを生成し、ZAPで2ルールの整合性のみを検証する。従来のPython固定fixtureは比較用の回帰テストとして残す。実利用者のファイルはCIへアップロードしない。本番ZAP実行、実応答の追加検査、独立した検証、外部通信の追加は未実装。
