# ZAP OFFLINE LAB — 本番統合前の隔離検証

GitHub Actions専用の実験。Cloud RunやWebAuditにZAPを導入しない。従来の許可ホスト・GET最大2回・専用Job・機密保持・料金設定は変更しない。

## 実行方法

Actionsの **ZAP Offline Lab** ワークフローで固定の架空HARを自動生成する。関連ファイルのPR・mainへのpushで実行し、マージ後は手動実行も可能。ユーザーのURL・HAR・認証情報は受け付けない。通常のTest CodeAuditとは別のワークフローなので、既存の自動デプロイを止めるゲートにはならない。

ZAP Automation FrameworkのimportジョブでHARを読み込み、sendRequests=false、maxMessages=2とする。passiveScan-waitで待ち、traditional-jsonを生成。Spider、requestor、Active Scan、ブラウザ実行はなし。架空ホストは.invalid。実サイトへの接続・再送・探索は行わない。

コンテナはDocker network none、cap-drop ALL、no-new-privileges、CPU2、メモリ2GiB、PID上限512、外部タイムアウト240秒。入力は読み取り専用、専用一時出力だけ書き込み可能。クラウドSecret、サービスアカウント、Dockerソケットは渡さない。イメージは隔離前に公式stableを取得し、その実行のdigestを記録して使用する。stableタグは更新されるため、実行間の厳密な版固定はまだ行っていない。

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
