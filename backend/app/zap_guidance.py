"""CodeAudit-authored Japanese guidance keyed by stable ZAP alert references.
Never expose raw alert text, evidence, cookies, response bodies or URLs.
"""
RISK_LABELS = {0:"情報",1:"低",2:"中",3:"高"}
CONFIDENCE_LABELS = {0:"誤検知候補",1:"低",2:"中",3:"高",4:"確認済み"}
# (English fixed name, Japanese title, explanation, remediation)
CATALOG = {
 "10015": ("Re-examine Cache-control Directives","キャッシュ制御の見直し",
   "ブラウザや中継サーバーに応答を保存させる設定の確認候補です。公開情報のキャッシュは適切な場合があります。",
   "ログイン後や機密情報を含む応答にはCache-Control: no-storeを検討します。公開ページは更新頻度に合う保存期間を設定してください。一律にキャッシュを禁止する必要はありません。"),
 "10021": ("X-Content-Type-Options Header Missing","MIME型の保護ヘッダー不足",
   "ブラウザによるContent-Typeの推測を抑えるnosniff設定を確認する指摘です。",
   "応答のContent-Typeを正しく設定し、X-Content-Type-Options: nosniffを付けて表示を確認してください。"),
 "10038-1": ("Content Security Policy (CSP) Header Not Set","CSPヘッダーが未設定",
   "読み込めるスクリプト等を制限するContent-Security-Policyを確認できない候補です。",
   "必要な配信元を整理してCSPを設定します。Report-Onlyで影響を調べ、動作確認後に強制ポリシーへ移行してください。"),
 "10055-1": ("CSP: X-Content-Security-Policy","旧式のCSPヘッダー",
   "旧式のX-Content-Security-Policyに関する指摘です。",
   "標準のContent-Security-Policyへ移行し、対応ブラウザで動作確認してください。"),
 "10055-2": ("CSP: X-WebKit-CSP","旧式のWebKit向けCSP",
   "旧式のX-WebKit-CSPに関する指摘です。",
   "標準のContent-Security-Policyへ移行してください。"),
 "10055-3": ("CSP: Notices","CSP設定に関する補足・見直し候補",
   "CSPの記述やブラウザでの解釈についての補足です。これだけで悪用可能な脆弱性とは判断できません。",
   "必要な配信元と各ディレクティブの用途を整理し、現在のCSPをブラウザで確認してください。"),
 "10055-4": ("CSP: Wildcard Directive","CSPの許可範囲が広い",
   "ワイルドカード等で読み込み元を広く許可している可能性があります。",
   "必要なオリジンを明示し、不要なワイルドカードを狭めてから動作確認してください。"),
 "10055-5": ("CSP: script-src unsafe-inline","インラインスクリプトを広く許可",
   "script-srcのunsafe-inlineにより、スクリプト実行の制限が弱くなる可能性があります。",
   "外部ファイル化やnonce・ハッシュを検討し、unsafe-inlineを減らしてください。画面の動作確認が必要です。"),
 "10055-6": ("CSP: style-src unsafe-inline","インラインスタイルを広く許可",
   "style-srcでunsafe-inlineを許可している可能性があります。スクリプトの許可とは区別して判断します。",
   "スタイルの外部ファイル化やnonce・ハッシュを検討し、表示への影響を確認してください。"),
 "10055-7": ("CSP: script-src unsafe-hashes","スクリプトのunsafe-hashes設定",
   "unsafe-hashesによるスクリプト許可範囲の確認候補です。",
   "イベントハンドラーの外部ファイル化を検討し、必要なハッシュだけを許可してください。"),
 "10055-8": ("CSP: style-src unsafe-hashes","スタイルのunsafe-hashes設定",
   "unsafe-hashesによるスタイル許可範囲の確認候補です。",
   "不要なインラインスタイルを整理し、必要なハッシュだけを許可してください。"),
 "10055-9": ("CSP: Malformed Policy (Non-ASCII)","CSPの書式・文字の問題",
   "非ASCII文字等によりCSPが意図通り解釈されない可能性があります。",
   "全角記号や引用符を確認し、CSPとして有効なASCII形式へ修正してください。"),
 "10055-10": ("CSP: script-src unsafe-eval","文字列をコードとして評価する処理を許可",
   "unsafe-evalは文字列からのコード実行を許可するため、CSPの防御が弱くなる可能性があります。",
   "eval等を必要としない実装・ライブラリへ変更し、unsafe-evalを除去できるか確認してください。"),
 "10055-11": ("CSP: Meta Policy Invalid Directive","metaタグのCSPで無効な指定",
   "metaタグでは有効にならないCSPディレクティブに関する指摘です。",
   "必要なポリシーをHTTPのContent-Security-Policyヘッダーで配信してください。"),
 "10055-13": ("CSP: Failure to Define Directive with No Fallback","CSPの個別ディレクティブが不足",
   "default-srcで代替されないディレクティブが未指定で、意図した制限がかからない可能性があります。",
   "form-action、frame-ancestors等、default-srcで代替されない指定について、用途に応じたポリシーを明示してください。"),
 "10055-14": ("CSP: script-src wasm-unsafe-eval","WebAssemblyの動的コンパイルを許可",
   "wasm-unsafe-evalを許可する必要があるかの確認候補です。",
   "WebAssemblyを利用しているか確認し、不要であれば許可を除去してください。"),
}
# Some older ZAP versions use a different numeric suffix; preserve their actual
# reference while identifying fixed, known English names without storing raw text.
BY_NAME = {v[0]:v for v in CATALOG.values()}
REF_BY_NAME = {v[0]:k for k,v in CATALOG.items()}
def describe(reference, plugin, name, risk, confidence):
    row = CATALOG.get(reference) or BY_NAME.get(name)
    if row:
        _, title, description, remediation = row
    elif plugin == "10055":
        title = "CSPポリシーの確認候補"
        description = "CSPの設定内容に関する指摘です。細分類を特定できないため、危険性は断定できません。"
        remediation = "表示したルール参照先と実際のCSPを確認し、必要な配信元・機能だけを許可してください。"
    else:
        title = "ZAPルール "+reference+" の確認候補"
        description = "このルールの日本語詳細は未登録です。ZAP公式資料で内容を確認してください。"
        remediation = "公式ルールの説明と対象の用途を照合し、対応の要否を判断してください。"
    return {"title":title,"description":description,"remediation":remediation,
            "risk_label":RISK_LABELS[risk],"confidence_label":CONFIDENCE_LABELS[confidence]}
