import { useEffect, useState } from 'react';
import { validRepository } from './repository';
import {downloadSample} from './sampleExports';
import AuditView, { type Ticket } from './AuditView';
import WebAudit from './WebAudit';
import ReportDownloads, { ReportFormatsInfo } from './ReportDownloads';

type Limits = { daily_limit: number; concurrency: number; timeout_seconds: number; max_repository_mb: number; retention_hours: number; accepting_audits: boolean; ai_configured: boolean; tools_available: Record<string, boolean>; tools_scope?: string; ai_max_total_tokens: number; ai_max_cost_usd: number; daily_budget_usd: number };
type Usage = { used_today: number; remaining_today: number; reserved_budget_usd: number; active_audits: number; next_audit_reservation_usd: number; can_start: boolean; block_reason: string; block_code: string; day_jst: string; identity_scope: string };
const steps = ['GitHub取得', '静的解析', 'Gemini全体分析', 'レポート生成'];
export default function App() {
  const [view, setView] = useState<'home' | 'progress' | 'report' | 'audit' | 'info' | 'web' | 'public'>('home');
  const [ticket, setTicket] = useState<Ticket>();
  const [publicVisited, setPublicVisited] = useState(false);
  const [webVisited, setWebVisited] = useState(false);
  // Retain private in-memory state across in-app navigation only. No persistence.
  useEffect(() => { if (view === 'public') setPublicVisited(true); if (view === 'web') setWebVisited(true); }, [view]);
  const [url, setUrl] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [limits, setLimits] = useState<Limits>();
  const [usage, setUsage] = useState<Usage>();
  useEffect(() => { const controller = new AbortController(); const refresh = () => fetch('/api/usage', { signal: controller.signal }).then(r => { if (!r.ok) throw Error(); return r.json(); }).then(setUsage).catch(() => {}); refresh(); const interval = setInterval(refresh, 30000); return () => { clearInterval(interval); controller.abort(); }; }, []);
  useEffect(() => { const controller = new AbortController(); fetch('/api/limits', { signal: controller.signal }).then(r => { if (!r.ok) throw Error(); return r.json(); }).then(setLimits).catch(() => {}); return () => controller.abort(); }, []);
  async function start(e: React.FormEvent) {
    e.preventDefault(); setError('');
    if (!validRepository(url.trim())) { setError('https://github.com/所有者/リポジトリ名 の形式で入力してください。'); return; }
    setBusy(true);
    try { const r = await fetch('/api/audits', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ repository_url: url.trim() }), signal: AbortSignal.timeout(20000) }); const body = await r.json(); if (!r.ok) { setError(typeof body.detail === 'string' ? body.detail : '入力内容を確認してください。'); } else { setTicket(body); setView('audit'); } }
    catch { setError('APIに接続できません。バックエンドの起動を確認してください。'); }
    finally { setBusy(false); fetch('/api/usage').then(r => r.ok ? r.json() : null).then(v => { if (v) setUsage(v); }).catch(() => {}); }
  }
  return <div className="shell">
    <header><button className="brand" onClick={() => setView('home')} aria-label="CodeAudit+ ホーム"><span className="brand-icon">&lt;/&gt;</span>Code<span>Audit+</span></button><div className="header-actions"><span className="header-note"><span className="dot"/> SECURITY AUDIT · v2.0</span><button className="secondary" onClick={() => setView("info")}>INFO</button></div></header>
    <main>
      {(view === 'home' || view === 'public' || view === 'web') && <nav aria-label="監査モード" className="actions audit-modes"><button type="button" className="audit-mode" aria-pressed={view === 'home'} onClick={() => setView('home')}>CODE AUDIT</button><button type="button" className="audit-mode" aria-pressed={view === 'public'} onClick={() => setView('public')}>PUBLIC AUDIT</button><button type="button" className="audit-mode" aria-pressed={view === 'web'} onClick={() => setView('web')}>WEB AUDIT</button></nav>}
      {(publicVisited || view === 'public') && <div className="retained-view" hidden={view !== 'public'}><WebAudit publicMode /></div>}
      {(webVisited || view === 'web') && <div className="retained-view" hidden={view !== 'web'}><WebAudit /></div>}
      {view === 'public' || view === 'web' ? null : view === 'home' ? <>
        <section className="input-card"><form onSubmit={start}><label htmlFor="repository">GitHubリポジトリURL</label><div className="input-row"><input id="repository" type="url" placeholder="https://github.com/owner/repository" value={url} onChange={e => setUrl(e.target.value)} aria-describedby="input-help input-error" required maxLength={300}/><button className="primary" disabled={busy || limits?.accepting_audits === false || usage?.can_start === false}>{busy ? '確認中…' : '監査開始 →'}</button></div><p id="input-help" className="muted">コードは実行しません · 取得と解析には時間がかかります</p><p id="input-error" role="alert" className="error">{error}</p></form><button className="example" onClick={() => { setUrl('https://github.com/KickboxerJ0322/rain-map'); setError(''); }}>rain-map のURLを入力 ↗</button>{ticket && <button className="secondary" onClick={() => setView('audit')}>前の監査に戻る</button>}</section>
        <section className="bottom-grid"><article className="panel"><h2>無料利用の上限と現在の利用状況</h2>{limits ? <div className="limits"><span><strong>{limits.daily_limit}回</strong> / 日・利用者</span><span><strong>{limits.max_repository_mb}MB</strong> / リポジトリ</span><span><strong>{limits.timeout_seconds / 60}分</strong> / 監査</span><span><strong>{limits.concurrency}件</strong> / 同時監査</span></div> : <p className="muted">API未接続。設定上限はバックエンド起動後に表示します。</p>}{limits && <div className="usage-summary"><p><strong>本日の利用：{usage ? `${usage.used_today} / ${limits.daily_limit}回` : '取得中'}</strong>（残り{usage ? usage.remaining_today + '回' : '未取得'}）</p><p role="status"><strong>受付状態：{usage ? (usage.can_start ? '受付可能' : '受付不可') : '確認中'}</strong>{usage && !usage.can_start ? ` — ${usage.block_reason}` : ''}</p><p>判定日（日本時間）：{usage?.day_jst ?? '取得中'}</p><p>現在の同時監査：{usage ? `${usage.active_audits} / ${limits.concurrency}件` : '取得中'}</p><p>AIの1監査上限：{limits.ai_max_total_tokens.toLocaleString()}トークン / ${limits.ai_max_cost_usd.toFixed(2)} USD</p><p>本日のAI予算予約額：{usage ? `${usage.reserved_budget_usd.toFixed(2)} / ${limits.daily_budget_usd.toFixed(2)} USD` : '取得中'}</p><p>次の監査に必要なAI予算予約額：{usage ? usage.next_audit_reservation_usd.toFixed(2) + ' USD' : '取得中'}</p><p className="muted">これはCodeAuditのFirestore／SQLiteが判定に使う数値です。回数はブラウザ単位ではなく、サーバーが識別する接続元ネットワーク単位です。AI予算は全利用者共通です。費用は実請求額ではなく監査受付時の予約額で、実消費トークン累計は未計測です。受付状態は取得時点の値で、他の利用者の受付により変わる場合があります。</p></div>}<p className="muted">回数制限は日本時間の午前0時に更新します。結果は{limits?.retention_hours ?? 24}時間で閲覧不可となります。同じネットワークでは回数制限を共有する場合があります。</p></article><article className="panel"><h2>画面サンプルを確認</h2><p className="muted">架空のデータで、監査の流れと日本語レポートの表示を確認できます。</p><div className="actions"><button className="secondary" onClick={() => setView('progress')}>進捗サンプル</button><button className="secondary" onClick={() => setView('report')}>結果サンプル ↗</button></div></article></section>
      </> : view === 'info' ? <><button className="back" onClick={() => setView('home')}>← ホームに戻る</button>      <div className="notice">{limits ? (!limits.accepting_audits ? '現在、監査受付を停止しています。' : `公開リポジトリを監査できます。${limits.ai_configured ? '' : ' Geminiキー未設定：AIは未検査となります。'}${limits.tools_scope === 'worker' ? ' 解析ツールはワーカーで実行し、状態をレポートに記録します。' : Object.values(limits.tools_available).every(Boolean) ? '' : ' 未導入の静的解析ツールは未検査となります。'}`) : 'APIの設定を確認中です。バックエンドが起動していることを確認してください。'}</div>
        <AuditModesInfo />
        <ReportFormatsInfo />

</> : view === 'audit' && ticket ? <><button className="back" onClick={() => setView('home')}>← ホームに戻る</button><AuditView ticket={ticket}/></> : <>
        <button className="back" onClick={() => setView('home')}>← ホームに戻る</button><div className="eyebrow">DESIGN SAMPLE · 実際の監査結果ではありません</div><h1 className="page-title">{view === 'progress' ? '監査の進捗' : '監査レポート'}</h1>
        {view === 'progress' ? <section className="panel"><p>サンプル表示です。ジョブは実行していません。</p><ol className="steps">{steps.map((s, i) => <li key={s}><span className="step-num">{i + 1}</span><strong>{s}</strong><span className="muted">未実行</span></li>)}</ol><button className="secondary" onClick={() => setView('report')}>結果の表示サンプルを見る →</button></section> : <ReportSample />}
      </>}
    </main><footer><span>CodeAudit+</span><span>検出がなくても、安全性を完全には保証しません。</span></footer>
  </div>;
}
function ReportSample() {
  return <><section className="panel report-meta"><div><h2>example / demo-repository</h2><p className="muted">架空のリポジトリ · コミットSHA：なし · 監査日時：なし</p></div><span className="badge">監査未実行</span></section><div className="severity-grid">{['重大', '高', '中', '低'].map((s, i) => <article className={`severity level-${i}`} key={s}><span>{s}</span><strong>{i === 3 ? '1' : '0'}</strong><small>サンプル件数</small></article>)}</div><section className="panel"><h2>問題の詳細</h2><span className="badge">セキュリティ改善の推奨事項</span><h3>入力値の長さに上限を設ける（架空の例）</h3><code>src/example.ts : 12</code><p>非常に長い入力を受け付けると、処理に必要なメモリや時間が増える可能性があります。</p><h3>修正方法</h3><p>入力の文字数上限を決め、サーバー側で検証します。上限を超えた場合は、利用者にわかりやすいエラーを返します。</p><p className="muted">AI確信度：なし（AI未実行） · コードの根拠：未検証 · GitHubリンク：実データがないため未表示</p></section><section className="panel"><h2>監査範囲</h2><p>分析対象：0ファイル / 除外：0ファイル。Gitleaks・Semgrep・Trivy・Geminiはすべて未実行です。</p><p className="muted">本番レポートでは「確認された問題」「設定確認が必要な問題」「セキュリティ改善の推奨事項」を分け、未検査項目と対象・除外ファイルを表示します。</p><ReportDownloads onDownload={format=>downloadSample('code',format)}/></section></>;
}

export function AuditModesInfo() {
  return <>
    <h1 className="page-title">目的に合わせて選べる、3つの監査</h1>
    <section className="panel web-audit-info"><h2>CODE AUDIT：プログラムの中身を調べる</h2>
      <p><strong>対象：</strong>GitHubで公開されているソースコードです。</p>
      <p>リポジトリのURLを入力すると、パスワードやAPIキーの置き忘れ、危険につながる書き方、使っているライブラリの既知の脆弱性を調べます。Geminiはコードの処理や設計も分析し、理由と直し方を日本語で整理します。</p>
      <p><strong>使う道具：</strong>Gitleaks・Semgrep CE・Trivy・Gemini。</p>
      <p><strong>こんなとき：</strong>公開前のコード確認や、改修すべき箇所を探したいときに。</p>
      <p className="muted">対象コードは実行しません。非公開リポジトリや実際のログイン動作は調べません。処理の失敗・未検査は結果に記録します。</p>
    </section>
    <section className="panel web-audit-info"><h2>PUBLIC AUDIT：公開ページを手軽に確認する</h2>
      <p><strong>対象：</strong>誰でも閲覧できるHTTPSサイトのトップページです。</p>
      <p>URLと検査範囲を確認して開始します。確認コードは不要です。暗号化通信、ブラウザ向けの安全設定、Cookieの保護、HTMLの記述を調べ、特定できたライブラリの名前・バージョンを公開脆弱性データと照合します。</p>
      <p><strong>こんなとき：</strong>公開中のページの安全設定を、まず確認したいときに。</p>
      <p className="muted">通常GETは1回。下層ページ、ログイン後、JavaScriptの実行、ZAP解析、攻撃的検査は行いません。サイトの利用条件を尊重してください。</p>
    </section>
    <section className="panel web-audit-info"><h2>WEB AUDIT：管理するサイトを詳しく確認する</h2>
      <p><strong>対象：</strong>管理者が許可リストへ登録した、検査許可のあるHTTPSサイトのトップページです。</p>
      <p>発行した確認ファイルをサイトに配置し、管理権限を確認してから開始します。PublicAuditと共通の確認に加え、取得済み応答のZAPパッシブ解析で、設定の見直し候補を日本語で確認できます。ライブラリの名前・バージョンやCVE番号を補足して照会することもできます。</p>
      <p>OSV・NVD・FIRST EPSS・NVD経由のCISA KEV情報を照合し、深刻度や対応の優先順位を考える材料を整理します。CWE・D3FENDは弱点分類や防御技術への参考関連付けです。Gemini提案は管理者の有効化とAPIキー設定が必要です。</p>
      <p><strong>こんなとき：</strong>自分のサイトや、明示的な検査許可を得たサイトの改善に。</p>
      <p className="muted">確認コードは90日間再利用できます。再利用用JSONは手元で保管し、後日読み込んでください。各監査で確認ファイルを照合します。巡回、ログイン、フォーム送信、攻撃的検査は行いません。</p>
    </section>
    <p className="muted">どの機能も安全性を保証するものではありません。Web系はPublicAuditとWebAuditで日次上限を共有します。利用回数は各画面で確認できます。結果の閲覧は最大24時間です。</p>
  </>;
}
