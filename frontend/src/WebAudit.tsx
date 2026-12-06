import { useEffect, useState } from 'react';
import ZapImport from './ZapImport';
import {turtleBlob} from './rdfTurtle';
import LodGraphView from './LodGraph';
import {webGraph} from './lodGraph';

type Challenge = { origin: string; ticket: string; content: string; expires_at: number; verification_url: string };
type Ticket = { id: string; view_token: string; expires_at: number };
type Finding = { rule_id: string; title: string; evidence: string; remediation: string; cwe: string; cwe_url: string };
type Check = { rule_id: string; name: string; state: 'pass' | 'review' | 'not_applicable' | 'not_tested' | 'error'; evidence: string; cwe?: string; cwe_url?: string; reference_url?: string };
type LibraryRow = { evidence?: string; package: string; version: string; purl: string; state: string; queried_at: string; advisories: { id: string; cves: string[] }[] };
type LibraryLookup = { packages: LibraryRow[]; incomplete: boolean; truncated: boolean };
type RiskRow = { cve: string; nvd: { state: string; cvss: { version: string; score: number; severity: string | null; source: string | null; type: string | null } | null; kev_state: string; kev_date_added: string | null; cwes: string[] }; epss: { state: string; score: number | null; percentile: number | null; date: string | null } };
type RiskLookup = { candidate_count: number; truncated: boolean; incomplete: boolean; records: RiskRow[]; sources: Record<string, { state: string; queried_at: string; source: string }> };
type AIReview = { state: string; model: string; candidate_count: number; tokens: number | null; message: string; generated_at: string | null; recommendations: { rank: number; id: string; title: string; guidance: string; kind: string }[] };
type DefenseRef = {kind: 'check' | 'library' | 'advisory' | 'cve'; id: string};
type DefenseLookup = {mapping_version: string; ontology_version: string; recommendations: {technique_id: string; name: string; label_ja: string; source_url: string; guidance: string; evidence_count: number; evidence_truncated: boolean; evidence_refs: DefenseRef[]}[]};
export type ZapReview = {state:string; alerts:{plugin_id:string;alert_ref?:string;risk:number;count:number;cwe:string|null;reference:string;title?:string;description?:string;remediation?:string;risk_label?:string;confidence_label?:string}[]};
export type WebUsage = {day_jst:string;global_used:number;global_limit:number;global_remaining:number;host_used:number|null;host_limit:number;host_remaining:number|null;active_audits:number;concurrency:number;target:string|null};
type Report = { zap_review?: ZapReview; defense_lookup?: DefenseLookup; ai_review?: AIReview; risk_lookup?: RiskLookup; library_lookup?: LibraryLookup; checks?: Check[]; ruleset_version?: string; origin: string; audited_at: string; http_status: number; tls_version: string | null; certificate_days_remaining: number | null; scope: string; limitations: string[]; findings: Finding[] };
type Audit = { id: string; status: string; message: string; report: Report | null };
const terminal = ['completed', 'partial', 'failed', 'rejected'];

async function api<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(path, { ...options, signal: options?.signal ?? AbortSignal.timeout(20000) });
  const data = await response.json();
  if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : '操作を完了できませんでした。');
  return data;
}
function save(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a'); link.href = url; link.download = name; link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export default function WebAudit({ publicMode = false }: { publicMode?: boolean }) {
  const prefix = publicMode ? "/api/public" : "/api/web";
  const originId = publicMode ? "public-origin" : "web-origin";
  const [sampleView, setSampleView] = useState<"progress" | "report">();
  const [usage, setUsage] = useState<WebUsage>();
  const [usageTarget, setUsageTarget] = useState("");
  const [usageRefresh, setUsageRefresh] = useState(0);
  const [usageFailed, setUsageFailed] = useState(false);
  const [manualLibraries, setManualLibraries] = useState("");
  const [manualCves, setManualCves] = useState("");
  const [enabled, setEnabled] = useState<boolean>();
  const [pollRetry, setPollRetry] = useState(0);
  const [pollFailed, setPollFailed] = useState(false);
  const [url, setUrl] = useState('');
  const [challenge, setChallenge] = useState<Challenge>();
  const [consent, setConsent] = useState(false);
  const [ticket, setTicket] = useState<Ticket>();
  const [audit, setAudit] = useState<Audit>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    let target = '';
    try {
      const candidate = new URL(usageTarget);
      if (candidate.protocol === 'https:' && !candidate.username && !candidate.password && !candidate.port && candidate.pathname === '/' && !candidate.search && !candidate.hash) target = candidate.origin;
    } catch { /* An incomplete URL still shows global usage. */ }
    setUsage(undefined); setUsageFailed(false);
    const refresh = () => api<WebUsage>(prefix + '/usage' + (target ? '?url='+encodeURIComponent(target) : ''),
      {signal:AbortSignal.any([controller.signal,AbortSignal.timeout(15000)])})
      .then(value => {if (!controller.signal.aborted) {setUsage(value);setUsageFailed(false);}})
      .catch(() => {if (!controller.signal.aborted) {setUsage(undefined);setUsageFailed(true);}});
    void refresh();
    const timer = setInterval(refresh,30000);
    return () => {controller.abort();clearInterval(timer);};
  }, [prefix, usageTarget, usageRefresh]);
  useEffect(() => {
    const controller = new AbortController();
    api<{ enabled: boolean }>(prefix + '/config', { signal: AbortSignal.any([controller.signal, AbortSignal.timeout(15000)]) })
      .then(v => setEnabled(v.enabled)).catch(() => { if (!controller.signal.aborted) setEnabled(false); });
    return () => controller.abort();
  }, [prefix]);
  useEffect(() => {
    if (!ticket) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout>;
    const controller = new AbortController();
    async function poll() {
      if (!ticket) return;
      try {
        const value = await api<Audit>(prefix + '/audits/' + ticket.id, {
          headers: { 'X-CodeAudit-View-Token': ticket.view_token }, signal: AbortSignal.any([controller.signal, AbortSignal.timeout(15000)]),
        });
        if (stopped) return;
        setAudit(value); setPollFailed(false);
        if (terminal.includes(value.status)) setUsageRefresh(v => v+1);
        if (!terminal.includes(value.status)) timer = setTimeout(poll, 3000);
      } catch {
        if (!stopped) { setPollFailed(true); setError('状態を取得できません。画面を再読み込みせず、再取得してください。'); }
      }
    }
    void poll();
    return () => { stopped = true; clearTimeout(timer); controller.abort(); };
  }, [ticket, pollRetry, prefix]);
  async function issue(e: React.FormEvent) {
    e.preventDefault();
    if (publicMode) {
      if (!consent || busy || ticket) return;
      setBusy(true); setError('');
      try {
        const value = await api<Ticket>(prefix + '/audits', {
          method: 'POST', headers: {'Content-Type':'application/json'},
          body: JSON.stringify({url:url.trim(), authorized:true, scope_version:"public-root-1"})
        });
        setTicket(value); setAudit(undefined); setPollFailed(false);
      } catch (e) { setError(e instanceof Error ? e.message : '検査を開始できません。'); }
      finally { setBusy(false); setUsageRefresh(v => v+1); }
      return;
    }
    setBusy(true); setError(''); setChallenge(undefined); setConsent(false);
    try {
      const value = await api<Challenge>(prefix + '/challenge', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: url.trim() }) });
      setChallenge(value);
    } catch (e) { setError(e instanceof Error ? e.message : '確認コードを発行できません。'); }
    finally { setBusy(false); setUsageRefresh(v => v+1); }
  }
  async function restore(file?: File) {
    if (!file || publicMode) return;
    setError(''); setBusy(true);
    try {
      if (file.size > 4096) throw Error("再利用ファイルは4KiB以下です");
      const data = JSON.parse(await file.text());
      if (typeof data.origin !== 'string' || typeof data.ticket !== 'string') throw Error("再利用ファイルの形式が不正です");
      const value = await api<Challenge>(prefix + '/challenge/restore', {
        method:'POST', headers:{'Content-Type':'application/json'},
        body:JSON.stringify({url:data.origin,ticket:data.ticket,authorized:true})
      });
      setChallenge(value); setUrl(value.origin); setUsageTarget(value.origin); setConsent(false);
    } catch (e) { setError(e instanceof Error ? e.message : '再利用コードを読み込めません'); }
    finally { setBusy(false); setUsageRefresh(v => v+1); }
  }
  async function start() {
    if (!challenge || !consent || busy || ticket) return;
    setBusy(true); setError('');
    try {
      const libraries = manualLibraries.trim() ? manualLibraries.trim().split(/[\s,]+/).map(value => {
        const match = /^(jquery|bootstrap|lodash|moment|axios)@(\d+\.\d+\.\d+)$/.exec(value);
        if (!match) throw Error("ライブラリは jquery@3.4.1 の形式で指定してください");
        return {package:match[1],version:match[2]};
      }) : [];
      const cves = manualCves.trim() ? manualCves.trim().toUpperCase().split(/[\s,]+/) : [];
      const value = await api<Ticket>(prefix + '/audits', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: challenge.origin, ticket: challenge.ticket, authorized: consent, scope_version: "https-root-web-2", libraries, cves }) });
      setTicket(value); setAudit(undefined); setPollFailed(false);
    } catch (e) { setError(e instanceof Error ? e.message : '検査を開始できません。'); }
    finally { setBusy(false); setUsageRefresh(v => v+1); }
  }
  async function download(format: 'json' | 'jsonld' | 'ttl') {
    if (!ticket) return;
    try {
      const response = await fetch(prefix + '/audits/' + ticket.id + '/download?format=' + (format === 'ttl' ? 'jsonld' : format), { headers: { 'X-CodeAudit-View-Token': ticket.view_token }, signal: AbortSignal.timeout(20000) });
      if (!response.ok) throw new Error();
      if (format === 'ttl') save(turtleBlob(await response.json()), publicMode ? 'codeaudit-public.ttl' : 'codeaudit-web.ttl');
      else save(await response.blob(), (publicMode ? 'codeaudit-public.' : 'codeaudit-web.') + format);
    } catch { setError('レポートを保存できませんでした。'); }
  }
  const report = audit?.report;
  if (sampleView) return <WebAuditSample publicMode={publicMode} view={sampleView} onBack={() => setSampleView(undefined)} onView={setSampleView}/>;
  return <>
    <section className="input-card">
      {enabled !== true && <p role="status" className="notice">{enabled === undefined ? '受付状態を確認中…' : 'Web監査は現在停止中です。管理者による専用実行環境の準備が必要です。'}</p>}
      {!ticket && <form onSubmit={issue}>
        <label htmlFor={originId}>検査対象のWebサイトURL</label>
        <div className="input-row"><input id={originId} type="url" value={url} onChange={e => { setUrl(e.target.value); setChallenge(undefined); setConsent(false); setError(''); }} placeholder="https://example.com/" required maxLength={300} disabled={busy} onBlur={() => setUsageTarget(url.trim())}/><button className="primary" disabled={enabled !== true || busy || (publicMode && !consent)}>{publicMode ? "公開情報チェック開始 →" : "確認コードを発行"}</button></div>
        {publicMode && <label className="muted"><input type="checkbox" checked={consent} onChange={e => setConsent(e.target.checked)}/> 公開トップページの通常取得のみで、ログイン・巡回・攻撃的検査はしない範囲を確認しました。ライブラリ名・版はOSVへ、CVE番号はNVD・FIRSTへ、AI有効時は限定観測データのみGeminiへ送信します。サイトの利用条件を尊重して利用します。</label>}
      </form>}
      {!publicMode && !ticket && <div className="actions"><label className="muted">保存した90日間再利用コードを読み込む<input type="file" accept=".json,application/json" disabled={busy} onChange={e => void restore(e.target.files?.[0])}/></label></div>}
      {!publicMode && !ticket && challenge && <div className="panel">
        <h3>管理権限の確認</h3>
        <p>確認ファイルをダウンロードし、次のURLで公開してください。GitHubに保存するだけでは認証されません。</p>
        <p><code>{challenge.verification_url}</code></p>
        <p><code>{challenge.content}</code></p>
        <div className="actions"><button className="secondary" onClick={() => save(new Blob([challenge.content + '\n'], { type: 'text/plain;charset=utf-8' }), 'codeaudit-verification.txt')}>確認ファイルを保存 ↓</button></div>
        <div className="actions"><button type="button" className="secondary" onClick={() => save(new Blob([JSON.stringify({origin:challenge.origin,ticket:challenge.ticket,expires_at:challenge.expires_at})], {type:'application/json'}), 'codeaudit-verification-reuse.json')}>90日間再利用コードを保存 ↓</button></div><p className="muted">再利用コードは手元で保管してください。確認ファイルを公開したまま、このファイルを後日読み込んで再検査できます。結果の閲覧期限は別途24時間です。</p>
        <p className="muted">有効期限：{new Date(challenge.expires_at * 1000).toLocaleString('ja-JP', { timeZone: 'Asia/Tokyo' })} JST。発行から90日間有効です。再利用時も確認ファイルを照合します。</p>
        <details><summary>ライブラリ・CVEを補足して照会する（任意）</summary><p className="muted">HTMLから版を特定できない場合に使用します。利用者が指定した未検証候補として扱い、サイトに脆弱性があるとは断定しません。</p><label>ライブラリ名@バージョン（最大3件、カンマ区切り）<input value={manualLibraries} maxLength={180} onChange={e => {setManualLibraries(e.target.value);setConsent(false);}} placeholder="jquery@3.4.1"/></label><label>CVE番号（最大10件、カンマ区切り）<input value={manualCves} maxLength={240} onChange={e => {setManualCves(e.target.value);setConsent(false);}} placeholder="CVE-2020-11022"/></label></details>
        <label><input type="checkbox" checked={consent} onChange={e => setConsent(e.target.checked)}/> 管理者から応答ヘッダー・限定HTML静的解析・OSVへのライブラリ名・バージョン、NVD・FIRSTへのCVE番号の照会、および管理者が有効化した場合のGeminiへの限定観測データ送信について明示的な許可を得ています。取得済み応答のZAPパッシブ解析にも同意します。</label>
        <div className="actions"><button className="primary" disabled={!consent || busy || enabled !== true} onClick={() => void start()}>確認・限定検査開始 →</button></div>
      </div>}
      {ticket && <div role="status"><h3>{audit?.message ?? '検査を受け付けました'}</h3><p className="muted">結果は最大24時間・非公開です。閲覧期限：{new Date(ticket.expires_at * 1000).toLocaleString('ja-JP', {timeZone:'Asia/Tokyo'})} JST。アプリ内の画面移動では保持しますが、ページ再読み込み・終了では閲覧権限を失います。</p></div>}
      {ticket && pollFailed && <button type="button" className="secondary" onClick={() => { setPollFailed(false); setError(''); setPollRetry(v => v+1); }}>状態を再取得</button>}
      {ticket && audit && terminal.includes(audit.status) && <button className="secondary" onClick={() => { setTicket(undefined); setAudit(undefined); setChallenge(undefined); setConsent(false); setPollFailed(false); setError(''); }}>新しい検査</button>}
      {error && <p role="alert" className="error">{error}</p>}
    </section>
    {report && <>
      <section className="panel"><h2>{publicMode ? "公開情報チェックレポート" : "Web監査レポート"}</h2><p><code>{report.origin}</code></p><p>HTTP {report.http_status} / {report.tls_version ?? 'TLS未確認'} / 証明書残日数：{report.certificate_days_remaining ?? '未確認'}</p><p className="muted">{report.scope} · {new Date(report.audited_at).toLocaleString('ja-JP', { timeZone: 'Asia/Tokyo' })} JST</p>
        <div className="actions"><button className="secondary" onClick={() => void download('json')}>JSON ↓</button><button className="secondary" onClick={() => void download('jsonld')}>JSON-LD ↓</button><button className="secondary" onClick={() => void download('ttl')}>Turtle (.ttl) ↓</button></div>
      </section>
      <LodGraphView graph={webGraph(report)}/>
      <ZapResults review={report.zap_review}/>
      <WebCheckResults checks={report.checks} version={report.ruleset_version}/>
      <LibraryResults lookup={report.library_lookup}/>
      <RiskResults lookup={report.risk_lookup}/>
      <AIReviewResults review={report.ai_review}/>
      <DefenseResults lookup={report.defense_lookup} checks={report.checks} libraries={report.library_lookup?.packages}/>
      <section className="panel"><h2>設定確認の指摘：{report.findings.length}件</h2>
        {!report.findings.length && <p>{audit?.status === 'partial' ? '部分検査のため指摘の有無を十分に判断できません。' : 'ヘッダーの設定指摘はありません。HTMLの要確認項目は個別判定をご確認ください。安全性の保証ではありません。'}</p>}
        {report.findings.map(f => <article className="panel" key={f.rule_id}><h3>{f.title}</h3><p>{f.evidence}</p><p>{f.remediation}</p><p>関連する弱点分類（参考）：<a href={f.cwe_url} target="_blank" rel="noopener noreferrer">{f.cwe}</a></p></article>)}
        <h3>検査の限界</h3><ul>{report.limitations.map(v => <li key={v}>{v}</li>)}</ul>
      </section>
    </>}
    <section className="bottom-grid web-audit-bottom">
      <article className="panel"><h2>無料利用の上限と現在の利用状況</h2>
        <div className="limits"><span><strong>{usage?.host_limit ?? 3}回</strong> / 日・ホスト</span><span><strong>{usage?.global_limit ?? 10}回</strong> / 日・サービス全体</span><span><strong>{usage?.concurrency ?? 1}件</strong> / 同時監査</span><span><strong>24時間</strong> / 結果の閲覧期限</span></div>
        <WebUsagePanel usage={usage} failed={usageFailed} onRefresh={() => {setUsageTarget(url.trim());setUsageRefresh(v => v+1);}}/>
      </article>
      <article className="panel"><h2>画面サンプルを確認</h2>
        <p className="muted">架空のデータで、監査の流れと日本語レポートの表示を確認できます。</p>
        <div className="actions"><button type="button" className="secondary" onClick={() => setSampleView('progress')}>進捗サンプル</button><button type="button" className="secondary" onClick={() => setSampleView('report')}>結果サンプル ↗</button></div>
      </article>
    </section>
    {!publicMode && <ZapImport />}
  </>;
}

/** The full scope is available in INFO; consent and admission checks remain in WebAudit. */
export function WebAuditInfo() {
  return <section className="panel web-audit-info">
    <div className="eyebrow">WEB AUDIT · LIMITED HTTPS CHECK</div>
    <h2>Webサイトの安全設定を確認</h2>
    <p>管理者が事前登録し、確認ファイルを配置できるHTTPSサイトのみ対象です。確認コードは90日間有効で、保存した再利用ファイルを読み込めます。取得済み応答をZAPでパッシブ解析します。確認ファイルとトップページの通常のGET通信（最大2回）だけを使用します。ログイン、巡回、フォーム送信、攻撃的な検査は行いません。トップページのHTMLは最大256KiBを静的解析し、本文・参照URL・スクリプトは保存しません。対応CDNのライブラリ名と明示バージョンのみ最大3件をOSV公開APIへ送信します。一致したCVE番号のみ最大10件をNVD・FIRST EPSSへ各1回の一括照会で送信します。サイトURLは送信しません。Geminiを有効にした場合は、固定の検査項目ID・判定・CVE等の識別子・公開リスク値のみを送信します。AIは既存候補の優先順位を選び、改善方法はCodeAuditの固定文から表示します。</p>
    <p>対象サイトの管理者から検査範囲について明示的な許可を得てください。管理権限の確認は法的・契約上の許可を保証しません。</p>
    <p className="muted">結果は非公開・最大24時間です。必要な結果はJSON、JSON-LDまたはTurtleで保存してください。TurtleはJSON-LDと同じRDF関係をブラウザ内で変換する非公開出力です。</p>
    <p>ZAP IMPORTは別途取得したTraditional JSONをブラウザ内で処理する機能です。自動検査や対象への接続は行いません。対応するパッシブ検査ルールだけを公式CWE対応表に接続し、未検証の取込結果として出力します。</p>
  </section>;
}

const checkLabels = { pass: '確認済み', review: '要確認', not_applicable: '対象外', not_tested: '未検査', error: '検査失敗' };
export function WebCheckResults({ checks, version }: { checks?: Check[]; version?: string }) {
  if (!checks) return <section className="panel"><h2>検査項目別の結果</h2><p className="muted">旧版の監査結果のため個別判定は未記録です。</p></section>;
  return <section className="panel web-check-results">
    <h2>検査項目別の結果</h2>
    <p className="muted">判定ルール：{version ?? '未記録'}。確認済みは指定条件を満たしたという意味で、安全性を保証するものではありません。</p>
    <div className="web-check-summary">{(Object.keys(checkLabels) as Check['state'][]).map(state => <span key={state}><strong>{checks.filter(c => c.state === state).length}</strong> {checkLabels[state]}</span>)}</div>
    <div className="web-check-list">{checks.map(c => <article key={c.rule_id} className="web-check-row">
      <div><strong>{c.name}</strong><p className="muted">{c.evidence}</p>{c.reference_url && <small><a className="code-link" href={c.reference_url} target="_blank" rel="noopener noreferrer">参考資料</a></small>}{c.cwe_url && <small>参考分類：<a className="code-link" href={c.cwe_url} target="_blank" rel="noopener noreferrer">{c.cwe}</a></small>}</div>
      <span className={'badge check-' + c.state}>{checkLabels[c.state] ?? '未記録'}</span>
    </article>)}</div>
  </section>;
}

const libraryStates: Record<string, string> = {match: '一致候補あり', no_match: '一致なし', partial: '一部未照合', error: '照会失敗'};
export function LibraryResults({lookup}: {lookup?: LibraryLookup}) {
  return <section className="panel"><h2>JavaScriptライブラリ・公開脆弱性情報</h2>
    <p className="muted">CDN参照から推定した候補、または利用者が補足した未検証候補です。ファイルの実体・実行・影響・悪用可能性は確認していません。OSV照会は最大3件。<a href="https://osv.dev/" target="_blank" rel="noopener noreferrer">OSV</a></p>
    {!lookup ? <p>旧版の結果：照合未記録</p> : <>
      {lookup.incomplete && <p role="status">一部未照合です。安全性を判断できません。</p>}
      {lookup.truncated && <p>候補数が上限を超えました。</p>}
      {!lookup.packages.length && <p>対応する明示的なバージョン参照がありません。ライブラリが存在しないという意味ではありません。</p>}
      {lookup.packages.map(row => <article className="panel" key={row.purl}>
        <h3>{row.package} {row.version}</h3><p><code>{row.purl}</code></p>
        <p>{libraryStates[row.state] ?? '未記録'} ／ {row.evidence === 'manual_unverified' ? '利用者指定・未検証' : 'CDN参照情報・未検証'}</p>
        {row.advisories.map(a => <div key={a.id} className="web-check-row"><div>
          <a href={'https://osv.dev/vulnerability/' + a.id} target="_blank" rel="noopener noreferrer">{a.id}</a>
          {a.cves.map(c => <p key={c}><a href={'https://www.cve.org/CVERecord?id=' + c} target="_blank" rel="noopener noreferrer">{c}</a> · <a href={'https://nvd.nist.gov/vuln/detail/' + c} target="_blank" rel="noopener noreferrer">NVD</a></p>)}
          {!a.cves.length && <p className="muted">応答にCVE別名なし</p>}
        </div></div>)}
      </article>)}
    </>}
  </section>;
}

export function RiskResults({lookup}: {lookup?: RiskLookup}) {
  const labels: Record<string, string> = {found: '取得', not_found: '応答にデータなし', rejected: '却下されたCVE', error: '取得失敗'};
  const kev: Record<string, string> = {listed: '掲載あり', not_reported_by_nvd: 'NVD応答に掲載情報なし', unknown: '不明'};
  const pct = (n: number | null) => n === null ? '未取得' : (n * 100).toLocaleString('ja-JP', {maximumFractionDigits: 4}) + '%';
  return <section className="panel"><h2>CVE公開リスク情報</h2>
    <p className="muted">CVSSは技術的深刻度、EPSSは今後30日間に実環境で悪用が観測される予測確率、KEVは既知の悪用情報です。対象サイト固有の被害確率や悪用可能性ではありません。</p>
    <p className="muted">KEVはNVD経由の掲載情報で、CISAのカタログを直接照会していません。掲載情報なしは悪用されていない証明ではありません。</p>
    {!lookup ? <p>旧版の結果：未記録</p> : <>
      <p>照合対象 {lookup.records.length} / {lookup.candidate_count} CVE（最大10件・識別子順）</p>
      {lookup.incomplete && <p role="status">一部未取得です。未取得を低リスクと判定しません。</p>}
      {lookup.truncated && <p>照会上限を超えたCVEがあります。</p>}
      {!lookup.records.length && <p>照会可能なCVE候補がありません。</p>}
      {Object.entries(lookup.sources).map(([key, v]) => <p key={key} className="muted">{key.toUpperCase()}：{v.state === 'ok' ? '応答取得' : '取得失敗'} ／ {new Date(v.queried_at).toLocaleString('ja-JP', {timeZone:'Asia/Tokyo'})} JST</p>)}
      {lookup.records.map(row => <article className="panel" key={row.cve}>
        <h3><a href={'https://nvd.nist.gov/vuln/detail/' + row.cve} target="_blank" rel="noopener noreferrer">{row.cve}</a></h3>
        <p>CVSS：{row.nvd.cvss ? row.nvd.cvss.score.toFixed(1) + ' / 10（v' + row.nvd.cvss.version + '・' + (row.nvd.cvss.severity ?? '分類未記録') + '）' : '未取得'} ／ NVD：{labels[row.nvd.state] ?? '不明'}</p>
        {row.nvd.cvss && <p className="muted">評価元：{row.nvd.cvss.source ?? '未記録'} ／ {row.nvd.cvss.type ?? '未記録'}</p>}
        <p>EPSS：{pct(row.epss.score)} ／ パーセンタイル：{pct(row.epss.percentile)} ／ {row.epss.date ?? labels[row.epss.state] ?? '未記録'}</p>
        <p>KEV：{kev[row.nvd.kev_state] ?? '不明'} {row.nvd.kev_date_added ?? ''}</p>
        {row.nvd.cwes.length > 0 && <p>関連CWE：{row.nvd.cwes.map(c => <a key={c} href={'https://cwe.mitre.org/data/definitions/' + c.slice(4) + '.html'} target="_blank" rel="noopener noreferrer">{c}　</a>)}</p>}
      </article>)}
    </>}
    <p className="muted">出典：<a href="https://nvd.nist.gov/" target="_blank" rel="noopener noreferrer">NIST NVD</a> · <a href="https://www.first.org/epss/" target="_blank" rel="noopener noreferrer">FIRST EPSS</a> · <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener noreferrer">CISA KEV</a></p>
    <p className="muted">This product uses data from the NVD API but is not endorsed or certified by the NVD.</p>
  </section>;
}

export function AIReviewResults({review}: {review?: AIReview}) {
  const states: Record<string, string> = {completed:'分析完了', disabled:'無効', not_needed:'優先順位付け対象なし', error:'分析未完了'};
  return <section className="panel"><h2>Gemini — 改善候補の優先順位</h2>
    <p className="muted">AIによる確認・対策の順序の提案です。新たな脆弱性を検出するものではありません。改善方法はCodeAuditの固定文であり、AIによる自由記述ではありません。</p>
    {!review ? <p>旧版の結果：AI分析未記録</p> : <>
      <p>{states[review.state] ?? '未記録'} ／ {review.model} ／ 候補 {review.candidate_count} 件</p>
      <p role="status">{review.message}</p>
      {review.tokens !== null && <p className="muted">計測トークン：{review.tokens.toLocaleString('ja-JP')}</p>}
      {review.recommendations.map(row => <article className="web-check-row" key={row.id}><div>
        <h3>{row.rank}. {row.title}</h3><p>{row.guidance}</p>
        <p className="muted">{row.kind === 'configuration_review' ? '設定の要確認項目' : '公開脆弱性情報の未検証候補'}</p>
      </div></article>)}
      {review.state === 'completed' && <p className="muted">最大5件の提案です。未選択候補を安全と判定するものではありません。元の検査結果も確認してください。</p>}
    </>}
  </section>;
}

export function DefenseResults({lookup, checks, libraries}: {lookup?: DefenseLookup; checks?: Check[]; libraries?: LibraryRow[]}) {
  function label(ref: DefenseRef) {
    if (ref.kind === 'check') return checks?.find(c => c.rule_id === ref.id)?.name ?? ref.id;
    if (ref.kind === 'library') {
      const lib = libraries?.[Number(ref.id)];
      return lib ? lib.package + ' ' + lib.version : 'ライブラリ候補';
    }
    return ref.id;
  }
  return <section className="panel"><h2>MITRE D3FEND — 防御技術の参考提案</h2>
    <p className="muted">公式の技術IDに対するCodeAudit独自の関連付けです。MITRE公式のCVE/CWE対応表ではなく、防御効果・対策済み・脆弱性の存在を保証しません。</p>
    {!lookup ? <p>旧版の結果：関連付け未記録</p> : <>
      <p className="muted">D3FEND {lookup.ontology_version} ／ 対応表 {lookup.mapping_version}</p>
      {!lookup.recommendations.length && <p>対応表に一致する参考提案はありません。未検査項目も確認してください。</p>}
      {lookup.recommendations.map(row => <article className="panel" key={row.technique_id}>
        <h3><a href={row.source_url} target="_blank" rel="noopener noreferrer">{row.technique_id} · {row.label_ja}</a></h3>
        <p className="muted">{row.name}</p><p>{row.guidance}</p>
        <p>関連する観測・候補：{row.evidence_count}件</p>
        <ul>{row.evidence_refs.map(ref => <li key={ref.kind + ':' + ref.id}>{label(ref)}{ref.kind === 'check' ? '（要確認）' : '（未検証候補）'}</li>)}</ul>
        {row.evidence_truncated && <p className="muted">根拠表示は30件までです。元の監査結果をご確認ください。</p>}
      </article>)}
    </>}
    <p className="muted">出典：<a href="https://d3fend.mitre.org/resources/ontology/" target="_blank" rel="noopener noreferrer">MITRE D3FEND Ontology Resources</a>。技術名・ID・URIを参照し、日本語の説明と関連付けはCodeAuditが作成しています。</p>
  </section>;
}

export function WebUsagePanel({usage, failed=false, onRefresh}: {usage?:WebUsage; failed?:boolean; onRefresh?:()=>void}) {
  return <div className="usage-summary" aria-live="polite">
    <h3>本日の利用回数（PublicAudit・WebAudit共通）</h3>
    {!usage ? <p>{failed ? '利用回数を取得できません。再取得してください。' : '利用回数を確認中…'}</p> : <>
      <p><strong>サービス全体：{usage.global_used} / {usage.global_limit}回</strong>（残り{usage.global_remaining}回）</p>
      {usage.target && usage.host_used !== null ? <p><code>{usage.target}</code><br/><strong>このホスト：{usage.host_used} / {usage.host_limit}回</strong>（残り{usage.host_remaining}回）</p> : <p>ホスト別の回数はURL入力後に表示します。</p>}
      <p>同時実行：{usage.active_audits} / {usage.concurrency}件 · 判定日：{usage.day_jst}（日本時間）</p>
    </>}
    <p className="muted">両機能で上限を共有します。受付済みの検査を集計し、失敗も回数に含みます。日本時間0時に更新、表示は30秒ごとに再取得します。</p>
    <button type="button" className="secondary" onClick={onRefresh}>利用回数を再取得</button>
  </div>;
}

export function ZapResults({review}: {review?:ZapReview}) {
  if (!review) return null;
  const riskLabels = ['情報','低','中','高'];
  return <section className="panel"><h2>ZAPパッシブ解析</h2>
    <p className="muted">取得済みのトップページ応答だけを追加通信なしで解析します。指摘は確認候補であり、攻撃の成立を証明しません。</p>
    <p>実行状態：{review.state === 'completed' ? '完了' : review.state === 'error' ? '未完了' : '対象外'}</p>
    {review.state === 'completed' && !review.alerts.length && <p>今回の解析で確認候補はありません。サイト全体の安全性を保証するものではありません。</p>}
    {review.alerts.map(a => <article className="panel" key={a.alert_ref ?? a.plugin_id}>
      <h3>{a.title ?? 'ZAP '+(a.alert_ref ?? a.plugin_id)+'：詳細未記録'}</h3>
      <p><span className="badge">重要度：{a.risk_label ?? riskLabels[a.risk] ?? '未記録'}</span> · {a.count}件 {a.cwe} {a.confidence_label ? '· 確信度：'+a.confidence_label : ''}</p>
      <p>{a.description ?? '旧レポートには日本語の詳細がありません。再監査すると詳細を取得できます。'}</p>
      <h4>改善案</h4><p>{a.remediation ?? '公式ルールの内容を確認し、対象の用途と照らし合わせてください。'}</p>
      {a.risk === 0 && <p className="muted">「情報」は参考案内です。対応が必須とは限りません。</p>}
      <a href={a.reference} target="_blank" rel="noopener noreferrer">ZAP公式資料：{a.alert_ref ?? a.plugin_id}</a>
    </article>)}
  </section>;
}

export function WebAuditSample({publicMode=false,view,onBack,onView}: {
  publicMode?:boolean;view:'progress'|'report';onBack:()=>void;onView:(view:'progress'|'report')=>void;
}) {
  const name=publicMode ? 'PUBLIC AUDIT' : 'WEB AUDIT';
  const steps=publicMode
    ? ['公開トップページ取得','安全設定・HTML解析','公開脆弱性データとの照合','レポート生成']
    : ['確認ファイルの照合','トップページ取得・安全設定解析','ZAPパッシブ解析','公開脆弱性データとの照合・Gemini提案','レポート生成'];
  const checks:Check[]=[
    {rule_id:'verification',name:'管理権限の確認',state:publicMode ? 'not_applicable' : 'pass',evidence:'架空の判定例です。実際の確認ファイル照合は行っていません。'},
    {rule_id:'http',name:'HTTP応答',state:'pass',evidence:'HTTP 200（架空の例。実通信なし）'},
    {rule_id:'csp',name:'Content Security Policy',state:'review',evidence:'CSPヘッダーが未設定という架空の例です。'},
    {rule_id:'nosniff',name:'X-Content-Type-Options',state:'pass',evidence:'nosniffがあるという架空の例です。'}
  ];
  return <>
    <button type="button" className="back" onClick={onBack}>← {name}に戻る</button>
    <div className="eyebrow">DESIGN SAMPLE · 実際の監査結果ではありません</div>
    <h1 className="page-title">{name}：{view==='progress' ? '監査の進捗サンプル' : '監査レポートサンプル'}</h1>
    <p className="muted">表示用の架空データです。監査ジョブ・対象サイトへの通信・外部API・AIは実行せず、利用回数を消費しません。</p>
    {view==='progress' ? <>
      <section className="panel"><h2>サンプルの処理順序</h2><ol className="steps">{steps.map((step,i)=><li key={step}><span className="step-num">{i+1}</span><strong>{step}</strong><span className="muted">未実行</span></li>)}</ol><button type="button" className="secondary" onClick={()=>onView('report')}>結果サンプルを見る →</button></section>
    </> : <>
      <section className="panel report-meta"><div><h2>{publicMode ? '公開情報チェックレポート' : 'Web監査レポート'}</h2><p><code>https://example.invalid</code></p><p className="muted">対象・判定はすべて架空の例です。監査日時はありません。</p></div><span className="badge">画面サンプル</span></section>
      <WebCheckResults checks={checks} version="画面表示用の架空判定"/>
      {!publicMode && <ZapResults review={{state:'completed',alerts:[{plugin_id:'10015',alert_ref:'10015',risk:0,count:1,cwe:'CWE-525',reference:'https://www.zaproxy.org/docs/alerts/10015/',title:'キャッシュ制御の見直し（架空の検出例）',description:'応答のキャッシュ設定を確認する案内の表示例です。ZAPは実行していません。',remediation:'公開ページか機密情報を含むページかに応じて、保存の可否と期間を検討してください。',risk_label:'情報'}]}}/>}
      <section className="panel"><h2>設定確認の指摘：1件（架空）</h2><h3>CSPの設定を確認</h3><p>Content-Security-Policyがない場合の表示例です。</p><h4>改善案</h4><p>必要な配信元を整理し、CSPを設定して画面の動作を確認します。</p><p className="muted">公開脆弱性データ照合・Geminiは未実行です。実際の結果ではありません。</p><button type="button" className="secondary" onClick={()=>onView('progress')}>進捗サンプルを見る</button></section>
    </>}
  </>;
}
