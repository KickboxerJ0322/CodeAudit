import { useRef, useState } from 'react';
import {turtleBlob} from './rdfTurtle';
import { CATALOG_VERSION, MAX_ZAP_BYTES, parseZapReport, zapJsonLd, zapRuleUrl, cweUrl, type ZapProjection } from './zapImport';

const risks = ['情報', '低', '中', '高'];
const confidence = ['誤検知', '低', '中', '高', '確認済み（申告）'];
export default function ZapImport() {
  const [report, setReport] = useState<ZapProjection>();
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const generation = useRef(0);
  const input = useRef<HTMLInputElement>(null);
  async function load(file?: File) {
    const sequence = ++generation.current;
    setError(''); setReport(undefined); setBusy(false);
    if (!file) return;
    if (file.size > MAX_ZAP_BYTES) { setError('ファイル容量は2MBまでです。'); return; }
    setBusy(true);
    try {
      const projection = parseZapReport(await file.text());
      if (generation.current === sequence) setReport(projection);
    } catch {
      if (generation.current === sequence) setError('読み込みに失敗しました。Traditional JSON形式・2MB以下・30サイト以下・2000アラート以下を確認してください。');
    } finally { if (generation.current === sequence) setBusy(false); }
  }
  function clear() {
    generation.current++;
    setReport(undefined); setError(''); setBusy(false);
    if (input.current) input.current.value = '';
  }
  function download(format:'jsonld'|'ttl') {
    if (!report) return;
    try {
      const doc=zapJsonLd(report,crypto.randomUUID());
      const blob=format==='ttl'?turtleBlob(doc):new Blob([JSON.stringify(doc,null,2)],{type:'application/ld+json'});
      const url=URL.createObjectURL(blob);
      const link=document.createElement('a');
      link.href=url; link.download='codeaudit-zap-import.'+format; link.click();
      setTimeout(()=>URL.revokeObjectURL(url),1000);
    } catch {setError('出力できませんでした。形式・出力上限を確認してください。');}
  }
  return <section className="panel zap-import">
    <h2>ZAP IMPORT</h2>
    <p>許可を得て別途実施したZAPのTraditional JSONレポートを読み込み、対応するパッシブ検査ルールをCWEと関連付けます。</p>
    <p className="muted">ブラウザ内だけで処理。ファイルをサーバーへ送信せず、対象サイトへの接続・ZAP実行も行いません。入力結果は未検証です。対応外ルールは除外します。</p>
    <p className="muted">開発用の<a href="https://github.com/KickboxerJ0322/CodeAudit/actions/workflows/zap-offline.yml" target="_blank" rel="noopener noreferrer">ZAP OFFLINE LAB</a>では、架空のHTTP応答だけを隔離CIで解析します。成功時の教材用JSONもここで読み込めます（GitHubの閲覧権限が必要）。本番の自動ZAP検査は未実装です。</p>
    <label htmlFor="zap-report">ZAP JSONレポート（最大2MB）</label>
    <input ref={input} id="zap-report" type="file" accept=".json,application/json" onChange={e => void load(e.target.files?.[0])}/>
    <div className="actions"><button type="button" className="secondary" onClick={clear}>読み込み結果を消去</button><button type="button" className="secondary" disabled={!report || busy} onClick={()=>download('jsonld')}>JSON-LD ↓</button><button type="button" className="secondary" disabled={!report || busy} onClick={()=>download('ttl')}>Turtle (.ttl) ↓</button></div>
    {busy && <p role="status">読み込み中…</p>}
    {error && <p role="alert" className="error">{error}</p>}
    {report && <>
      <p>ZAP版：{report.version} ／ 対応表：{CATALOG_VERSION}</p>
      <div className="web-check-summary"><span><strong>{report.siteCount}</strong> サイト</span><span><strong>{report.total}</strong> 入力アラート</span><span><strong>{report.findings.length}</strong> 対応件数</span><span><strong>{report.excluded}</strong> 対応外</span></div>
      <p className="muted">件数はアラートの行数であり、脆弱性や影響箇所の数ではありません。リスク・確信度は元ファイルの申告値です。対象サイトのURLや証拠文字列は出力しません。</p>
      {!report.findings.length && <p>対応ルールのアラートはありません。安全性の保証ではありません。</p>}
      <div className="zap-results">{report.findings.map((f, i) => <article className="web-check-row" key={i}>
        <div><strong>{f.title}</strong><p className="muted">サイト {f.siteIndex} ／ ZAP申告リスク：{f.risk === null ? '未記録' : risks[f.risk]} ／ 確信度：{f.confidence === null ? '未記録' : confidence[f.confidence]}</p>
          <p>{f.guidance}</p><p><a className="code-link" href={zapRuleUrl(f.ref)} target="_blank" rel="noopener noreferrer">ZAP {f.ref}</a> · <a className="code-link" href={cweUrl(f.cwe)} target="_blank" rel="noopener noreferrer">CWE-{f.cwe}</a></p>
          {f.mappingConflict && <p className="warnings">元ファイルのCWEと公式対応表が異なります。対応表の参考分類を表示しています。</p>}
        </div><span className="badge check-not_tested">取込・未検証</span>
      </article>)}</div>
    </>}
    <p className="muted">JSON-LD / Turtleには識別子・対応表・申告値のみを含めます。利用者自身が非公開で管理してください。読み込み結果は画面を閉じると失われます。</p>
  </section>;
}
