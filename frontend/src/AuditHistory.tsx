import {useRef,useState} from 'react';
import {turtleBlob} from './rdfTurtle';
import LodGraphView from './LodGraph';
import {historyGraph} from './lodGraph';
import {MAX_FILES,MAX_FILE_BYTES,MAX_TOTAL_BYTES,parseHistory,mergeHistory,compareWeb,historyJsonLd,checkName,type HistoryRow} from './auditHistory';

const statuses={completed:'完了',partial:'部分監査',failed:'失敗',unknown:'未記録'};
const labels={pass:'確認済み',review:'要確認',not_applicable:'対象外',not_tested:'未検査',error:'検査失敗'};
const severityLabels={critical:'重大',high:'高',medium:'中',low:'低',info:'情報'};
const localDate=(s:string)=>new Date(s).toLocaleString('ja-JP',{timeZone:'Asia/Tokyo'})+' JST';
const groupKey=(r:HistoryRow)=>r.kind+' '+r.target;
export default function AuditHistory(){
  const [rows,setRows]=useState<HistoryRow[]>([]);
  const [group,setGroup]=useState('');
  const [messages,setMessages]=useState<string[]>([]);
  const [busy,setBusy]=useState(false);
  const sequence=useRef(0);
  const current=useRef<HistoryRow[]>([]);
  const input=useRef<HTMLInputElement>(null);
  async function load(list:FileList|null){
    if(!list?.length)return;
    const seq=++sequence.current;
    const files=Array.from(list);
    if(files.length>MAX_FILES||files.reduce((n,f)=>n+f.size,0)>MAX_TOTAL_BYTES){
      setMessages(['一度に最大20ファイル・合計10MiBまでです。']);if(input.current)input.current.value='';return;
    }
    setBusy(true);setMessages([]);
    let next=current.current;const errors:string[]=[];
    for(const [i,file] of files.entries()){
      if(seq!==sequence.current)return;
      if(file.size>MAX_FILE_BYTES){errors.push('ファイル '+(i+1)+'：2MiB上限超過');continue;}
      try{next=mergeHistory(next,parseHistory(await file.text()));}
      catch(e){errors.push('ファイル '+(i+1)+'：'+(e instanceof Error&&/^(同一監査|履歴は)/.test(e.message)?e.message:'未対応または不正な形式'));}
    }
    if(seq!==sequence.current)return;
    current.current=next;setRows(next);setGroup(prev=>next.some(r=>groupKey(r)===prev)?prev:next.length?groupKey(next[0]):'');
    setMessages(errors);setBusy(false);if(input.current)input.current.value='';
  }
  function clear(){sequence.current++;current.current=[];setRows([]);setGroup('');setMessages([]);setBusy(false);if(input.current)input.current.value='';}
  function remove(row:HistoryRow){const next=current.current.filter(r=>r.id!==row.id||r.kind!==row.kind);current.current=next;setRows(next);setGroup(prev=>next.some(r=>groupKey(r)===prev)?prev:next.length?groupKey(next[0]):'');}
  function download(format:'jsonld'|'ttl'){
    if(!rows.length)return;
    try{
      const doc=historyJsonLd(rows,crypto.randomUUID());
      const blob=format==='ttl'?turtleBlob(doc):new Blob([JSON.stringify(doc,null,2)],{type:'application/ld+json'});
      const url=URL.createObjectURL(blob);const link=document.createElement('a');link.href=url;link.download='codeaudit-history-private.'+format;link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
    }catch{setMessages(['出力できませんでした。形式・出力上限を確認してください。']);}
  }
  const groups=[...new Set(rows.map(groupKey))];
  const selected=rows.filter(r=>groupKey(r)===group);
  const changes=selected.length>=2?compareWeb(selected[selected.length-2],selected[selected.length-1]):null;
  return <section className="panel audit-history">
    <h2>AUDIT HISTORY</h2>
    <p>手元に保存したCODE AUDITのJSON、WEB AUDITのJSON / JSON-LDを読み込み、対象ごとに時系列で確認します。</p>
    <p className="muted">ブラウザ内のメモリのみ。ファイルのサーバー送信、履歴の永続保存、外部リンクの取得は行いません。アプリ内の画面移動では保持し、ページ再読み込み・終了または履歴の消去で消えます。読み込んだレポートの真正性は検証していません。</p>
    <label htmlFor="history-files">保存済み監査レポート（最大20件・1件2MiB）</label>
    <input id="history-files" ref={input} type="file" multiple accept=".json,.jsonld,application/json,application/ld+json" disabled={busy} onChange={e=>void load(e.target.files)}/>
    <div className="actions"><button type="button" className="secondary" disabled={!rows.length&&!busy} onClick={clear}>履歴を消去</button><button type="button" className="secondary" disabled={!rows.length||busy} onClick={()=>download('jsonld')}>全履歴 JSON-LD ↓（非公開用）</button><button type="button" className="secondary" disabled={!rows.length||busy} onClick={()=>download('ttl')}>全履歴 Turtle ↓（非公開用）</button></div>
    {busy&&<p role="status">読み込み中…</p>}
    {messages.length>0&&<div role="alert" className="error">{messages.map((m,i)=><p key={i}>{m}</p>)}</div>}
    <p>読み込み済み {rows.length} / {MAX_FILES} 件</p>
    {!rows.length?<p className="muted">保存済みファイルを選んでください。期限切れのサーバー上の結果は復元できません。</p>:<>
      <label htmlFor="history-group">監査対象</label>
      <select id="history-group" value={group} onChange={e=>setGroup(e.target.value)}>{groups.map(g=><option key={g} value={g}>{g}</option>)}</select>
      <p className="muted">WebAuditの指摘件数はヘッダー設定指摘のみです。HTML要確認・CVE候補とは別の集計です。コード監査とWeb監査の件数は比較しません。</p>
      <div className="history-table-wrap"><table className="history-table"><thead><tr><th>監査日時</th><th>状態</th><th>指摘件数</th><th>ルール版 / コミット</th><th>操作</th></tr></thead><tbody>
      {selected.map(r=><tr key={r.id}><td>{localDate(r.date)}</td><td>{statuses[r.status]}</td><td>{r.count}</td><td>{r.version??r.commit?.slice(0,12)??'未記録'}</td><td><button type="button" className="secondary" disabled={busy} onClick={()=>remove(r)}>除外</button></td></tr>)}
      </tbody></table></div>
      {selected.length>0&&<LodGraphView key={group} graph={historyGraph(selected)} history/>}
      {selected.length>=2&&<section className="panel"><h3>直近2件の比較</h3>
        {changes===null?<p>同一ルール版・同一検査項目・完了状態のWebAudit同士ではないため、個別判定の変化は比較しません。件数は参考値です。</p>:<>
          <p>{changes.length? '変化した検査項目':'記録された判定に変化なし'}</p>
          {changes.map(c=><p key={c.id}>{c.name}：{labels[c.before]} → {labels[c.after]}</p>)}
          <p className="muted">判定の変化は改善や安全性を保証しません。検査時点の応答・外部データ・設定によって変わります。</p>
        </>}
      </section>}
      {selected.map(r=><details className="history-detail" key={r.id}><summary>{localDate(r.date)} — 詳細</summary>
        {r.severities&&<p>{Object.entries(r.severities).map(([s,n])=>severityLabels[s as keyof typeof severityLabels]+' '+n+'件').join(' / ')}</p>}
        {r.kind==='web'&&(r.checks?<div className="history-table-wrap"><table className="history-table"><thead><tr><th>検査項目</th><th>状態</th></tr></thead><tbody>{r.checks.map(c=><tr key={c.id}><td>{checkName(c.id)}</td><td>{labels[c.state]}</td></tr>)}</tbody></table></div>:<p>個別判定は未記録です。</p>)}
        <p>公開データ参照：{r.references.length}件{r.referencesTruncated?'（上限による打切りあり）':''}</p>
        <p className="muted">取り込み結果は未検証です。</p>
      </details>)}
    </>}
    <p className="muted">一括JSON-LD / Turtleは対象URL・日時・件数・判定・限定した公開データ参照を含む非公開の要約データです。元のレポート全文やリスク値・AI提案の全文は保持しません。一般公開しないでください。元ファイルは別途保存してください。Turtleと一括出力の再取込には未対応です。</p>
  </section>;
}
