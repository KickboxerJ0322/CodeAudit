export type ExportFormat = 'markdown' | 'json' | 'jsonld' | 'ttl';
export const REPORT_FORMATS: {format:ExportFormat;label:string;extension:string;description:string}[] = [
  {format:'markdown',label:'Markdown',extension:'md',description:'人が読みやすい報告書。説明・表・改善案の共有に向く'},
  {format:'json',label:'JSON',extension:'json',description:'検査項目・判定・数値などを、プログラムで扱う'},
  {format:'jsonld',label:'JSON-LD',extension:'jsonld',description:'識別子・URIで、CVE・CWEなどとのつながりを表す'},
  {format:'ttl',label:'Turtle',extension:'ttl',description:'JSON-LDと同じRDFの関係を、別の記法で保存する'},
];
export function exportExtension(format:ExportFormat) {
  return REPORT_FORMATS.find(item=>item.format===format)!.extension;
}
export default function ReportDownloads({onDownload,disabled=false}: {
  onDownload:(format:ExportFormat)=>void|Promise<void>;disabled?:boolean;
}) {
  return <div className="actions" aria-label="監査レポートの保存形式">
    {REPORT_FORMATS.map(item=><button key={item.format} type="button" className="secondary" disabled={disabled}
      title={item.description} onClick={()=>void onDownload(item.format)}>{item.label} ↓</button>)}
  </div>;
}
export function ReportFormatsInfo() {
  return <section className="panel web-audit-info"><h2>3つの監査で共通の保存形式</h2>
    <div className="history-table-wrap"><table className="history-table"><thead><tr><th>形式</th><th>用途</th></tr></thead><tbody>
      {REPORT_FORMATS.map(item=><tr key={item.format}><td>{item.label}</td><td>{item.description}</td></tr>)}
    </tbody></table></div><p className="muted">結果は自動公開しません。必要な形式を、閲覧期限内に手元へ保存してください。</p>
  </section>;
}
