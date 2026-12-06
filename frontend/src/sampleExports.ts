import {markdownBlob} from './downloads';
import {toTurtle} from './rdfTurtle';
import {exportExtension,type ExportFormat} from './ReportDownloads';
type Kind='code'|'public'|'web';
export function sampleExport(kind:Kind,format:ExportFormat):Blob {
  const name={code:'CodeAudit',public:'PublicAudit',web:'WebAudit'}[kind];
  const title=kind==='code'?'入力値の長さ上限を確認':'CSPの設定を確認';
  const guidance=kind==='code'?'入力値の長さに上限を設けます。':'必要な配信元を整理し、CSPを設定して画面の動作を確認します。';
  const report={sample:true,status:'not_executed',audit_kind:kind,
    target:kind==='code'?'https://github.com/example/demo-repository':'https://example.invalid',
    description:'画面表示の一部をまとめた架空サンプルです。監査は実行していません。',
    findings:[{title,remediation:guidance}]};
  const document={'@context':{schema:'https://schema.org/',dct:'http://purl.org/dc/terms/',ca:'https://codeaudit-331230486346.asia-northeast1.run.app/vocab#'},
    '@id':'urn:codeaudit:sample:'+kind,'@type':'schema:Report','schema:name':name+' 画面サンプル',
    'ca:sample':true,'ca:auditStatus':'not_executed','schema:description':report.description,
    'schema:hasPart':[{'@id':'urn:codeaudit:sample:'+kind+':finding','@type':'schema:CreativeWork',
      'schema:name':title,'schema:text':guidance}]};
  if(format==='markdown') return markdownBlob('# '+name+' 画面サンプル\n\n'+report.description+'\n\n## '+title+'\n\n'+guidance+'\n');
  if(format==='ttl') return new Blob([toTurtle(document)],{type:'text/turtle;charset=utf-8'});
  return new Blob([JSON.stringify(format==='json'?report:document,null,2)],{type:format==='json'?'application/json':'application/ld+json'});
}
export function downloadSample(kind:Kind,format:ExportFormat) {
  const address=URL.createObjectURL(sampleExport(kind,format));
  const link=document.createElement('a');link.href=address;
  link.download='codeaudit-'+kind+'-sample.'+exportExtension(format);link.click();
  setTimeout(()=>URL.revokeObjectURL(address),1000);
}
