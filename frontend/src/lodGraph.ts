// A local visualization projection of recorded relationships, not RDF inference.
import {checkName,reference,type HistoryRow} from './auditHistory.ts';

export type NodeKind = 'report'|'check'|'library'|'advisory'|'cve'|'cwe'|'risk'|'defense'|'ai'|'source';
export type GraphNode = {id:string;kind:NodeKind;label:string;detail?:string;url?:string};
export type GraphEdge = {from:string;to:string;relation:string;label:string};
export type LodGraph = {nodes:GraphNode[];edges:GraphEdge[];truncated:boolean};
export const MAX_NODES=160, MAX_EDGES=300;
export const kindLabels:Record<NodeKind,string>={report:'監査',check:'検査項目',library:'ライブラリ候補',advisory:'OSV',cve:'CVE',cwe:'CWE',risk:'公開リスク情報',defense:'D3FEND',ai:'AI提案',source:'参照資料'};

const CVE=/^CVE-\d{4}-\d{4,12}$/;
const GHSA=/^GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}$/;
const D3:Record<string,{local:string;label:string}>={
  'D3-ACH':{local:'ApplicationConfigurationHardening',label:'設定の強化'},
  'D3-ACA':{local:'ActiveCertificateAnalysis',label:'証明書分析'},
  'D3-SWI':{local:'SoftwareInventory',label:'資産の把握'},
  'D3-SU':{local:'SoftwareUpdate',label:'ソフトウェア更新'},
};
const NS='http://d3fend.mitre.org/ontologies/d3fend.owl#';
const PAGE='https://d3fend.mitre.org/technique/d3f:';
const stateLabel:Record<string,string>={pass:'確認済み',review:'要確認',not_applicable:'対象外',not_tested:'未検査',error:'失敗',completed:'完了',partial:'部分監査',failed:'失敗',unknown:'未記録'};
function publicNode(value:unknown):GraphNode|null{
  const uri=reference(value);
  if(!uri)return null;
  for(const [id,d] of Object.entries(D3)){
    if(uri===NS+d.local||uri===PAGE+d.local+'/')return {id:NS+d.local,kind:'defense',label:id+' '+d.label,url:PAGE+d.local+'/'};
  }
  const cwe=uri.match(/\/definitions\/(\d+)\.html$/);
  if(cwe)return {id:uri,kind:'cwe',label:'CWE-'+cwe[1],url:uri};
  const cve=uri.match(/^https:\/\/www\.cve\.org\/CVERecord\?id=(CVE-[\d-]+)$/);
  if(cve)return {id:uri,kind:'cve',label:cve[1],url:uri};
  if(uri.startsWith('https://osv.dev/vulnerability/'))return {id:uri,kind:'advisory',label:uri.split('/').pop()!,url:uri};
  if(uri.startsWith('pkg:npm/'))return {id:uri,kind:'library',label:uri.slice(8)};
  if(uri.startsWith('https://nvd.nist.gov/vuln/detail/'))return {id:uri,kind:'source',label:'NVD '+uri.split('/').pop(),url:uri};
  const name=uri.includes('first.org')?'FIRST EPSS':uri.includes('cisa.gov')?'CISA KEV':uri.includes('osv.dev')?'OSV API':uri.includes('nist.gov')?'NVD API':'MDN '+uri.split('/').pop();
  return {id:uri,kind:'source',label:name,url:uri};
}

class Builder{
  private nodes=new Map<string,GraphNode>();
  private edges=new Map<string,GraphEdge>();
  truncated=false;
  add(node:GraphNode|null):string|null{
    if(!node)return null;
    if(this.nodes.has(node.id))return node.id;
    if(this.nodes.size>=MAX_NODES){this.truncated=true;return null;}
    this.nodes.set(node.id,node);return node.id;
  }
  public(value:unknown){return this.add(publicNode(value));}
  edge(from:string|null,to:string|null,relation:string,label:string){
    if(!from||!to||from===to||!this.nodes.has(from)||!this.nodes.has(to))return;
    const id=JSON.stringify([from,to,relation]);
    if(this.edges.has(id))return;
    if(this.edges.size>=MAX_EDGES){this.truncated=true;return;}
    this.edges.set(id,{from,to,relation,label});
  }
  result():LodGraph{return {nodes:[...this.nodes.values()],edges:[...this.edges.values()],truncated:this.truncated};}
}
const cveUri=(c:string)=>'https://www.cve.org/CVERecord?id='+c;
const osvUri=(c:string)=>'https://osv.dev/vulnerability/'+c;
type WebGraphInput={
  origin:string;audited_at:string;
  checks?:{rule_id:string;name:string;state:string;cwe_url?:string;reference_url?:string}[];
  findings:{rule_id:string;title:string;cwe_url:string}[];
  library_lookup?:{packages:{package:string;version:string;purl:string;state:string;advisories:{id:string;cves:string[]}[]}[];truncated:boolean;incomplete:boolean};
  risk_lookup?:{records:{cve:string;nvd:{state:string;cvss:{score:number;version:string}|null;kev_state:string;cwes:string[]};epss:{state:string;score:number|null;date:string|null}}[];truncated:boolean;incomplete:boolean};
  defense_lookup?:{recommendations:{technique_id:string;evidence_truncated:boolean;evidence_refs:{kind:string;id:string}[]}[]};
  ai_review?:{state:string;recommendations:{rank:number;id:string;kind:string}[]};
};

export function webGraph(report:WebGraphInput):LodGraph{
  const b=new Builder();
  const root=b.add({id:'audit',kind:'report',label:'WebAudit',detail:report.origin+' / '+report.audited_at});
  const checks=new Map<string,string|null>();
  const libs=new Map<string,string|null>();
  const advisories=new Map<string,string|null>();
  const cves=new Map<string,string|null>();
  for(const c of report.checks??[]){
    const id=b.add({id:'check:'+c.rule_id,kind:'check',label:c.name,detail:stateLabel[c.state]??'未記録'});
    checks.set(c.rule_id,id);b.edge(root,id,'has_check','検査項目');
    b.edge(id,b.public(c.cwe_url),'rule_weakness','ルールの参考CWE');
    b.edge(id,b.public(c.reference_url),'reference','参考資料');
  }
  // Historical reports may have findings but no check-level observations.
  for(const f of report.findings){
    const id=checks.get(f.rule_id)??b.add({id:'finding:'+f.rule_id,kind:'check',label:f.title,detail:'設定上の指摘'});
    checks.set(f.rule_id,id);b.edge(root,id,'has_check','検査項目');
    b.edge(id,b.public(f.cwe_url),'rule_weakness','ルールの参考CWE');
  }
  // First register known library and risk nodes, before expanding large alias lists.
  for(const [i,p] of (report.library_lookup?.packages??[]).entries()){
    const id=b.add({id:'library:'+i,kind:'library',label:p.package+' '+p.version,detail:'CDN参照候補・実体未検証 / '+p.state});
    libs.set(String(i),id);b.edge(root,id,'library_candidate','ライブラリ候補');
    b.edge(id,b.public(p.purl),'package_identifier','PURL識別子');
  }
  for(const row of report.risk_lookup?.records??[]){
    if(!CVE.test(row.cve))continue;
    const c=b.public(cveUri(row.cve));cves.set(row.cve,c);
    const nvd=b.add({id:'nvd:'+row.cve,kind:'risk',label:'NVD / CVSS',detail:row.nvd.cvss?'CVSS v'+row.nvd.cvss.version+' '+row.nvd.cvss.score+' / '+row.nvd.state:'CVSS 未取得 / '+row.nvd.state,
      url:'https://nvd.nist.gov/vuln/detail/'+row.cve});
    b.edge(root,nvd,'public_observation','公開データ観測');
    b.edge(nvd,c,'about_cve','CVEについて');
    for(const cwe of row.nvd.cwes)if(/^CWE-[1-9]\d{0,5}$/.test(cwe)){
      b.edge(nvd,b.public('https://cwe.mitre.org/data/definitions/'+cwe.slice(4)+'.html'),'nvd_weakness','NVDの関連CWE');
    }
    const epss=b.add({id:'epss:'+row.cve,kind:'risk',label:'EPSS',detail:row.epss.score===null?'未取得 / '+row.epss.state:(row.epss.score*100).toFixed(4)+'% / '+(row.epss.date??'日付未記録'),url:'https://www.first.org/epss/'});
    b.edge(root,epss,'public_observation','公開データ観測');b.edge(epss,c,'about_cve','CVEについて');
    const kev=b.add({id:'kev:'+row.cve,kind:'risk',label:'KEV（NVD経由）',detail:row.nvd.kev_state==='listed'?'掲載あり':row.nvd.kev_state==='not_reported_by_nvd'?'NVD応答に掲載情報なし':'不明',
      url:'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'});
    b.edge(nvd,kev,'mirrored_kev','NVD経由の掲載情報');b.edge(kev,c,'about_cve','CVEについて');
  }
  for(const [i,p] of (report.library_lookup?.packages??[]).entries()){
    for(const a of p.advisories){
      if(!CVE.test(a.id)&&!GHSA.test(a.id))continue;
      const id=b.public(osvUri(a.id));advisories.set(a.id,id);
      b.edge(libs.get(String(i))??null,id,'advisory_candidate','OSV一致候補');
      for(const alias of a.cves){
        if(!CVE.test(alias))continue;
        const c=b.public(cveUri(alias));cves.set(alias,c);
        b.edge(id,c,'cve_alias','CVE別名');
      }
    }
  }
  for(const row of report.defense_lookup?.recommendations??[]){
    if(!Object.hasOwn(D3,row.technique_id))continue;
    const d=b.public(NS+D3[row.technique_id].local);
    for(const ref of row.evidence_refs){
      const from=ref.kind==='check'?checks.get(ref.id):ref.kind==='library'?libs.get(ref.id):
        ref.kind==='advisory'?advisories.get(ref.id):ref.kind==='cve'?cves.get(ref.id):null;
      b.edge(from??null,d,'suggested_countermeasure','CodeAudit独自の対策提案');
    }
    if(row.evidence_truncated)b.truncated=true;
  }
  if(report.ai_review?.state==='completed'){
    const ai=b.add({id:'ai',kind:'ai',label:'Gemini 優先順位',detail:'既存候補に対するAI提案'});
    b.edge(root,ai,'ai_review','AI提案');
    for(const r of report.ai_review.recommendations){
      const to=r.kind==='configuration_review'?checks.get(r.id):r.kind==='unverified_cve_candidate'?cves.get(r.id):advisories.get(r.id);
      b.edge(ai,to??null,'ai_priority','優先順位 '+r.rank);
    }
  }
  if(report.library_lookup?.truncated||report.risk_lookup?.truncated)b.truncated=true;
  return b.result();
}

export function historyGraph(rows:HistoryRow[]):LodGraph{
  const b=new Builder();
  const root=b.add({id:'history',kind:'report',label:'AUDIT HISTORY',detail:'取り込み要約・未検証'});
  // Register each report first so large reference lists do not hide other audits.
  for(const [i,r] of rows.entries()){
    const id=b.add({id:'report:'+i,kind:'report',label:r.date.slice(0,10)+' '+(r.kind==='web'?'WEB':'CODE'),
      detail:r.target+' / '+r.date+' / '+(stateLabel[r.status]??'未記録')});
    b.edge(root,id,'has_report','取り込み監査');
  }
  for(const [i,r] of rows.entries()){
    const id='report:'+i;
    for(const c of r.checks??[]){
      const check=b.add({id:id+':check:'+c.id,kind:'check',label:checkName(c.id),detail:stateLabel[c.state]??'未記録'});
      b.edge(id,check,'has_check','記録済み判定');
      for(const uri of c.references)b.edge(check,b.public(uri),'check_reference','検査項目の参照');
    }
    // Flat references in the existing history projection do not establish
    // package-CVE, CVE-CWE or CVE-D3FEND relationships.
    for(const uri of r.references)b.edge(id,b.public(uri),'summary_reference','要約に含まれるURI');
    if(r.referencesTruncated)b.truncated=true;
  }
  return b.result();
}
