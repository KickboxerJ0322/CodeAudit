// Local, bounded projection of CodeAudit exports. No network, storage or JSON-LD
// context expansion. Imported assertions are unverified and are never published.
export const MAX_FILES = 20;
export const MAX_FILE_BYTES = 2 * 1024 * 1024;
export const MAX_TOTAL_BYTES = 10 * 1024 * 1024;
const CA = 'https://codeaudit-331230486346.asia-northeast1.run.app/vocab#';
const CONTEXT = { schema: 'https://schema.org/', dct: 'http://purl.org/dc/terms/', prov: 'http://www.w3.org/ns/prov#', ca: CA };
const states = ['pass', 'review', 'not_applicable', 'not_tested', 'error'] as const;
const severities = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type CheckState = typeof states[number];
type Severity = typeof severities[number];
type Obj = Record<string, unknown>;
const ruleNames: Record<string, string> = {
  verification:'管理権限の確認', https:'HTTPS・証明書検証', tls:'TLS接続', certificate:'証明書有効残日数', http:'HTTP応答',
  hsts:'HSTS', nosniff:'X-Content-Type-Options', frame:'フレーム埋め込み制御', csp:'Content Security Policy',
  cookie_secure:'Cookie Secure', cookie_httponly:'Cookie HttpOnly', cookie_samesite:'Cookie SameSite',
  zap:'ZAP', gemini:'Gemini', cve:'CVE照合', html:'HTML・JavaScript', html_http_resources:'HTTPリソース参照',
  html_http_forms:'HTTPフォーム送信先', html_script_integrity:'外部スクリプトの完全性属性', cve_risk_data:'CVSS・EPSS・KEV公開情報',
};
export type HistoryCheck = { id: string; state: CheckState; references: string[] };
export type HistoryRow = {
  id: string; kind: 'code'|'web'; target: string; date: string;
  status: 'completed'|'partial'|'failed'|'unknown'; version: string|null; commit: string|null;
  count: number; severities: Record<Severity,number>|null; checks: HistoryCheck[]|null;
  references: string[]; referencesTruncated: boolean;
};
const fail = (): never => { throw Error('未対応または不正な監査レポートです。'); };
function obj(x: unknown): Obj {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return fail();
  return x as Obj;
}
function arr(x: unknown, limit: number): unknown[] {
  if (!Array.isArray(x) || x.length > limit) return fail();
  return x;
}
function str(x: unknown, re: RegExp): string {
  if (typeof x !== 'string' || !re.test(x)) return fail();
  return x;
}
function checkShape(root: unknown) {
  const stack: {value:unknown; depth:number}[] = [{value:root,depth:0}];
  let count=0;
  while(stack.length) {
    const {value,depth}=stack.pop()!;
    if (++count > 200000 || depth > 32) fail();
    if(value && typeof value==='object') {
      const children=Object.values(value);
      if(children.length>20000 || stack.length+children.length>200000) fail();
      for(const child of children) stack.push({value:child,depth:depth+1});
    }
  }
}
function dateValue(x: unknown) {
  const s=str(x,/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/);
  const d=new Date(s);
  if(!Number.isFinite(d.getTime())) return fail();
  return d.toISOString();
}
function targetValue(x:unknown, kind:HistoryRow['kind']) {
  if(typeof x!=='string'||x.length>300) return fail();
  if(kind==='code') return str(x,/^https:\/\/github\.com\/[A-Za-z0-9-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/);
  return str(x,/^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/);
}
function status(x:unknown): HistoryRow['status'] {
  return x==='completed'||x==='partial'||x==='failed'?x:'unknown';
}
function version(x:unknown) {
  return typeof x==='string' && /^https-(?:root|headers)-\d{1,3}\.\d{1,3}$/.test(x)?x:null;
}
export function reference(x:unknown): string|null {
  if(typeof x!=='string'||x.length>250) return null;
  const patterns=[
    /^https:\/\/cwe\.mitre\.org\/data\/definitions\/[1-9]\d{0,5}\.html$/,
    /^https:\/\/www\.cve\.org\/CVERecord\?id=CVE-\d{4}-\d{4,12}$/,
    /^https:\/\/nvd\.nist\.gov\/vuln\/detail\/CVE-\d{4}-\d{4,12}$/,
    /^https:\/\/osv\.dev\/vulnerability\/(?:CVE-\d{4}-\d{4,12}|GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4})$/,
    /^http:\/\/d3fend\.mitre\.org\/ontologies\/d3fend\.owl#(?:ApplicationConfigurationHardening|ActiveCertificateAnalysis|SoftwareInventory|SoftwareUpdate)$/,
    /^https:\/\/d3fend\.mitre\.org\/technique\/d3f:(?:ApplicationConfigurationHardening|ActiveCertificateAnalysis|SoftwareInventory|SoftwareUpdate)\/$/,
    /^https:\/\/(?:osv\.dev\/|api\.osv\.dev\/v1\/query|api\.first\.org\/data\/v1\/epss|nvd\.nist\.gov\/developers\/vulnerabilities|www\.cisa\.gov\/known-exploited-vulnerabilities-catalog)$/,
    /^https:\/\/developer\.mozilla\.org\/ja\/docs\/Web\/(?:Security\/Defenses\/(?:Mixed_content|Subresource_Integrity)|HTTP\/Reference\/Headers\/Content-Security-Policy\/form-action)$/,
    /^pkg:npm\/(?:jquery|bootstrap|lodash|moment|axios)@\d{1,6}\.\d{1,6}\.\d{1,6}$/,
  ];
  return patterns.some(p=>p.test(x))?x:null;
}
function refs(...xs:unknown[]) {return [...new Set(xs.map(reference).filter((v):v is string=>v!==null))].sort();}
function idOf(x:unknown):unknown {return x&&typeof x==='object'&&!Array.isArray(x)?(x as Obj)['@id']:null;}
function readChecks(items:unknown[], ld=false):HistoryCheck[] {
  const result:HistoryCheck[]=[];const seen=new Set<string>();
  for(const raw of items) {
    const c=obj(raw), key=ld?c['schema:propertyID']:c.rule_id, state=ld?c['schema:value']:c.state;
    // Future rules are not silently reported as known checks.
    if(typeof key!=='string'||!Object.hasOwn(ruleNames,key)||seen.has(key)||!states.includes(state as CheckState)) fail();
    seen.add(key as string);
    result.push({id:key as string,state:state as CheckState,references:ld?refs(idOf(c['dct:references'])):refs(c.cwe_url,c.reference_url)});
  }
  return result.sort((a,b)=>a.id.localeCompare(b.id));
}
function collectRefs(root:unknown):{references:string[];referencesTruncated:boolean} {
  // Select public identifiers only; never copy arbitrary evidence or dereference.
  const out=new Set<string>(), stack=[root];
  while(stack.length) {
    const value=stack.pop();
    if(typeof value==='string') {const r=reference(value);if(r) out.add(r);}
    else if(value&&typeof value==='object') for(const [k,v] of Object.entries(value)) {
      if(['evidence','guidance','remediation','description','schema:description','schema:text','title','summary','reason','impact','file','files','excluded_files','@context'].includes(k)) continue;
      stack.push(v);
      if(['cve','cves','cwe','cwes'].includes(k)) {
        for(const item of Array.isArray(v)?v:[v]) {
          if(typeof item!=='string') continue;
          if(/^CVE-\d{4}-\d{4,12}$/.test(item)) out.add('https://www.cve.org/CVERecord?id='+item);
          if(/^CWE-[1-9]\d{0,5}$/.test(item)) out.add('https://cwe.mitre.org/data/definitions/'+item.slice(4)+'.html');
        }
      }
    }
  }
  return {references:[...out].sort().slice(0,300), referencesTruncated:out.size>300};
}
export function parseHistory(text:string):HistoryRow {
  if(new TextEncoder().encode(text).length>MAX_FILE_BYTES) fail();
  const root=obj(JSON.parse(text.replace(/^\uFEFF/,'')));
  checkShape(root);
  if(root.sample===true) fail();
  if(root['@id']!==undefined) {
    // Only the first-party compact WebAudit JSON-LD export, never general RDF.
    const id=str(root['@id'],/^urn:codeaudit:web:[A-Za-z0-9_-]{32}$/).slice('urn:codeaudit:web:'.length);
    if(root['@type']!=='schema:Report'||root['schema:name']!=='CodeAudit WebAudit') fail();
    const context=obj(root['@context']);
    for(const [k,v] of Object.entries(context)) if(!Object.hasOwn(CONTEXT,k)||CONTEXT[k as keyof typeof CONTEXT]!==v) fail();
    if(context.schema!==CONTEXT.schema||context.dct!==CONTEXT.dct) fail();
    const parts=arr(root['schema:hasPart'],2000).map(obj);
    const findings=parts.filter(p=>p['@type']==='schema:CreativeWork'&&typeof p['@id']==='string'&&/^urn:codeaudit:web:[A-Za-z0-9_-]{32}:(?:hsts|nosniff|frame|csp|cookie_secure|cookie_httponly|cookie_samesite)$/.test(p['@id']));
    const items=parts.filter(p=>p['@type']==='schema:PropertyValue'&&typeof p['@id']==='string'&&p['@id'].startsWith('urn:codeaudit:web:'+id+':check:'));
    return {id,kind:'web',target:targetValue(idOf(root['schema:about']),'web'),date:dateValue(root['schema:dateCreated']),
      status:status(root['ca:auditStatus']),version:version(root['schema:version']),commit:null,count:findings.length,
      severities:null,checks:items.length?readChecks(items,true):null,...collectRefs(parts)};
  }
  const id=str(root.audit_id,/^[A-Za-z0-9_-]{32}$/), date=dateValue(root.audited_at);
  const findings=arr(root.findings,10000).map(obj);
  if(root.origin!==undefined&&root.repository_url===undefined) {
    if(typeof root.scope!=='string'||typeof root.http_status!=='number') fail();
    for(const f of findings) if(typeof f.rule_id!=='string'||!Object.hasOwn(ruleNames,f.rule_id)) fail();
    return {id,kind:'web',target:targetValue(root.origin,'web'),date,status:status(root.audit_status),
      version:version(root.ruleset_version),commit:null,count:findings.length,severities:null,
      checks:root.checks===undefined?null:readChecks(arr(root.checks,100)),...collectRefs({findings,checks:root.checks,library_lookup:root.library_lookup,risk_lookup:root.risk_lookup,defense_lookup:root.defense_lookup})};
  }
  if(root.origin!==undefined||!['completed','partial','failed'].includes(String(root.status))) fail();
  const counts={critical:0,high:0,medium:0,low:0,info:0};
  for(const f of findings) {
    if(!severities.includes(f.severity as Severity)||!['gitleaks','semgrep','trivy','gemini'].includes(String(f.source))) fail();
    counts[f.severity as Severity]++;
  }
  const commit=root.commit_sha===null?null:str(root.commit_sha,/^[a-f0-9]{40}$/);
  return {id,kind:'code',target:targetValue(root.repository_url,'code'),date,status:status(root.status),
    version:null,commit,count:findings.length,severities:counts,checks:null,references:[],referencesTruncated:false};
}
export function mergeHistory(existing:HistoryRow[],incoming:HistoryRow):HistoryRow[] {
  const found=existing.find(r=>r.id===incoming.id&&r.kind===incoming.kind);
  if(found) {
    // JSON and JSON-LD for the same audit may have different projection detail.
    // Do not silently overwrite or count the same audit twice.
    if(found.target!==incoming.target||found.date!==incoming.date||found.count!==incoming.count) throw Error('同一監査IDの内容が異なります。');
    throw Error('同一監査は読み込み済みです。');
  }
  if(existing.length>=MAX_FILES) throw Error('履歴は最大20件です。');
  return [...existing,incoming].sort((a,b)=>a.date.localeCompare(b.date)||a.id.localeCompare(b.id));
}
export function compareWeb(a:HistoryRow,b:HistoryRow) {
  if(a.kind!=='web'||b.kind!=='web'||a.target!==b.target||!a.version||a.version!==b.version||!a.checks||!b.checks||
     a.status!=='completed'||b.status!=='completed'||a.date===b.date) return null;
  const before=a.checks, after=b.checks;
  if(before.length!==after.length||before.some((c,i)=>c.id!==after[i].id)) return null;
  return before.filter((c,i)=>c.state!==after[i].state).map(c=>({id:c.id,name:ruleNames[c.id],before:c.state,after:after.find(d=>d.id===c.id)!.state}));
}
export const checkName=(id:string)=>ruleNames[id]??id;
export function historyJsonLd(rows:HistoryRow[], datasetId:string) {
  // Use a new local dataset and private report identifiers. This is a summary,
  // not a lossless copy of the original reports and not an open dataset.
  const dataset='urn:uuid:'+datasetId;
  const reports=rows.map((r,i)=>{
    const id=dataset+':report:'+i;
    return {'@id':id,'@type':'schema:Report','schema:name':r.kind==='web'?'WebAudit history summary':'CodeAudit history summary',
      'schema:about':{'@id':r.target},'schema:dateCreated':r.date,'schema:version':r.version,
      'ca:assertionStatus':'imported-unverified','ca:auditStatus':r.status,'ca:findingCount':r.count,
      'ca:commitSha':r.commit,'ca:severityCounts':r.severities?severities.map(s=>({'@type':'schema:PropertyValue','schema:propertyID':s,'schema:value':r.severities![s]})):[],
      'ca:referencesTruncated':r.referencesTruncated,'dct:references':r.references.map(uri=>({'@id':uri})),
      'schema:hasPart':(r.checks??[]).map(c=>({'@id':id+':check:'+c.id,'@type':'schema:PropertyValue',
        'schema:propertyID':c.id,'schema:name':checkName(c.id),'schema:value':c.state,'dct:references':c.references.map(uri=>({'@id':uri}))})),
      'ca:checksRecorded':r.checks!==null};
  });
  return {'@context':CONTEXT,'@graph':[{'@id':dataset,'@type':'schema:Dataset','schema:name':'CodeAudit private history summary',
    'schema:version':'history-1','ca:assertionStatus':'imported-unverified','ca:publicationStatus':'private',
    'schema:hasPart':reports.map(r=>({'@id':r['@id']}))},...reports]};
}
