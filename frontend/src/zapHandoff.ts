// Reconstruct ONLY two recorded check states as a fictional HTTP response.
// Not a copy of the observed response, anonymized raw HAR or independent scan.
export const HANDOFF_VERSION = 'header-state-reconstruction-1';
export const FIXTURE_ORIGIN = 'https://codeaudit-fixture.invalid';
const BODY = '<!doctype html><html lang="en"><head><title>CodeAudit fictional fixture</title></head><body><p>Educational fixture only.</p></body></html>';
type State = 'pass' | 'review';
type Input = {http_status: number; ruleset_version?: string; checks?: readonly {rule_id:string;state:string}[]};
type Projection = {csp:State; nosniff:State};
export function projectHandoff(report:Input):Projection|null {
  // Restrict to the known evaluator semantics, successful response and verified origin.
  // An overall partial report may contain these valid individual observations.
  if(report.ruleset_version!=='https-root-1.6' || !Number.isInteger(report.http_status) ||
     report.http_status<200 || report.http_status>=300 || !Array.isArray(report.checks))return null;
  const lookup=(id:string)=>report.checks!.filter(c=>c.rule_id===id);
  const verified=lookup('verification'),http=lookup('http'),csp=lookup('csp'),mime=lookup('nosniff');
  if(verified.length!==1||verified[0].state!=='pass'||http.length!==1||http[0].state!=='pass'||
     csp.length!==1||mime.length!==1)return null;
  const a=csp[0].state,b=mime[0].state;
  if((a!=='pass'&&a!=='review')||(b!=='pass'&&b!=='review'))return null;
  return {csp:a,nosniff:b};
}
function entry(projection:Projection,path:'/sample'|'/before'|'/after'){
  const headers=(items:readonly (readonly [string,string])[])=>items.map(([name,value])=>({name,value}));
  const responseHeaders:[string,string][]=[
    ['Content-Type','text/html; charset=utf-8'],['Content-Length',String(BODY.length)],['Cache-Control','no-store'],
    // Unrelated fields are fixed educational values, NOT observations.
    ['X-Frame-Options','DENY'],['Strict-Transport-Security','max-age=31536000'],
  ];
  if(projection.csp==='pass')responseHeaders.push(['Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'"]);
  if(projection.nosniff==='pass')responseHeaders.push(['X-Content-Type-Options','nosniff']);
  return {startedDateTime:'2026-11-29T00:00:00.000Z',time:1,
    request:{method:'GET',url:FIXTURE_ORIGIN+path,httpVersion:'HTTP/1.1',
      headers:headers([['Host','codeaudit-fixture.invalid'],['Accept','text/html']]),
      cookies:[],queryString:[],headersSize:-1,bodySize:0},
    response:{status:200,statusText:'OK',httpVersion:'HTTP/1.1',headers:headers(responseHeaders),
      cookies:[],content:{size:BODY.length,mimeType:'text/html',text:BODY},redirectURL:'',headersSize:-1,bodySize:BODY.length},
    cache:{},timings:{send:0,wait:1,receive:0},
    comment:'Fictional reconstruction of CSP and nosniff states only; not actual traffic.'};
}
function archive(entries:ReturnType<typeof entry>[]){
  return {log:{version:'1.2',creator:{name:'CodeAudit synthetic handoff',version:HANDOFF_VERSION},
    comment:'Synthetic HAR. Only CSP and nosniff state are represented. Other values are fictional.',entries}};
}
export function buildZapHandoff(report:Input){
  const projection=projectHandoff(report);
  if(!projection)return null;
  return archive([entry(projection,'/sample')]);
}
// CI only: use the same projection and HAR generator for two fictional reports.
export function buildLabHar(before:Input,after:Input){
  const a=projectHandoff(before),b=projectHandoff(after);
  if(!a||!b)throw new Error('Invalid synthetic fixture');
  return archive([entry(a,'/before'),entry(b,'/after')]);
}
