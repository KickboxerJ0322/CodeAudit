import {expect,test} from 'vitest';
import {parseHistory,mergeHistory,compareWeb,historyJsonLd} from './auditHistory';
const id='a'.repeat(32);
const web=(extra:object={})=>({audit_id:id,origin:'https://example.com',audited_at:'2026-11-29T01:00:00Z',http_status:200,scope:'scope',audit_status:'completed',ruleset_version:'https-root-1.6',findings:[],checks:[{rule_id:'hsts',state:'review',evidence:'SECRET',cwe_url:'https://cwe.mitre.org/data/definitions/319.html'}],...extra});
const parse=(x:unknown)=>parseHistory(JSON.stringify(x));
test('private projection and comparable changed states',()=>{
  const a=parse(web()),b=parse(web({audit_id:'b'.repeat(32),audited_at:'2026-11-30T01:00:00Z',checks:[{rule_id:'hsts',state:'pass'}]}));
  expect(compareWeb(a,b)?.[0]).toMatchObject({before:'review',after:'pass'});
  expect(compareWeb(a,{...b,status:'partial'})).toBeNull();
  expect(compareWeb(a,{...b,version:'https-root-1.5'})).toBeNull();
  expect(compareWeb(a,{...b,target:'https://other.example'})).toBeNull();
  expect(compareWeb(a,{...b,checks:null})).toBeNull();
  const out=JSON.stringify(historyJsonLd([a,b],'fixture'));
  expect(out).toContain('imported-unverified');expect(out).toContain('private');
  expect(out).toContain('https://cwe.mitre.org/data/definitions/319.html');
  expect(out).not.toContain('SECRET');expect(out).not.toContain(id);
});
test('old reports are unknown, code counts derived and deduplicated',()=>{
  const a=parse(web({audit_status:undefined,checks:undefined}));
  expect(a.status).toBe('unknown');expect(a.checks).toBeNull();
  expect(()=>mergeHistory([a],a)).toThrow();
  const code=parse({audit_id:id,repository_url:'https://github.com/example/repo',audited_at:'2026-11-29T01:00:00Z',commit_sha:'f'.repeat(40),status:'partial',findings:[{severity:'high',source:'trivy',evidence:'SECRET'}]});
  expect(code.severities?.high).toBe(1);expect(code.count).toBe(1);
  expect(JSON.stringify(code)).not.toContain('SECRET');expect(compareWeb(a,code)).toBeNull();
});
test('first party JSON-LD without remote resolution',()=>{
  const raw={'@context':{schema:'https://schema.org/',dct:'http://purl.org/dc/terms/'},'@id':'urn:codeaudit:web:'+id,'@type':'schema:Report','schema:name':'CodeAudit WebAudit','schema:about':{'@id':'https://example.com'},'schema:dateCreated':'2026-11-29T01:00:00Z','schema:version':'https-headers-1.1','schema:hasPart':[{'@id':'urn:codeaudit:web:'+id+':check:hsts','@type':'schema:PropertyValue','schema:propertyID':'hsts','schema:value':'pass'}]};
  expect(parse(raw).checks?.[0].state).toBe('pass');
  expect(()=>parse({...raw,'@context':'https://evil.example/context'})).toThrow();
  expect(()=>parse(web({origin:'https://example.com/?secret=1'}))).toThrow();
  expect(()=>parse(web({checks:[{rule_id:'hsts',state:'invented'}]}))).toThrow();
  expect(()=>parse({sample:true})).toThrow();
  let nested:unknown={};for(let i=0;i<35;i++)nested={nested};
  expect(()=>parse(web({nested}))).toThrow();
});
