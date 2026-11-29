import {expect,test} from 'vitest';
import {webGraph,historyGraph,MAX_NODES,MAX_EDGES} from './lodGraph';
import {parseHistory} from './auditHistory';

const cve='CVE-2020-11022',ghsa='GHSA-2345-6789-cfgh';
const base={origin:'https://example.com',audited_at:'2026-11-29T01:00:00Z',findings:[]};
test('recorded edges and explicit suggestion semantics',()=>{
  const g=webGraph({...base,checks:[{rule_id:'csp',name:'CSP',state:'review',cwe_url:'https://cwe.mitre.org/data/definitions/693.html'}],
    library_lookup:{packages:[{package:'jquery',version:'3.4.1',purl:'pkg:npm/jquery@3.4.1',state:'match',advisories:[{id:ghsa,cves:[cve,cve]}]}],truncated:false,incomplete:false},
    risk_lookup:{records:[{cve,nvd:{state:'found',cvss:{score:6.1,version:'3.1'},kev_state:'unknown',cwes:['CWE-79']},epss:{state:'not_found',score:null,date:null}}],truncated:false,incomplete:false},
    defense_lookup:{recommendations:[{technique_id:'D3-ACH',evidence_truncated:false,evidence_refs:[{kind:'check',id:'csp'}]},{technique_id:'D3-SU',evidence_truncated:false,evidence_refs:[{kind:'cve',id:cve}]}]},
    ai_review:{state:'completed',recommendations:[{rank:1,id:cve,kind:'unverified_cve_candidate'}]}});
  expect(g.edges.filter(e=>e.relation==='cve_alias')).toHaveLength(1);
  expect(g.edges.filter(e=>e.relation==='suggested_countermeasure')).toHaveLength(2);
  expect(g.edges.some(e=>e.relation==='nvd_weakness'&&e.from==='nvd:'+cve)).toBe(true);
  expect(g.edges.some(e=>e.from==='check:csp'&&e.to.includes(cve))).toBe(false);
  expect(g.edges.some(e=>e.relation==='ai_priority')).toBe(true);
  expect(g.nodes.find(n=>n.id==='epss:'+cve)?.detail).toContain('未取得');
  expect(g.nodes.find(n=>n.id==='kev:'+cve)?.detail).toBe('不明');
  const ids=new Set(g.nodes.map(n=>n.id));
  expect(g.edges.every(e=>ids.has(e.from)&&ids.has(e.to))).toBe(true);
});
test('history only records summary-level relations and recorded check references',()=>{
  const r=parseHistory(JSON.stringify({audit_id:'a'.repeat(32),origin:'https://example.com',audited_at:base.audited_at,http_status:200,scope:'scope',findings:[],checks:[{rule_id:'csp',state:'review',cwe_url:'https://cwe.mitre.org/data/definitions/693.html'}],
    library_lookup:{packages:[{advisories:[{cves:[cve]}]}]}}}));
  const g=historyGraph([r]);
  expect(g.edges.some(e=>e.relation==='summary_reference'&&e.to.includes(cve))).toBe(true);
  expect(g.edges.some(e=>e.relation==='check_reference')).toBe(true);
  expect(g.edges.some(e=>e.relation==='cve_alias'||e.relation==='suggested_countermeasure')).toBe(false);
});
test('limits, invalid links, unknown recommendations',()=>{
  const g=webGraph({...base,checks:[{rule_id:'csp',name:'CSP',state:'review',reference_url:'javascript:alert(1)'}],
    library_lookup:{packages:[{package:'jquery',version:'3.4.1',purl:'pkg:npm/jquery@3.4.1',state:'match',advisories:[{id:ghsa,cves:Array.from({length:500},(_,i)=>'CVE-2020-'+(1000+i))}]}],truncated:false,incomplete:false},
    defense_lookup:{recommendations:[{technique_id:'constructor',evidence_truncated:false,evidence_refs:[]},{technique_id:'D3-SU',evidence_truncated:false,evidence_refs:[{kind:'cve',id:'CVE-2021-9999'}]}]}});
  expect(g.truncated).toBe(true);expect(g.nodes.length).toBeLessThanOrEqual(MAX_NODES);expect(g.edges.length).toBeLessThanOrEqual(MAX_EDGES);
  expect(g.nodes.some(n=>n.url?.startsWith('javascript:'))).toBe(false);
  expect(g.edges.some(e=>e.relation==='suggested_countermeasure')).toBe(false);
  const ids=new Set(g.nodes.map(n=>n.id));expect(g.edges.every(e=>ids.has(e.from)&&ids.has(e.to))).toBe(true);
});
