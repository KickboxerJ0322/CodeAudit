// CI only: generate paired documents for an independent RDF parser check.
import {mkdirSync,writeFileSync,readFileSync} from 'node:fs';
import {deepStrictEqual,ok} from 'node:assert';
import {webGraph} from '../src/lodGraph.ts';
import {join} from 'node:path';
import {toTurtle} from '../src/rdfTurtle.ts';
import {historyJsonLd,parseHistory} from '../src/auditHistory.ts';
import {zapJsonLd,parseZapReport} from '../src/zapImport.ts';
const dir=process.argv[2];if(!dir)throw Error('output dir required');mkdirSync(dir,{recursive:true});
const context={schema:'https://schema.org/',dct:'http://purl.org/dc/terms/',prov:'http://www.w3.org/ns/prov#',ca:'https://codeaudit-331230486346.asia-northeast1.run.app/vocab#'};
const web={'@context':context,'@id':'urn:codeaudit:web:fixture','@type':'schema:Report',
  'schema:about':{'@id':'https://example.com'},'schema:name':'日本語 "引用" \\ \n',
  'schema:hasPart':[{'@id':'urn:codeaudit:web:fixture:check:csp','@type':'schema:PropertyValue','schema:value':'review','dct:references':{'@id':'https://cwe.mitre.org/data/definitions/693.html'}},
    {'@id':'urn:codeaudit:web:fixture:risk:epss','@type':'schema:Observation','ca:epssProbability':0.0123,'ca:epssPercentile':0.75,'ca:lookupState':'found','schema:dateCreated':null,'schema:about':{'@id':'https://www.cve.org/CVERecord?id=CVE-2020-11022'}},
    {'@id':'urn:codeaudit:web:fixture:defense:D3-ACH','@type':'ca:CountermeasureRecommendation','ca:evidenceCount':1,'ca:evidenceTruncated':false,'ca:suggestedTechnique':{'@id':'http://d3fend.mitre.org/ontologies/d3fend.owl#ApplicationConfigurationHardening'},'prov:wasDerivedFrom':[{'@id':'urn:codeaudit:web:fixture:check:csp'}]}]};
const history=historyJsonLd([parseHistory(JSON.stringify({audit_id:'a'.repeat(32),repository_url:'https://github.com/example/repo',commit_sha:'a'.repeat(40),audited_at:'2026-11-29T00:00:00Z',status:'partial',findings:[{source:'trivy',severity:'high',evidence:'PRIVATE'}]}))],'fixture');
const zap=zapJsonLd(parseZapReport(JSON.stringify({site:[{alerts:[{pluginid:'10010',alertRef:'10010',cweid:'1004',riskcode:'1'}]}]})),'fixture');
for(const [name,doc] of Object.entries({web,history,zap})){
  writeFileSync(join(dir,name+'.jsonld'),JSON.stringify(doc));
  writeFileSync(join(dir,name+'.ttl'),toTurtle(doc));
}

if(process.argv.includes('--integration')){
  const raw=readFileSync(join(dir,'web-integration.json'),'utf8');
  const ld=readFileSync(join(dir,'web-integration.jsonld'),'utf8');
  const a=parseHistory(raw),b=parseHistory(ld);
  deepStrictEqual([a.id,a.target,a.date,a.status,a.version,a.count],[b.id,b.target,b.date,b.status,b.version,b.count]);
  deepStrictEqual(a.checks?.map(c=>[c.id,c.state]),b.checks?.map(c=>[c.id,c.state]));
  const graph=webGraph(JSON.parse(raw));
  for(const relation of ['cve_alias','nvd_weakness','suggested_countermeasure','ai_priority']){
    ok(graph.edges.some(e=>e.relation===relation),'Missing recorded relationship: '+relation);
  }
  ok(graph.nodes.some(n=>n.label==='EPSS'),'Missing EPSS observation');
  writeFileSync(join(dir,'web-integration.ttl'),toTurtle(JSON.parse(ld)));
  console.log('Backend export -> history, graph, Turtle verified');
}
