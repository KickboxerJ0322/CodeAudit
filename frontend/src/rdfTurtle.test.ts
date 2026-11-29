import {expect,test} from 'vitest';
import {toTurtle,turtleBlob} from './rdfTurtle';
import {historyJsonLd,parseHistory} from './auditHistory';
import {parseZapReport,zapJsonLd} from './zapImport';
const context={schema:'https://schema.org/',dct:'http://purl.org/dc/terms/'};
const root={'@context':context,'@id':'urn:test:1','@type':'schema:Report'};
test('literal escaping, IRIs, native types and omission',()=>{
  const ttl=toTurtle({...root,'schema:name':'日本語 "quoted" \\ \n \t \u0001',
    'schema:about':{'@id':'https://example.com/'},'schema:position':1,'schema:value':0.125,
    'schema:isAccessibleForFree':false,'schema:dateCreated':null,'schema:hasPart':[]});
  expect(ttl).toContain('a schema:Report .');
  expect(ttl).toContain('schema:about <https://example.com/> .');
  expect(ttl).toContain('schema:name "日本語 \\"quoted\\" \\\\ \\n \\t \\u0001" .');
  expect(ttl).toContain('schema:position 1 .');
  expect(ttl).toContain('schema:value 1.25e-1 .');
  expect(ttl).toContain('schema:isAccessibleForFree false .');
  expect(ttl).not.toContain('schema:dateCreated');
  expect(ttl).not.toContain('schema:hasPart');
  expect(turtleBlob(root).type).toBe('text/turtle;charset=utf-8');
});
test('anonymous nested nodes and repeated references',()=>{
  const ttl=toTurtle({...root,'schema:hasPart':[{'@type':'schema:PropertyValue','schema:value':2},
    {'@id':'urn:test:2','schema:name':'child'},{'@id':'urn:test:2','schema:name':'child'}]});
  expect(ttl).toContain('_:b1 a schema:PropertyValue .');
  expect(ttl).toContain('<urn:test:1> schema:hasPart _:b1 .');
  expect(ttl.match(/<urn:test:1> schema:hasPart <urn:test:2>/g)).toHaveLength(1);
});
test('history and ZAP summaries use the existing privacy projection',()=>{
  const row=parseHistory(JSON.stringify({audit_id:'a'.repeat(32),repository_url:'https://github.com/example/repo',commit_sha:'f'.repeat(40),audited_at:'2026-11-29T00:00:00Z',status:'partial',findings:[{source:'trivy',severity:'high',evidence:'SECRET'}]}));
  const history=toTurtle(historyJsonLd([row],'fixture'));
  expect(history).toContain('ca:publicationStatus "private"');
  expect(history).toContain('schema:propertyID "high"');
  expect(history).not.toContain('SECRET');
  const zap=toTurtle(zapJsonLd(parseZapReport(JSON.stringify({site:[{'@name':'https://secret.example/',alerts:[{pluginid:'10010',alertRef:'10010',cweid:'1004',riskcode:'1',evidence:'SECRET'}]}]})),'fixture'));
  expect(zap).toContain('https://cwe.mitre.org/data/definitions/1004.html');
  expect(zap).not.toMatch(/SECRET|secret\.example/);
});
test('reject unsupported or injected syntax, no external contexts',()=>{
  for(const input of [
    {...root,'@context':'https://evil.example/context'},
    {...root,'@context':{...context,schema:'https://evil.example/'}},
    {...root,'@id':'urn:test:1> . <urn:evil'},
    {...root,'schema:name':{'@value':'bad','@language':'en'}},
    {...root,'ca:test':true},
    {...root,'schema:value':Infinity},
    {...root,'schema:value':[[1]]},
    {...root,'schema:name':'\ud800'},
    {'@context':context,'@graph':[],'@id':'urn:named'},
  ])expect(()=>toTurtle(input)).toThrow();
});
