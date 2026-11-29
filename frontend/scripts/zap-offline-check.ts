// CI only. Export allowlisted identifiers, never raw ZAP evidence.
import {readFileSync,statSync,mkdirSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {strict as assert} from 'node:assert';
import {parseZapReport,zapJsonLd,MAX_ZAP_BYTES} from '../src/zapImport.ts';
import {toTurtle} from '../src/rdfTurtle.ts';

const [reportPath,outDir,imageDigest]=process.argv.slice(2);
assert(reportPath && outDir && /^ghcr\.io\/zaproxy\/zaproxy@sha256:[a-f0-9]{64}$/.test(imageDigest));
assert(statSync(reportPath).isFile() && statSync(reportPath).size<=MAX_ZAP_BYTES);
const text=readFileSync(reportPath,'utf8');
const projection=parseZapReport(text);
assert.match(projection.version,/^\d+\.\d+\.\d+$/);
const raw=JSON.parse(text);
assert.equal(projection.siteCount,1,'Expected one fictional host');
const origin='https://codeaudit-fixture.invalid';
assert.equal(new URL(raw.site[0]['@name']).origin,origin);
const expected=['10021','10038-1'];
for(const ref of expected){
  assert(projection.findings.some(f=>f.ref===ref&&!f.mappingConflict),'Missing expected passive alert '+ref);
  const matches=raw.site[0].alerts.filter((a:Record<string,unknown>)=>String(a.alertRef??a.pluginid)===ref);
  assert(matches.length>0);
  for(const alert of matches){
    assert(Array.isArray(alert.instances)&&alert.instances.length>0);
    for(const instance of alert.instances)assert.equal(instance.uri,origin+'/before','Unexpected alert location for '+ref);
  }
}
const findings=projection.findings.filter(f=>expected.includes(f.ref));
const educational={
  '@version':projection.version,
  'codeaudit_fixture':'synthetic offline HAR; no real HTTP requests',
  site:[{alerts:findings.map(f=>({
    pluginid:f.ref.split('-')[0],alertRef:f.ref,cweid:String(f.cwe),
    riskcode:f.risk,confidence:f.confidence
  }))}]
};
const safe=JSON.stringify(educational,null,2);
const parsed=parseZapReport(safe);
assert.equal(parsed.findings.length,findings.length);
const ld=zapJsonLd(parsed,'f4a5b84e-5f47-4e2e-9d65-fbf589bd3a16');
const jsonld=JSON.stringify(ld,null,2),ttl=toTurtle(ld);
for(const output of [safe,jsonld,ttl])assert(!output.includes('codeaudit-fixture.invalid'));
mkdirSync(outDir,{recursive:true});
writeFileSync(join(outDir,'codeaudit-zap-lab.json'),safe);
writeFileSync(join(outDir,'codeaudit-zap-lab.jsonld'),jsonld);
writeFileSync(join(outDir,'codeaudit-zap-lab.ttl'),ttl);
writeFileSync(join(outDir,'provenance.json'),JSON.stringify({
  synthetic:true,networkMode:'none',requestReplay:false,fixtureMessages:2,
  imageDigest,zapVersion:projection.version,checkedRules:expected,commit:process.env.GITHUB_SHA??null,
  handoffVersion:'header-state-reconstruction-1',
  note:'Only two reconstructed header states were tested. Not real traffic or an independent audit.'
},null,2));
console.log('Offline ZAP synthetic comparison and CodeAudit import/LOD export passed.');
