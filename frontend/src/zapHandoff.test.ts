import {expect,test} from 'vitest';
import {buildZapHandoff,buildLabHar,projectHandoff,FIXTURE_ORIGIN,HANDOFF_VERSION} from './zapHandoff';
const fixture=(csp:string='review',nosniff:string='pass')=>({
  http_status:200,ruleset_version:'https-root-1.6',origin:'https://private.example',audited_at:'PRIVATE_TIME',
  audit_id:'PRIVATE_ID',view_token:'PRIVATE_TOKEN',headers:[['Set-Cookie','PRIVATE_COOKIE']],
  body:'PRIVATE_HTML',checks:[{rule_id:'verification',state:'pass',evidence:'PRIVATE_PROOF'},
    {rule_id:'http',state:'pass'},{rule_id:'csp',state:csp,evidence:'PRIVATE_POLICY'},
    {rule_id:'nosniff',state:nosniff,evidence:'PRIVATE_HEADER'}]});
test('only two states reconstructed; no source data copied',()=>{
  const result=buildZapHandoff(fixture())!;
  expect(result.log.creator.version).toBe(HANDOFF_VERSION);
  const e=result.log.entries[0];
  expect(e.request.url).toBe(FIXTURE_ORIGIN+'/sample');
  expect(e.response.headers.some(h=>h.name==='Content-Security-Policy')).toBe(false);
  expect(e.response.headers.find(h=>h.name==='X-Content-Type-Options')?.value).toBe('nosniff');
  expect(e.response.cookies).toEqual([]);
  expect(JSON.stringify(result)).not.toMatch(/PRIVATE_|private\.example/);
  const other={...fixture(),origin:'https://other.example',http_status:204};
  expect(buildZapHandoff(fixture('review','pass'))).toEqual(buildZapHandoff(other));
});
test('unknown scope, missing or contradictory states never reconstructed',()=>{
  const r=fixture();
  for(const invalid of [{...r,ruleset_version:'unknown'},{...r,http_status:403},{...r,checks:undefined},
    {...r,checks:r.checks.filter(c=>c.rule_id!=='verification')},{...r,checks:[...r.checks,r.checks[2]]},
    fixture('not_tested','pass'),fixture('error','pass'),fixture('pass','not_applicable')]){
    expect(projectHandoff(invalid)).toBeNull();expect(buildZapHandoff(invalid)).toBeNull();
  }
});
test('CI uses the same builder for before and after',()=>{
  const entries=buildLabHar(fixture('review','review'),fixture('pass','pass')).log.entries;
  expect(entries.map(e=>e.request.url)).toEqual([FIXTURE_ORIGIN+'/before',FIXTURE_ORIGIN+'/after']);
  expect(entries[0].response.headers.some(h=>h.name==='X-Content-Type-Options')).toBe(false);
  expect(entries[1].response.headers.some(h=>h.name==='Content-Security-Policy')).toBe(true);
});
