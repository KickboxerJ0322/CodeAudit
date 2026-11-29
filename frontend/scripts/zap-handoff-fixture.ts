import {writeFileSync} from 'node:fs';
import {buildLabHar} from '../src/zapHandoff.ts';
import {strict as assert} from 'node:assert';
const report=(state:'pass'|'review')=>({http_status:200,ruleset_version:'https-root-1.6',
  checks:[{rule_id:'verification',state:'pass'},{rule_id:'http',state:'pass'},
    {rule_id:'csp',state},{rule_id:'nosniff',state}]});
const path=process.argv[2];
assert(path);
writeFileSync(path,JSON.stringify(buildLabHar(report('review'),report('pass'))));
