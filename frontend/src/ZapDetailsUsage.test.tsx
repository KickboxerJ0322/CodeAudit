import {test,expect} from 'vitest';
import {renderToStaticMarkup} from 'react-dom/server';
import {ZapResults,WebUsagePanel} from './WebAudit';
test('ZAP shows Japanese details, severity, guidance and information distinction',()=>{
  const html=renderToStaticMarkup(<ZapResults review={{state:'completed',alerts:[{plugin_id:'10015',alert_ref:'10015',risk:0,count:1,cwe:null,reference:'https://www.zaproxy.org/docs/alerts/10015/',title:'キャッシュ制御の見直し',description:'公開ページの保存設定',remediation:'用途に合う保存期間',risk_label:'情報'}]}}/>);
  for(const text of ['キャッシュ制御の見直し','公開ページの保存設定','用途に合う保存期間','重要度：情報','対応が必須とは限りません']) expect(html).toContain(text);
});
test('Usage shows global and per-host counts, remaining and shared scope',()=>{
  const html=renderToStaticMarkup(<WebUsagePanel usage={{day_jst:'2026-12-06',global_used:7,global_limit:10,global_remaining:3,host_used:2,host_limit:3,host_remaining:1,active_audits:1,concurrency:1,target:'https://example.com'}}/>);
  for(const text of ['7 / 10回','残り3回','2 / 3回','残り1回','PublicAudit・WebAudit共通','日本時間0時']) expect(html).toContain(text);
  const failed=renderToStaticMarkup(<WebUsagePanel failed/>);
  expect(failed).toContain('取得できません');
  expect(failed).not.toContain('0 / 10回');
});
