import {test,expect} from 'vitest';
import {renderToStaticMarkup} from 'react-dom/server';
import ReportDownloads,{ReportFormatsInfo,REPORT_FORMATS,exportExtension} from './ReportDownloads';
import {sampleExport} from './sampleExports';
import {AuditModesInfo} from './App';
test('All modes use four consistent download labels and extensions',()=>{
  const html=renderToStaticMarkup(<ReportDownloads onDownload={()=>{}}/>);
  for(const label of ['Markdown','JSON','JSON-LD','Turtle']) expect(html).toContain(label+' ↓');
  expect(exportExtension('markdown')).toBe('md');
  expect(exportExtension('ttl')).toBe('ttl');
  expect(REPORT_FORMATS).toHaveLength(4);
  const info=renderToStaticMarkup(<ReportFormatsInfo/>);
  expect(info).toContain('人が読みやすい報告書');
});
test('INFO has three plain-language mode panels and no obsolete hero',()=>{
  const html=renderToStaticMarkup(<AuditModesInfo/>);
  for(const label of ['CODE AUDIT','PUBLIC AUDIT','WEB AUDIT','Gitleaks','Semgrep CE','Trivy','Gemini','90日間']) expect(html).toContain(label);
  expect((html.match(/<section/g)??[]).length).toBe(3);
  expect(html).not.toContain('AI SECURITY CODE REVIEW');
});
test('Every sample format explicitly marks fictional, unexecuted data',async()=>{
  for(const kind of ['code','public','web'] as const) for(const {format} of REPORT_FORMATS){
    const text=await sampleExport(kind,format).text();
    if(format==='json') expect(JSON.parse(text).sample).toBe(true);
    else if(format==='jsonld') expect(JSON.parse(text)['ca:sample']).toBe(true);
    else if(format==='ttl') expect(text).toContain('not_executed');
    else expect(text).toContain('監査は実行していません');
  }
});
