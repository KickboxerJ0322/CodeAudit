import {expect, test} from 'vitest';
import {renderToStaticMarkup} from 'react-dom/server';
import WebAudit, {WebAuditSample} from './WebAudit';
import App from './App';

test('PublicAudit offers one public check without file verification', () => {
  const html = renderToStaticMarkup(<WebAudit publicMode />);
  expect(html).not.toContain('<h2>PUBLIC AUDIT</h2>');
  expect(html).not.toContain('確認コード不要。公開HTTPSトップページ');
  expect(html).toContain('公開情報チェック開始');
  expect(html).not.toContain('確認コードを発行');
  expect(html).not.toContain('確認ファイルを保存');
  expect(html).toContain('画面サンプルを確認');
  expect(html).not.toContain('LODとの関連付け');
});
test('PublicAudit navigation sits between code and web', () => {
  const html = renderToStaticMarkup(<App />);
  expect(html.indexOf('CODE AUDIT')).toBeLessThan(html.indexOf('PUBLIC AUDIT'));
  expect(html.indexOf('PUBLIC AUDIT')).toBeLessThan(html.indexOf('WEB AUDIT'));
});

test('Both web modes place usage and samples below the input card',()=>{
  for(const publicMode of [true,false]){
    const html=renderToStaticMarkup(<WebAudit publicMode={publicMode}/>);
    const inputEnd=html.indexOf('</section>');
    expect(html.indexOf('検査対象のWebサイトURL')).toBeLessThan(inputEnd);
    expect(html.indexOf('本日の利用回数')).toBeGreaterThan(inputEnd);
    expect(html).toContain('bottom-grid web-audit-bottom');
    expect(html).toContain('無料利用の上限と現在の利用状況');
    expect(html).toContain('進捗サンプル');
    expect(html).toContain('結果サンプル');
    expect(html).not.toContain('LODとの関連付け');
  }
});
test('Samples for each mode are explicitly fictional and do not consume quota',()=>{
  for(const publicMode of [true,false]) for(const view of ['progress','report'] as const){
    const html=renderToStaticMarkup(<WebAuditSample publicMode={publicMode} view={view} onBack={()=>{}} onView={()=>{}}/>);
    expect(html).toContain('実際の監査結果ではありません');
    expect(html).toContain('利用回数を消費しません');
    expect(html).toContain(publicMode ? 'PUBLIC AUDIT' : 'WEB AUDIT');
    expect(html).not.toContain('公開情報チェック開始');
    expect(html).not.toContain('確認コードを発行');
    if(view==='report') expect(html).toContain('https://example.invalid');
  }
});
