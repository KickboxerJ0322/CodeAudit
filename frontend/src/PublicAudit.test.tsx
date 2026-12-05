import {expect, test} from 'vitest';
import {renderToStaticMarkup} from 'react-dom/server';
import WebAudit from './WebAudit';
import App from './App';

test('PublicAudit offers one public check without file verification', () => {
  const html = renderToStaticMarkup(<WebAudit publicMode />);
  expect(html).toContain('PUBLIC AUDIT');
  expect(html).toContain('確認コード不要');
  expect(html).toContain('公開情報チェック開始');
  expect(html).not.toContain('確認コードを発行');
  expect(html).not.toContain('確認ファイルを保存');
  expect(html).toContain('下層ページやログイン後は対象外');
});
test('PublicAudit navigation sits between code and web', () => {
  const html = renderToStaticMarkup(<App />);
  expect(html.indexOf('CODE AUDIT')).toBeLessThan(html.indexOf('PUBLIC AUDIT'));
  expect(html.indexOf('PUBLIC AUDIT')).toBeLessThan(html.indexOf('WEB AUDIT'));
});
