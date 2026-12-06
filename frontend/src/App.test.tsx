import { expect, test } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import App, { AuditModesInfo } from './App';
import WebAudit, { WebAuditInfo } from './WebAudit';

test('ホームでAPI接続状況とサンプルを明示する', () => {
  const html = renderToStaticMarkup(<App />);
  expect(html).toContain('INFO');
  expect(html).toContain('CodeAudit+ ホーム');
  expect(html).toContain('Code<span>Audit+</span>');
  expect(html).toContain('SECURITY AUDIT · v2.0');
  expect(html).not.toContain('SECURITY AUDIT · v0.2');
  expect(html).toContain('audit-modes');
  expect(html).toContain('CODE AUDIT');
  expect(html).toContain('WEB AUDIT');
  expect(html).not.toContain('AUDIT HISTORY');
  expect(html).not.toContain('Basic認証が必要');
  expect(html).not.toContain('ログイン不要');
  expect(html).not.toContain('検査対象のWebサイトURL');
  expect(html).not.toContain('AI SECURITY CODE REVIEW');
  expect(html).toContain('GitHubリポジトリURL');
  expect(html).not.toContain('コードを、複数の視点から。');
  expect(html).toContain('進捗サンプル');
  expect(html).toContain('結果サンプル');
});

test('WebAuditの概要はINFOへ移動し、検査画面の入力と安全上の案内を維持する', () => {
  const web = renderToStaticMarkup(<WebAudit />);
  expect(web).not.toContain('WEB AUDIT · LIMITED HTTPS CHECK');
  expect(web).not.toContain('Webサイトの安全設定を確認');
  expect(web).not.toContain('管理者が事前登録し、確認ファイルを配置できるHTTPSサイトのみ対象です');
  expect(web).toContain('検査対象のWebサイトURL');
  expect(web).toContain('確認コードを発行');
  expect(web).toContain('画面サンプルを確認');
  const info = renderToStaticMarkup(<WebAuditInfo />);
  expect(info).toContain('WEB AUDIT · LIMITED HTTPS CHECK');
  expect(info).toContain('Webサイトの安全設定を確認');
  expect(info).toContain('最大2回');
  expect(info).toContain('攻撃的な検査は行いません');
  expect(info).toContain('非公開・最大24時間');
});

test('INFO explains the three modes and reusable verification', () => {
  const html=renderToStaticMarkup(<AuditModesInfo />);
  for (const label of ['CODE AUDIT','PUBLIC AUDIT','WEB AUDIT','90日間','ZAPパッシブ解析']) expect(html).toContain(label);
  const web=renderToStaticMarkup(<WebAudit />);
  expect(web).toContain('90日間再利用コードを読み込む');
});
