// Browser-only projection of ZAP Traditional JSON. Never fetch or resolve input URLs.
// Official released passive alert references reviewed 2026-11-29:
// https://www.zaproxy.org/docs/alerts/
// Japanese labels and guidance are CodeAudit's own; no imported free text is retained.
const catalog = {
  '10003': [1395, '既知の問題を持つJavaScriptライブラリの候補', '利用中の正確なバージョンと公式の修正情報を確認する。'],
  '10010': [1004, 'CookieのHttpOnly属性不足', '機密CookieでJavaScriptアクセスが不要ならHttpOnlyを検討する。'],
  '10011': [614, 'CookieのSecure属性不足', '機密CookieのHTTPS限定送信を確認する。'],
  '10020-1': [1021, 'フレーム埋め込み制御の不足', 'CSP frame-ancestors等の設定を確認する。'],
  '10020-2': [1021, 'フレーム制御ヘッダーの重複', 'フレーム制御ポリシーの一貫性を確認する。'],
  '10020-3': [1021, 'フレーム制御の設定方法', 'HTTP応答ヘッダーで適切に制御する。'],
  '10020-4': [1021, 'フレーム制御ヘッダーの形式', 'ヘッダーの構文と許可範囲を確認する。'],
  '10021': [693, 'MIME型保護ヘッダーの不足', 'X-Content-Type-Optionsの設定を確認する。'],
  '10035-1': [319, 'HSTSヘッダーの不足', 'HTTPS運用を確認した上でHSTSを検討する。'],
  '10035-2': [319, 'HSTSの無効設定', 'max-ageの設定意図を確認する。'],
  '10038-1': [693, 'CSPヘッダーの不足', '用途に合った強制CSPを検討する。'],
  '10038-3': [693, 'CSPが報告専用', '報告専用と強制ポリシーを区別して確認する。'],
  '10040': [311, '混在コンテンツの候補', 'HTTPSページ内のHTTPリソース参照を確認する。'],
  '10202': [352, 'CSRF対策の確認候補', '状態変更処理のCSRF対策を確認する。'],
} as const;
export const MAX_ZAP_BYTES = 2 * 1024 * 1024;
export const CATALOG_VERSION = '2026-11-29';
export type ZapFinding = { ref: string; cwe: number; title: string; guidance: string; risk: number | null; confidence: number | null; mappingConflict: boolean; siteIndex: number };
export type ZapProjection = { version: string; siteCount: number; total: number; excluded: number; findings: ZapFinding[] };
function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('ZAPのJSON形式を確認してください。');
  return value as Record<string, unknown>;
}
function integer(value: unknown, max: number): number | null {
  if (typeof value === 'string' && /^\d{1,6}$/.test(value)) value = Number(value);
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= max ? value : null;
}
function identifier(value: unknown): string {
  return typeof value === 'string' && /^\d{1,6}(?:-\d{1,3})?$/.test(value) ? value :
    typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= 999999 ? String(value) : '';
}
export function parseZapReport(text: string): ZapProjection {
  if (text.length > MAX_ZAP_BYTES) throw new Error('ファイル容量は2MBまでです。');
  const root = record(JSON.parse(text.replace(/^\uFEFF/, '')));
  const version = typeof root['@version'] === 'string' && /^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(root['@version']) ? root['@version'] : '未確認';
  if (!Array.isArray(root.site) || root.site.length < 1 || root.site.length > 30) throw new Error('Traditional JSONのsite配列が必要です（最大30サイト）。');
  const result: ZapProjection = { version, siteCount: root.site.length, total: 0, excluded: 0, findings: [] };
  for (const [siteIndex, rawSite] of root.site.entries()) {
    const site = record(rawSite);
    if (!Array.isArray(site.alerts)) throw new Error('alerts配列がありません。');
    result.total += site.alerts.length;
    if (result.total > 2000) throw new Error('アラートは最大2000件です。');
    for (const rawAlert of site.alerts) {
      const alert = record(rawAlert);
      const plugin = identifier(alert.pluginid);
      const ref = Object.hasOwn(alert, 'alertRef') ? identifier(alert.alertRef) : plugin;
      // Only reviewed exact passive references; never use caller-provided CWE links or URLs.
      if (!ref || !Object.hasOwn(catalog, ref) || plugin !== ref.split('-')[0]) {
        result.excluded++; continue;
      }
      const [cwe, title, guidance] = catalog[ref as keyof typeof catalog];
      const supplied = integer(alert.cweid, 999999);
      result.findings.push({ ref, cwe, title, guidance, risk: integer(alert.riskcode, 3),
        confidence: integer(alert.confidence, 4), mappingConflict: supplied !== null && supplied !== 0 && supplied !== cwe, siteIndex: siteIndex + 1 });
    }
  }
  return result;
}
export function zapRuleUrl(ref: string) {
  if (!Object.hasOwn(catalog, ref)) throw new Error('Unknown alert reference');
  return 'https://www.zaproxy.org/docs/alerts/' + ref + '/';
}
export function cweUrl(id: number) { return 'https://cwe.mitre.org/data/definitions/' + id + '.html'; }
export function zapJsonLd(report: ZapProjection, id: string) {
  const root = 'urn:uuid:' + id;
  return { '@context': { schema: 'https://schema.org/', dct: 'http://purl.org/dc/terms/', prov: 'http://www.w3.org/ns/prov#', ca: 'https://codeaudit-331230486346.asia-northeast1.run.app/vocab#' },
    '@id': root, '@type': 'schema:Report', 'schema:name': 'CodeAudit ZAP import (unverified)',
    'schema:version': CATALOG_VERSION, 'ca:sourceToolVersion': report.version, 'ca:assertionStatus': 'imported-unverified',
    'ca:siteCount': report.siteCount, 'ca:inputAlertCount': report.total, 'ca:excludedAlertCount': report.excluded,
    'dct:references': { '@id': 'https://www.zaproxy.org/docs/alerts/' },
    'schema:hasPart': report.findings.map((f, i) => ({
      '@id': root + '#alert-' + (i + 1), '@type': 'schema:CreativeWork',
      'schema:name': f.title, 'schema:text': f.guidance, 'ca:siteIndex': f.siteIndex,
      'ca:assertionStatus': 'imported-unverified', 'ca:alertReference': f.ref,
      'ca:riskCode': f.risk, 'ca:confidenceCode': f.confidence, 'ca:mappingConflict': f.mappingConflict,
      'prov:wasDerivedFrom': { '@id': zapRuleUrl(f.ref) },
      'dct:references': { '@id': cweUrl(f.cwe) },
    })) };
}
