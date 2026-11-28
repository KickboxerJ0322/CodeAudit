import { expect, test } from 'vitest';
import { parseZapReport, zapJsonLd, zapRuleUrl, MAX_ZAP_BYTES } from './zapImport';
const example = (alerts: unknown[]) => JSON.stringify({ '@version': '2.17.0', site: [{ '@name': 'https://secret.example/path?key=SECRET', alerts }] });
test('only reviewed exact passive references and fixed CWE mapping', () => {
  const data = parseZapReport(example([
    { pluginid: '10010', alertRef: '10010', cweid: '1004', riskcode: '1', confidence: '2', evidence: 'SECRET', instances: [{ uri: 'https://secret.example', requestheader: 'SECRET' }] },
    { pluginid: '10038', alertRef: '10038-1', cweid: '16', riskcode: '2' },
    { pluginid: '40012', alertRef: '40012', cweid: '79' },
    { pluginid: '10010', alertRef: '10021' },
    { pluginid: '10038', alertRef: '10038-99' },
    { pluginid: '10010', alertRef: '__proto__' },
  ]));
  expect(data.total).toBe(6);
  expect(data.excluded).toBe(4);
  expect(data.findings[0].cwe).toBe(1004);
  expect(data.findings[1].cwe).toBe(693);
  expect(data.findings[1].mappingConflict).toBe(true);
  const exported = JSON.stringify(zapJsonLd(data, 'fixture'));
  expect(exported).toContain('imported-unverified');
  expect(exported).toContain('https://www.zaproxy.org/docs/alerts/10038-1/');
  expect(exported).toContain('https://cwe.mitre.org/data/definitions/1004.html');
  expect(exported).not.toMatch(/SECRET|secret\.example|40012/);
});
test('missing and invalid risk are unknown and zero alerts are valid', () => {
  const empty = parseZapReport(example([]));
  expect(empty.findings).toHaveLength(0);
  const result = parseZapReport(example([{ pluginid: 10010, riskcode: 99, confidence: 'bad' }]));
  expect(result.findings[0].risk).toBeNull();
  expect(result.findings[0].confidence).toBeNull();
});
test('bounds and malformed shapes', () => {
  for (const input of ['{}', 'null', '{"site":[]}', '{"site":[{}]}', 'x'.repeat(MAX_ZAP_BYTES+1), example(Array(2001).fill({}))]) {
    expect(() => parseZapReport(input)).toThrow();
  }
  expect(() => zapRuleUrl('https://evil.example')).toThrow();
});
