import { describe, it, expect } from 'vitest';
import { toCsv, neutralizeCell, csvField, CSV_COLUMNS } from '../../../src/services/ioc/exportCsv.js';

const ioc = (over = {}) => ({
  value: 'https://evil.example.net/a',
  defangedValue: 'hxxps://evil[.]example[.]net/a',
  type: 'url',
  sourceLocation: 'body_html',
  reputationStatus: 'not_checked',
  confidence: 'medium',
  evidence: 'Link in the HTML body',
  ...over,
});

const lines = (csv) => csv.split('\r\n');

describe('ioc/exportCsv', () => {
  it('writes a quoted header row and CRLF line endings', () => {
    const csv = toCsv([]);
    expect(csv).toBe(`${CSV_COLUMNS.map((c) => `"${c}"`).join(',')}\r\n`);
  });

  it('exports defanged values by default and raw values on request', () => {
    expect(lines(toCsv([ioc()]))[1]).toMatch(/^"hxxps:\/\/evil\[\.\]example\[\.\]net\/a","url"/);
    expect(lines(toCsv([ioc()], { defanged: false }))[1]).toMatch(/^"https:\/\/evil\.example\.net\/a","url"/);
  });

  it('defangs on the fly when defangedValue is missing', () => {
    const row = lines(toCsv([ioc({ defangedValue: undefined, value: 'evil.test', type: 'domain' })]))[1];
    expect(row.startsWith('"evil[.]test"')).toBe(true);
  });

  it('neutralises every formula trigger character', () => {
    for (const ch of ['=', '+', '-', '@', '\t', '\r']) {
      expect(neutralizeCell(`${ch}cmd`)).toBe(`'${ch}cmd`);
    }
    expect(neutralizeCell('safe=value')).toBe('safe=value');
    expect(neutralizeCell('')).toBe('');
    expect(neutralizeCell(null)).toBe('');
    expect(neutralizeCell(42)).toBe('42');
  });

  it('makes a HYPERLINK payload inert in every column', () => {
    const evil = '=HYPERLINK("http://evil.test","click")';
    const csv = toCsv([ioc({ value: evil, defangedValue: evil, evidence: '@SUM(1+1)', confidence: '-2+3' })]);
    const row = lines(csv)[1];
    expect(row).toContain(`"'=HYPERLINK(""http://evil.test"",""click"")"`);
    expect(row).toContain(`"'@SUM(1+1)"`);
    expect(row).toContain(`"'-2+3"`);
    expect(row).not.toMatch(/(^|,)"[=+\-@]/);
  });

  it('quotes commas, doubles quotes and keeps newlines inside one field', () => {
    expect(csvField('a,b')).toBe('"a,b"');
    expect(csvField('say "hi"')).toBe('"say ""hi"""');
    expect(csvField('line1\nline2')).toBe('"line1\nline2"');
    const csv = toCsv([ioc({ evidence: 'x, "y"\nz' })]);
    expect(csv).toContain('"x, ""y""\nz"');
    // header + 1 row: newline inside the quoted field does not create a CRLF record break
    expect(lines(csv).filter(Boolean)).toHaveLength(2);
  });

  it('includes investigationId and skips non-object entries', () => {
    const csv = toCsv([ioc({ investigationId: '65f0c0ffee0000000000abcd' }), null, 'x']);
    const rows = lines(csv).filter(Boolean);
    expect(rows).toHaveLength(2);
    expect(rows[1].endsWith('"65f0c0ffee0000000000abcd"')).toBe(true);
  });
});
