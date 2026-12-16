import { describe, it, expect } from 'vitest';
import { buildReport } from '../../../src/services/reports/buildReport.js';
import { renderPdf, pdfSafe, reportFilename } from '../../../src/services/reports/renderPdf.js';
import { phishingInvestigation } from './fixture.js';

const AT = new Date('2026-12-16T10:00:00Z');

describe('renderPdf', () => {
  it('renders a PDF buffer for a full report', async () => {
    const pdf = await renderPdf(buildReport({ investigation: phishingInvestigation(), generatedAt: AT }));
    expect(Buffer.isBuffer(pdf)).toBe(true);
    expect(pdf.subarray(0, 5).toString('latin1')).toBe('%PDF-');
    expect(pdf.subarray(-6).toString('latin1')).toMatch(/%%EOF/);
    expect(pdf.length).toBeGreaterThan(2000);
  });

  it('renders a minimal report and many IOCs (multi-page) without throwing', async () => {
    const minimal = await renderPdf({ incidentId: 'PHX-20261216-MIN001', riskLevel: 'low', riskScore: 0 });
    expect(minimal.subarray(0, 5).toString('latin1')).toBe('%PDF-');
    const iocs = Array.from({ length: 400 }, (_, i) => ({ value: `ioc-${i}-${'x'.repeat(300)}`, type: 'domain' }));
    const big = await renderPdf({ ...buildReport({ investigation: phishingInvestigation(), generatedAt: AT }), iocs });
    expect(big.length).toBeGreaterThan(minimal.length);
  });

  it('has no remote resources or clickable links', async () => {
    const pdf = (await renderPdf(buildReport({ investigation: phishingInvestigation(), generatedAt: AT }))).toString('latin1');
    expect(pdf).not.toMatch(/\/URI\s*\(/);
    expect(pdf).not.toMatch(/\/Launch|\/JavaScript|\/JS\s/);
  });
});

describe('pdfSafe', () => {
  it('strips control and bidi characters and replaces non-Latin-1 with ?', () => {
    expect(pdfSafe('a‮b​c\u0007d')).toBe('abcd');
    expect(pdfSafe('Zażółć 日本')).toBe('Za?ó?? ??');
    expect(pdfSafe('“quote” – dash…')).toBe('"quote" - dash...');
  });

  it('truncates long text and breaks very long runs so they wrap', () => {
    expect(pdfSafe('x'.repeat(5000), 100)).toMatch(/^x+ ?x*\.\.\.$/);
    const out = pdfSafe('y'.repeat(200));
    expect(out.split(' ').every((part) => part.length <= 80)).toBe(true);
    expect(pdfSafe(null)).toBe('-');
  });
});

describe('reportFilename', () => {
  it('keeps only [A-Z0-9-]', () => {
    expect(reportFilename('PHX-20261216-AB12CD')).toBe('PHX-20261216-AB12CD.pdf');
    expect(reportFilename('phx-1"; evil=../x\r\n', 'json')).toBe('PHX-1EVILX.json');
    expect(reportFilename('')).toBe('PHX-REPORT.pdf');
  });
});
