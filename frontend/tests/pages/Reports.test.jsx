// Gemini (Phase 6): Incident Reports page. Synthetic data only.
import { describe, it, expect, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderAt, mockFetchRoutes, json } from '../helpers.jsx';

vi.mock('../../src/services/api.js', async (orig) => ({ ...(await orig()), saveBlob: vi.fn() }));

const { saveBlob } = await import('../../src/services/api.js');
const { default: Reports } = await import('../../src/pages/Reports.jsx');

const INV = '64b0000000000000000000dd';
const REPORT_ID = '64b0000000000000000000ee';
const LIST_INV = {
  items: [{ id: INV, incidentId: 'PX-20261201-CD34', createdAt: '2026-12-01T10:00:00Z', subject: 'Invoice overdue', riskScore: 55, riskLevel: 'high', status: 'complete' }],
  page: 1, limit: 100, total: 1
};
const SUMMARY = { id: REPORT_ID, incidentId: 'PX-20261201-CD34', investigationId: INV, generatedAt: '2026-12-02T09:00:00Z', riskLevel: 'high' };
const BODY = {
  reportVersion: 1, incidentId: 'PX-20261201-CD34', generatedAt: '2026-12-02T09:00:00Z', riskScore: 55, riskLevel: 'high',
  emailMetadata: { subject: 'Invoice overdue <script>alert(1)</script>', from: 'billing@example-vendor.test', fromDomain: 'example-vendor.test', to: ['analyst@example.test'], urlCount: 1, attachments: [], source: 'upload' },
  classification: { riskLevel: 'high', riskScore: 55, verdict: 'Likely phishing', analystLabel: null },
  scoreBreakdown: [{ factorId: 'R-URL-001', category: 'url', source: 'rule', label: 'Link text mismatch', pointsRaw: 15, pointsApplied: 15, capApplied: false, justification: 'Displayed domain differs from target' }],
  authenticationTable: { disclaimer: 'Results as reported by the receiving server.', rows: [{ check: 'SPF', result: 'fail', domain: 'example-vendor.test', evidence: 'spf=fail' }] },
  detectionFindings: [{ ruleId: 'R-URL-001', name: 'Link text mismatch', category: 'url', severity: 'high', weight: 15, description: 'Anchor text shows another domain', evidence: 'pay.example-vendor.test' }],
  iocs: [{ value: 'hxxps://pay[.]example-vendor[.]test/inv', type: 'url', sourceLocation: 'body_html', reputationStatus: 'malicious', confidence: 'high' }],
  threatIntelSummary: {
    externalLookupConsent: true, performed: true, verdictCounts: { malicious: 1, suspicious: 0, clean: 0, unknown: 0 },
    budget: { virusTotalUsed: 1, urlhausUsed: 1, abuseIpdbUsed: 0, skipped: [] },
    records: [{ provider: 'urlhaus', indicator: 'hxxps://pay[.]example-vendor[.]test/inv', indicatorType: 'url', status: 'ok', verdict: 'malicious', checkedAt: '2026-11-30T01:23:00Z', stats: {} }]
  },
  mitreMappings: [{ techniqueId: 'T1566.002', name: 'Spearphishing Link', tactic: 'Initial Access', confidence: 'high', supportingEvidence: ['Link text mismatch'], explanation: 'Email carries a deceptive link.' }],
  aiSummary: null,
  businessImpact: 'Possible credential theft.\nPossible payment fraud.',
  containmentSteps: ['Block the sender domain'], remediationSteps: ['Reset affected passwords'],
  confirmedEvidence: ['SPF failed'], suspectedActivity: ['Credential harvesting'], unavailableData: ['Gemini analysis not run'],
  disclaimers: ['Automated analysis; verify before acting.']
};
const DTO = { ...SUMMARY, report: BODY };

describe('Reports page', () => {
  it('lists reports and previews one as plain text, without TI check times', async () => {
    mockFetchRoutes({
      'GET /investigations': LIST_INV,
      'GET /reports': { items: [SUMMARY], page: 1, limit: 20, total: 1 },
      [`GET /reports/${REPORT_ID}`]: { report: DTO }
    });
    const { container } = renderAt(<Reports />, { route: '/reports' });
    expect(await screen.findByText('PX-20261201-CD34')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'View report PX-20261201-CD34' }));
    expect(await screen.findByText('Invoice overdue <script>alert(1)</script>')).toBeInTheDocument();
    expect(container.querySelector('script')).toBeNull();
    expect(screen.getByText('Confirmed evidence')).toBeInTheDocument();
    expect(screen.getByText('Suspected activity')).toBeInTheDocument();
    expect(screen.getByText('Unavailable data')).toBeInTheDocument();
    expect(screen.getByText('Credential harvesting')).toBeInTheDocument();
    expect(screen.getByText('T1566.002')).toBeInTheDocument();
    expect(screen.getAllByText('hxxps://pay[.]example-vendor[.]test/inv').length).toBeGreaterThan(0);
    expect(screen.queryByText(/2026-11-30|01:23/)).not.toBeInTheDocument();
  });

  it('shows the empty state', async () => {
    mockFetchRoutes({ 'GET /investigations': LIST_INV, 'GET /reports': { items: [], page: 1, limit: 20, total: 0 } });
    renderAt(<Reports />);
    expect(await screen.findByText('No reports yet')).toBeInTheDocument();
  });

  it('shows an error with retry', async () => {
    mockFetchRoutes({ 'GET /investigations': LIST_INV, 'GET /reports': () => json({ error: { code: 'INTERNAL_ERROR', message: 'Reports unavailable' } }, 500) });
    renderAt(<Reports />);
    expect(await screen.findByText('Reports unavailable')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });

  it('generates a report for the preselected investigation and downloads the PDF', async () => {
    const spy = mockFetchRoutes({
      'GET /investigations': LIST_INV,
      'GET /reports': { items: [], page: 1, limit: 20, total: 0 },
      'POST /reports': () => json({ report: DTO }, 201),
      [`GET /reports/${REPORT_ID}/pdf`]: () => new Response(new Blob(['%PDF-1.4']), {
        status: 200, headers: { 'Content-Type': 'application/pdf', 'Content-Disposition': 'attachment; filename="PX-20261201-CD34.pdf"' }
      })
    });
    renderAt(<Reports />, { route: `/reports?investigationId=${INV}` });
    const select = await screen.findByLabelText('Investigation');
    await vi.waitFor(() => expect(select).toHaveValue(INV));

    await userEvent.click(screen.getByRole('button', { name: 'Generate report' }));
    expect(await screen.findByText(/Report PX-20261201-CD34 is ready/)).toBeInTheDocument();
    const post = spy.mock.calls.find(([, init]) => init?.method === 'POST');
    expect(JSON.parse(post[1].body)).toEqual({ investigationId: INV });
    expect(screen.getByText('Report preview')).toBeInTheDocument();

    await userEvent.click(screen.getAllByRole('button', { name: 'Download PDF' })[0]);
    await vi.waitFor(() => expect(saveBlob).toHaveBeenCalledWith(expect.any(Blob), 'PX-20261201-CD34.pdf'));
  });
});
