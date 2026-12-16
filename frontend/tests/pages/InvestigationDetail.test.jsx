import { describe, it, expect, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockFetchRoutes, renderAt, json } from '../helpers.jsx';

vi.mock('../../src/auth/AuthContext.jsx', async () => (await import('../helpers.jsx')).mockAuthModule());
import InvestigationDetail from '../../src/pages/InvestigationDetail.jsx';

const inv = {
  id: 'a1', incidentId: 'PHX-20261215-0001', createdAt: '2026-12-15T10:00:00Z', source: 'upload', status: 'partial',
  riskScore: 91, riskLevel: 'critical', externalLookupConsent: false, parseStatus: 'ok', parseWarnings: [],
  email: {
    subject: 'Invoice overdue', from: { address: 'billing@evil.test', domain: 'evil.test' }, to: [], date: null, headers: [],
    textBody: 'Pay now at https://evil.test/pay', htmlBody: '<p>Pay <a href="https://evil.test/pay">here</a></p><script>alert(1)</script>',
    urls: [], attachments: [], authentication: {}, receivedHops: []
  },
  scoreBreakdown: [{ ruleId: 'R1', label: 'Lookalike domain', points: 30, source: 'rule' }],
  detections: [{ ruleId: 'R1', title: 'Lookalike domain', severity: 'high', evidence: 'link to https://evil.test/pay' }],
  iocs: [{ id: 'i1', type: 'url', value: 'https://evil.test/pay', defangedValue: 'hxxps://evil[.]test/pay', reputation: 'not_checked', evidence: 'https://evil.test/pay' }],
  threatIntel: [], mitreMappings: [{ techniqueId: 'T1566.002', name: 'Spearphishing Link', tactic: 'Initial Access' }],
  aiAnalysis: { status: 'skipped_no_consent' }, tiBudget: { skipped: [{ indicator: '*', reason: 'no_consent' }] },
  feedback: null
};

const route = { route: '/investigations/a1', path: '/investigations/:id' };

describe('InvestigationDetail', () => {
  it('shows a not-found card for 404', async () => {
    mockFetchRoutes({ 'GET /investigations/a1': () => json({ error: { code: 'NOT_FOUND', message: 'nope' } }, 404) });
    renderAt(<InvestigationDetail />, route);
    expect(await screen.findByText('Investigation not found')).toBeInTheDocument();
  });

  it('renders header, partial notice and switches tabs', async () => {
    mockFetchRoutes({ 'GET /investigations/a1': { investigation: inv } });
    renderAt(<InvestigationDetail />, route);
    expect(await screen.findByRole('heading', { name: 'Invoice overdue' })).toBeInTheDocument();
    expect(screen.getByText(/partial result/i)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('tab', { name: /IOCs/ }));
    expect(screen.getAllByText('hxxps://evil[.]test/pay').length).toBeGreaterThan(0);
    await userEvent.click(screen.getByRole('tab', { name: /MITRE/ }));
    const link = screen.getByRole('link', { name: /MITRE ATT&CK reference/ });
    expect(link).toHaveAttribute('rel', expect.stringContaining('noopener'));
  });

  it('safe preview iframe is fully sandboxed and has no live links', async () => {
    mockFetchRoutes({ 'GET /investigations/a1': { investigation: inv } });
    renderAt(<InvestigationDetail />, route);
    await userEvent.click(await screen.findByRole('tab', { name: 'Safe Preview' }));
    expect(document.querySelector('iframe')).toBeNull();
    await userEvent.click(screen.getByRole('switch', { name: /show sanitised html/i }));
    const frame = document.querySelector('iframe');
    expect(frame).toHaveAttribute('sandbox', '');
    const doc = frame.getAttribute('srcdoc');
    expect(doc).not.toMatch(/<script|href=/i);
  });

  it('saves analyst feedback with PUT', async () => {
    const fetchMock = mockFetchRoutes({
      'GET /investigations/a1': { investigation: inv },
      'PUT /investigations/a1/feedback': { feedback: { label: 'confirmed_phishing', labeledAt: '2026-12-16T10:00:00Z' } }
    });
    renderAt(<InvestigationDetail />, route);
    await userEvent.click(await screen.findByRole('tab', { name: 'Analyst Feedback' }));
    await userEvent.click(screen.getByRole('radio', { name: /confirmed phishing/i }));
    await userEvent.click(screen.getByRole('button', { name: /save verdict/i }));
    await waitFor(() => {
      const call = fetchMock.mock.calls.find(([, i]) => i?.method === 'PUT');
      expect(JSON.parse(call[1].body)).toEqual({ label: 'confirmed_phishing' });
    });
    const panel = screen.getByRole('tabpanel');
    expect(await within(panel).findByText(/current verdict/i)).toBeInTheDocument();
  });
});
