// Gemini (Phase 6): Threat Intelligence page. Synthetic data only.
import { describe, it, expect, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import ThreatIntel from '../../src/pages/ThreatIntel.jsx';
import { renderAt, mockFetchRoutes, json } from '../helpers.jsx';

const INV = '64b0000000000000000000aa';
const STATUS = {
  providers: [
    { provider: 'virustotal', configured: true, recentRateLimited: true },
    { provider: 'urlhaus', configured: true, recentRateLimited: false },
    { provider: 'abuseipdb', configured: false, recentRateLimited: false }
  ],
  budgets: { virusTotalPerInvestigation: 4, urlhausPerInvestigation: 5, abuseIpdbPerInvestigation: 3 },
  cacheTtlHours: 6
};
const RECORD = {
  provider: 'virustotal', indicator: 'login.example-bank.test', indicatorType: 'domain', status: 'rate_limited',
  verdict: 'unknown', stats: { reason: 'user_daily_budget' }, checkedAt: '2026-12-01T10:00:00Z', investigationIds: [INV]
};
const page = (items) => ({ items, page: 1, limit: 20, total: items.length });

describe('ThreatIntel page', () => {
  it('renders provider status and records with linked investigations, without a cached flag', async () => {
    mockFetchRoutes({ 'GET /threat-intel/status': STATUS, 'GET /threat-intel': page([RECORD]) });
    renderAt(<ThreatIntel />, { route: '/threat-intel' });

    expect(await screen.findByText('Recently rate limited')).toBeInTheDocument();
    expect(screen.getByText('Not configured')).toBeInTheDocument();
    expect(await screen.findByText('login[.]example-bank[.]test')).toBeInTheDocument();
    expect(screen.getByText('Your daily lookup budget reached')).toBeInTheDocument();
    const link = screen.getByRole('link', { name: `Open investigation ${INV}` });
    expect(link).toHaveAttribute('href', `/investigations/${INV}`);
    expect(screen.queryByText(/cached/i)).not.toBeInTheDocument();
  });

  it('shows the empty state when there are no records', async () => {
    mockFetchRoutes({ 'GET /threat-intel/status': STATUS, 'GET /threat-intel': page([]) });
    renderAt(<ThreatIntel />);
    expect(await screen.findByText('No threat intelligence yet')).toBeInTheDocument();
  });

  it('shows an error with retry when records fail to load', async () => {
    let calls = 0;
    mockFetchRoutes({
      'GET /threat-intel/status': STATUS,
      'GET /threat-intel': () => (++calls === 1 ? json({ error: { code: 'INTERNAL_ERROR', message: 'Database offline' } }, 500) : json(page([RECORD])))
    });
    renderAt(<ThreatIntel />);
    expect(await screen.findByText('Database offline')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('login[.]example-bank[.]test')).toBeInTheDocument();
  });

  it('sends a filter change to the API', async () => {
    const spy = mockFetchRoutes({ 'GET /threat-intel/status': STATUS, 'GET /threat-intel': page([RECORD]) });
    renderAt(<ThreatIntel />);
    await screen.findByText('login[.]example-bank[.]test');
    await userEvent.selectOptions(screen.getByLabelText('Verdict'), 'malicious');
    await vi.waitFor(() => expect(spy.mock.calls.some(([u]) => String(u).includes('verdict=malicious'))).toBe(true));
  });

  it('runs a manual lookup and shows the server message for a private IP', async () => {
    const spy = mockFetchRoutes({
      'GET /threat-intel/status': STATUS,
      'GET /threat-intel': page([]),
      'POST /threat-intel/lookup': (_u, init) => {
        const body = JSON.parse(init.body);
        if (body.indicator === '10.0.0.5') {
          return json({ error: { code: 'VALIDATION_ERROR', message: 'Private or reserved IP addresses are never sent to threat intelligence providers' } }, 400);
        }
        return json({ results: [{ provider: 'urlhaus', indicator: body.indicator, indicatorType: body.indicatorType, status: 'ok', verdict: 'malicious', stats: { threat: 'malware_download' }, checkedAt: '2026-12-01T10:00:00Z' }] });
      }
    });
    renderAt(<ThreatIntel />);
    await screen.findByText('No threat intelligence yet');

    await userEvent.click(screen.getByRole('button', { name: 'Look up' }));
    expect(screen.getByText('Enter an indicator to look up')).toBeInTheDocument();

    await userEvent.type(screen.getByLabelText('Indicator'), 'payload.example-cdn.test');
    await userEvent.click(screen.getByRole('checkbox', { name: 'URLhaus' }));
    await userEvent.click(screen.getByRole('button', { name: 'Look up' }));
    const cell = await screen.findByText('payload[.]example-cdn[.]test');
    expect(within(cell.closest('tr')).getByText('Malicious')).toBeInTheDocument();
    const post = spy.mock.calls.find(([, init]) => init?.method === 'POST');
    expect(JSON.parse(post[1].body)).toEqual({ indicator: 'payload.example-cdn.test', indicatorType: 'domain', providers: ['urlhaus'] });

    // Lookup form's type select is the first "Indicator type" control on the page.
    await userEvent.selectOptions(screen.getAllByLabelText('Indicator type')[0], 'ipv4');
    await userEvent.clear(screen.getByLabelText('Indicator'));
    await userEvent.type(screen.getByLabelText('Indicator'), '10.0.0.5');
    await userEvent.click(screen.getByRole('button', { name: 'Look up' }));
    expect(await screen.findByText('Private or reserved IP addresses are never sent to threat intelligence providers')).toBeInTheDocument();
    expect(screen.getByText('Lookup failed')).toBeInTheDocument();
  });
});
