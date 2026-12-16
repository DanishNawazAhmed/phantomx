// Gemini (Phase 6): IOC Explorer page. Synthetic data only.
import { describe, it, expect, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderAt, mockFetchRoutes, json } from '../helpers.jsx';

vi.mock('../../src/services/api.js', async (orig) => ({ ...(await orig()), saveBlob: vi.fn() }));

const { saveBlob } = await import('../../src/services/api.js');
const { default: IocExplorer } = await import('../../src/pages/IocExplorer.jsx');

const INV = '64b0000000000000000000bb';
const IOCS = [
  {
    id: 'i1', investigationId: INV, value: 'https://login.example-bank.test/verify', defangedValue: 'hxxps://login[.]example-bank[.]test/verify',
    type: 'url', sourceLocation: 'body_text', reputationStatus: 'malicious', confidence: 'high', evidence: 'Link text "Verify now"', createdAt: '2026-12-01T10:00:00Z'
  },
  {
    id: 'i2', investigationId: INV, value: '203.0.113.10', defangedValue: '203[.]0[.]113[.]10',
    type: 'ipv4', sourceLocation: 'header', reputationStatus: 'unknown', confidence: 'medium', evidence: 'Received header', createdAt: '2026-12-01T10:00:00Z'
  }
];
const page = (items, total = items.length) => ({ items, page: 1, limit: 25, total });

const noIocLinks = () => {
  for (const a of document.querySelectorAll('a')) {
    const href = a.getAttribute('href') ?? '';
    expect(href.startsWith('/investigations/')).toBe(true);
    expect(href).not.toMatch(/example-bank|203\.0\.113/);
  }
};

describe('IocExplorer page', () => {
  it('renders defanged values by default and never links an IOC', async () => {
    mockFetchRoutes({ 'GET /iocs': page(IOCS) });
    renderAt(<IocExplorer />, { route: '/iocs' });
    expect(await screen.findByText('hxxps://login[.]example-bank[.]test/verify')).toBeInTheDocument();
    expect(screen.getByText('203[.]0[.]113[.]10')).toBeInTheDocument();
    expect(screen.queryByText('https://login.example-bank.test/verify')).not.toBeInTheDocument();
    expect(screen.getByRole('switch', { name: /defang values/i })).toBeChecked();
    noIocLinks();
  });

  it('shows raw values with a warning when defang is turned off, still without links', async () => {
    mockFetchRoutes({ 'GET /iocs': page(IOCS) });
    renderAt(<IocExplorer />);
    await screen.findByText('203[.]0[.]113[.]10');
    await userEvent.click(screen.getByRole('switch', { name: /defang values/i }));
    expect(screen.getByText('https://login.example-bank.test/verify')).toBeInTheDocument();
    expect(screen.getByText(/raw values are shown/i)).toBeInTheDocument();
    noIocLinks();
  });

  it('shows the empty state', async () => {
    mockFetchRoutes({ 'GET /iocs': page([]) });
    renderAt(<IocExplorer />);
    expect(await screen.findByText('No IOCs yet')).toBeInTheDocument();
  });

  it('shows an error with retry', async () => {
    mockFetchRoutes({ 'GET /iocs': () => json({ error: { code: 'RATE_LIMITED', message: 'slow down' } }, 429) });
    renderAt(<IocExplorer />);
    expect(await screen.findByText('Too many requests. Wait a few minutes and try again.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });

  it('applies the investigation filter from the URL and validates the id field', async () => {
    const spy = mockFetchRoutes({ 'GET /iocs': page(IOCS) });
    renderAt(<IocExplorer />, { route: `/iocs?investigationId=${INV}` });
    await screen.findByText('203[.]0[.]113[.]10');
    expect(spy.mock.calls.some(([u]) => String(u).includes(`investigationId=${INV}`))).toBe(true);
    const field = screen.getByLabelText('Investigation id');
    await userEvent.clear(field);
    await userEvent.type(field, 'not-an-id');
    await userEvent.click(screen.getByRole('button', { name: 'Apply' }));
    expect(screen.getByText('An investigation id is 24 hexadecimal characters')).toBeInTheDocument();
  });

  it('exports with the current filters and defang setting, and reports truncation', async () => {
    const spy = mockFetchRoutes({
      'GET /iocs/export': () => new Response('value,type\n', {
        status: 200,
        headers: { 'Content-Type': 'text/csv', 'Content-Disposition': 'attachment; filename="phantomx-iocs.csv"', 'X-PhantomX-Export-Truncated': 'true' }
      }),
      'GET /iocs': page(IOCS)
    });
    renderAt(<IocExplorer />);
    await screen.findByText('203[.]0[.]113[.]10');
    await userEvent.selectOptions(screen.getByLabelText('Type'), 'url');
    await userEvent.click(screen.getByRole('button', { name: 'Export CSV' }));
    expect(await screen.findByText(/export truncated/i)).toBeInTheDocument();
    expect(saveBlob).toHaveBeenCalledWith(expect.any(Blob), 'phantomx-iocs.csv');
    const url = spy.mock.calls.map(([u]) => String(u)).find((u) => u.includes('/iocs/export'));
    expect(url).toMatch(/format=csv/);
    expect(url).toMatch(/defanged=true/);
    expect(url).toMatch(/type=url/);
  });
});
