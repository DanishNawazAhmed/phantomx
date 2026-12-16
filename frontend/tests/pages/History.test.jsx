import { describe, it, expect, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockFetchRoutes, renderAt, json } from '../helpers.jsx';

vi.mock('../../src/auth/AuthContext.jsx', async () => (await import('../helpers.jsx')).mockAuthModule());
import History from '../../src/pages/History.jsx';

const item = { id: 'a1', incidentId: 'PHX-20261215-0001', createdAt: '2026-12-15T10:00:00Z', source: 'upload', subject: 'Invoice overdue', fromAddress: 'billing@evil.test', riskScore: 91, riskLevel: 'critical', feedbackLabel: null, iocCount: 3, status: 'completed' };
const page = (items) => ({ items, page: 1, limit: 20, total: items.length });

describe('History', () => {
  it('lists investigations and sends filters to the API', async () => {
    const fetchMock = mockFetchRoutes({ 'GET /investigations': page([item]) });
    renderAt(<History />, { route: '/investigations', path: '/investigations' });
    expect(await screen.findByText('Invoice overdue')).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText('Risk level'), 'critical');
    await userEvent.selectOptions(screen.getByLabelText('Analyst verdict'), 'unlabeled');
    await waitFor(() => {
      const last = String(fetchMock.mock.calls.at(-1)[0]);
      expect(last).toContain('riskLevel=critical');
      expect(last).toContain('feedbackLabel=unlabeled');
    });
  });

  it('shows the no-matches state when filters return nothing', async () => {
    mockFetchRoutes({ 'GET /investigations': page([]) });
    renderAt(<History />, { route: '/investigations?riskLevel=high', path: '/investigations' });
    expect(await screen.findByText('No matches')).toBeInTheDocument();
  });

  it('deletes after a confirmation step', async () => {
    let deleted = false;
    const fetchMock = mockFetchRoutes({
      'GET /investigations': () => json(page(deleted ? [] : [item])),
      'DELETE /investigations/a1': () => { deleted = true; return new Response(null, { status: 204 }); }
    });
    renderAt(<History />, { route: '/investigations', path: '/investigations' });
    await userEvent.click(await screen.findByRole('button', { name: 'Delete' }));
    expect(fetchMock.mock.calls.some(([, i]) => i?.method === 'DELETE')).toBe(false);
    await userEvent.click(screen.getByRole('button', { name: 'Delete' }));
    expect(await screen.findByText('No investigations yet')).toBeInTheDocument();
  });
});
