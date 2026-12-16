import { describe, it, expect, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { mockFetchRoutes, renderAt, json } from '../helpers.jsx';

vi.mock('../../src/auth/AuthContext.jsx', async () => (await import('../helpers.jsx')).mockAuthModule());
import Dashboard from '../../src/pages/Dashboard.jsx';

const base = {
  days: 30,
  totals: { analyzed: 12, confirmedPhishing: 4, legitimate: 5, falsePositives: 1, falseNegatives: 0, needsInvestigation: 2 },
  precision: 0.8, detectionRate: 1, averageRiskScore: 47,
  riskDistribution: [{ riskLevel: 'low', count: 5 }, { riskLevel: 'critical', count: 3 }],
  dailyCounts: [{ date: '2026-12-15', count: 4 }],
  recentInvestigations: [{ id: 'a1', incidentId: 'PHX-20261215-0001', subject: 'Invoice overdue', riskLevel: 'critical', riskScore: 91, createdAt: '2026-12-15T10:00:00Z' }],
  recentIocs: [{ id: 'i1', type: 'url', defangedValue: 'hxxps://evil[.]test/login', reputation: 'malicious', createdAt: '2026-12-15T10:00:00Z' }]
};

describe('Dashboard', () => {
  it('shows KPIs, recent investigations and defanged IOCs', async () => {
    mockFetchRoutes({ 'GET /metrics/dashboard': base });
    renderAt(<Dashboard />);
    expect(await screen.findByText('Invoice overdue')).toBeInTheDocument();
    expect(screen.getByText('80%')).toBeInTheDocument();
    expect(screen.getByText('47')).toBeInTheDocument();
    expect(screen.getByText('hxxps://evil[.]test/login')).toBeInTheDocument();
    expect(screen.queryByText(/https:\/\/evil\.test/)).toBeNull();
  });

  it('shows an empty state with no data', async () => {
    mockFetchRoutes({ 'GET /metrics/dashboard': { ...base, totals: { ...base.totals, analyzed: 0 }, recentInvestigations: [], recentIocs: [], riskDistribution: [], dailyCounts: [] } });
    renderAt(<Dashboard />);
    expect(await screen.findByText('No investigations yet')).toBeInTheDocument();
  });

  it('shows an error with retry', async () => {
    mockFetchRoutes({ 'GET /metrics/dashboard': () => json({ error: { code: 'INTERNAL', message: 'boom' } }, 500) });
    renderAt(<Dashboard />);
    expect(await screen.findByRole('button', { name: /retry|try again/i })).toBeInTheDocument();
  });
});
