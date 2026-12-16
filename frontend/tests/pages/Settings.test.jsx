// Gemini (Phase 6): Settings & System Health page. Synthetic data only.
import { describe, it, expect, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderAt, mockFetchRoutes, json } from '../helpers.jsx';

const { refreshUser } = vi.hoisted(() => ({ refreshUser: vi.fn(async () => ({})) }));
vi.mock('../../src/auth/AuthContext.jsx', async () => (await import('../helpers.jsx')).mockAuthModule({ refreshUser }));

const { default: Settings, buildScoringBody } = await import('../../src/pages/Settings.jsx');

const SCORING_DEFAULTS = {
  ruleWeights: { 'R-IMP-001': 20, 'R-URL-001': 15 },
  categoryCaps: { impersonation: 35, url: 30 },
  bands: { low: 19, moderate: 39, high: 69 },
  aiModifierEnabled: true,
  aiModifierMax: 10
};
const SCORING = { defaults: SCORING_DEFAULTS, overrides: {}, effective: SCORING_DEFAULTS };
const INTEGRATIONS = {
  integrations: [
    { key: 'gemini', configured: true, detail: 'Free tier' },
    { key: 'virustotal', configured: false, detail: 'VIRUSTOTAL_API_KEY not set' },
    { key: 'urlhaus', configured: true, detail: null },
    { key: 'abuseipdb', configured: false, detail: null },
    { key: 'gmailOAuth', configured: false, detail: null },
    { key: 'mailboxEncryption', configured: true, detail: null }
  ],
  geminiModel: 'gemini-2.5-flash'
};
const HEALTH = { status: 'ok', db: 'up', version: '0.6.0', time: '2026-12-16T09:00:00Z' };
const routes = (extra = {}) => ({
  'GET /settings/integrations': INTEGRATIONS,
  'GET /settings/scoring': SCORING,
  'GET /health': HEALTH,
  ...extra
});

describe('Settings page', () => {
  it('renders integrations, health and the consent copy without any key inputs', async () => {
    mockFetchRoutes(routes());
    renderAt(<Settings />, { route: '/settings' });
    expect(await screen.findByText('Google Gemini (AI analysis)')).toBeInTheDocument();
    expect(screen.getByText('gemini-2.5-flash')).toBeInTheDocument();
    expect(await screen.findByText('Connected')).toBeInTheDocument();
    expect(screen.getByText(/sent to Google Gemini|to Google Gemini for AI analysis/)).toBeInTheDocument();
    expect(screen.getByText(/Google may use submitted content to improve its products, and human reviewers may read it/)).toBeInTheDocument();
    expect(document.querySelector('input[type="password"]')).toBeNull();
    expect(screen.queryByLabelText(/api key/i)).toBeNull();
  });

  it('shows errors with retry when settings fail to load', async () => {
    mockFetchRoutes(routes({
      'GET /settings/integrations': () => json({ error: { code: 'INTERNAL_ERROR', message: 'Integrations unavailable' } }, 500),
      'GET /settings/scoring': () => json({ error: { code: 'INTERNAL_ERROR', message: 'Scoring unavailable' } }, 500)
    }));
    renderAt(<Settings />);
    expect(await screen.findByText('Integrations unavailable')).toBeInTheDocument();
    expect(await screen.findByText('Scoring unavailable')).toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: 'Retry' }).length).toBeGreaterThanOrEqual(2);
  });

  it('shows the empty integrations list without crashing', async () => {
    mockFetchRoutes(routes({ 'GET /settings/integrations': { integrations: [], geminiModel: null } }));
    renderAt(<Settings />);
    expect(await screen.findByText(/never shown or entered in the browser/)).toBeInTheDocument();
  });

  it('saves the consent preference and refreshes the user', async () => {
    const spy = mockFetchRoutes(routes({ 'PUT /settings/preferences': { settings: { externalLookupDefault: true } } }));
    renderAt(<Settings />);
    const toggle = screen.getByRole('switch', { name: /consent to external processing by default/i });
    expect(toggle).not.toBeChecked();
    await userEvent.click(toggle);
    await vi.waitFor(() => expect(refreshUser).toHaveBeenCalled());
    const put = spy.mock.calls.find(([u, init]) => init?.method === 'PUT' && String(u).includes('/preferences'));
    expect(JSON.parse(put[1].body)).toEqual({ externalLookupDefault: true });
  });

  it('validates bands client-side and shows server field errors inline', async () => {
    const spy = mockFetchRoutes(routes({
      'PUT /settings/scoring': () => json({
        error: { code: 'VALIDATION_ERROR', message: 'Request validation failed', details: [{ path: 'body.ruleWeights.R-URL-001', message: 'Too big' }] }
      }, 400)
    }));
    renderAt(<Settings />);
    const moderate = await screen.findByLabelText('Moderate ends at');
    await userEvent.clear(moderate);
    await userEvent.type(moderate, '10');
    await userEvent.click(screen.getByRole('button', { name: 'Save scoring' }));
    expect(screen.getByText('Bands must be strictly increasing: low < moderate < high')).toBeInTheDocument();
    expect(spy.mock.calls.some(([, init]) => init?.method === 'PUT')).toBe(false);

    await userEvent.clear(moderate);
    await userEvent.type(moderate, '45');
    await userEvent.click(screen.getByRole('button', { name: 'Save scoring' }));
    expect(await screen.findByText('Too big')).toBeInTheDocument();
    const put = spy.mock.calls.find(([, init]) => init?.method === 'PUT');
    expect(JSON.parse(put[1].body)).toEqual({ ruleWeights: {}, categoryCaps: {}, bands: { low: 19, moderate: 45, high: 69 }, aiModifierEnabled: null });
  });

  it('resets scoring to defaults with nulls after confirmation', async () => {
    const spy = mockFetchRoutes(routes({ 'PUT /settings/scoring': { effective: SCORING_DEFAULTS } }));
    renderAt(<Settings />);
    await screen.findByLabelText('Low ends at');
    await userEvent.click(screen.getByRole('button', { name: 'Reset to defaults' }));
    await userEvent.click(screen.getByRole('button', { name: 'Reset all to defaults' }));
    expect(await screen.findByText('Scoring reset to the defaults.')).toBeInTheDocument();
    const put = spy.mock.calls.find(([, init]) => init?.method === 'PUT');
    expect(JSON.parse(put[1].body)).toEqual({ ruleWeights: null, categoryCaps: null, bands: null, aiModifierEnabled: null });
  });
});

describe('buildScoringBody', () => {
  const form = {
    bands: { low: '19', moderate: '39', high: '69' },
    categoryCaps: { impersonation: '35', url: '51' },
    ruleWeights: { 'R-IMP-001': '25', 'R-URL-001': '15' },
    aiModifierEnabled: false
  };
  it('sends only changed values and flags out-of-range fields', () => {
    const { body, errors } = buildScoringBody(form, SCORING_DEFAULTS);
    expect(errors).toEqual({ 'categoryCaps.url': 'Must be 0–50' });
    expect(body.ruleWeights).toEqual({ 'R-IMP-001': 25 });
    expect(body.bands).toBeNull();
    expect(body.aiModifierEnabled).toBe(false);
  });
});
