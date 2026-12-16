// Gemini (Phase 6): AI SOC Assistant page. Synthetic data only.
import { describe, it, expect } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import Assistant from '../../src/pages/Assistant.jsx';
import { renderAt, mockFetchRoutes, json } from '../helpers.jsx';

const INV = '64b0000000000000000000cc';
const LIST = {
  items: [{ id: INV, incidentId: 'PX-20261201-AB12', createdAt: '2026-12-01T10:00:00Z', subject: 'Verify your account', fromAddress: 'alerts@example-bank.test', riskScore: 82, riskLevel: 'critical', iocCount: 3, status: 'complete' }],
  page: 1, limit: 100, total: 1
};
const investigation = (consent = true) => ({
  investigation: { id: INV, incidentId: 'PX-20261201-AB12', riskScore: 82, riskLevel: 'critical', externalLookupConsent: consent, email: { subject: 'Verify your account' } }
});
const msg = (id, role, content, status = 'ok') => ({ id, role, content, status, createdAt: '2026-12-01T10:05:00Z' });

describe('Assistant page', () => {
  it('asks the user to choose an investigation when none is selected', async () => {
    mockFetchRoutes({ 'GET /investigations': LIST });
    renderAt(<Assistant />, { route: '/assistant' });
    expect(screen.getByText('Choose an investigation')).toBeInTheDocument();
    expect(await screen.findByRole('option', { name: /PX-20261201-AB12/ })).toBeInTheDocument();
  });

  it('renders history as plain text, never as HTML', async () => {
    const html = '<img src=x onerror="alert(1)"><b>bold</b>';
    mockFetchRoutes({
      'GET /investigations': LIST,
      [`GET /investigations/${INV}`]: investigation(),
      [`GET /assistant/${INV}/messages`]: { messages: [msg('m1', 'user', 'What is this?'), msg('m2', 'assistant', html)] }
    });
    const { container } = renderAt(<Assistant />, { route: `/assistant?investigationId=${INV}` });
    expect(await screen.findByText(html)).toBeInTheDocument();
    expect(container.querySelector('img')).toBeNull();
    expect(container.querySelector('b')).toBeNull();
  });

  it('shows the empty history state', async () => {
    mockFetchRoutes({
      'GET /investigations': LIST,
      [`GET /investigations/${INV}`]: investigation(),
      [`GET /assistant/${INV}/messages`]: { messages: [] }
    });
    renderAt(<Assistant />, { route: `/assistant?investigationId=${INV}` });
    expect(await screen.findByText('No messages yet')).toBeInTheDocument();
  });

  it('shows an error with retry when history fails', async () => {
    mockFetchRoutes({
      'GET /investigations': LIST,
      [`GET /investigations/${INV}`]: investigation(),
      [`GET /assistant/${INV}/messages`]: () => json({ error: { code: 'INTERNAL_ERROR', message: 'History store offline' } }, 500)
    });
    renderAt(<Assistant />, { route: `/assistant?investigationId=${INV}` });
    expect(await screen.findByText('History store offline')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });

  it('fills a quick prompt, sends it, shows the counter and appends both messages', async () => {
    const spy = mockFetchRoutes({
      'GET /investigations': LIST,
      [`GET /investigations/${INV}`]: investigation(),
      [`GET /assistant/${INV}/messages`]: { messages: [] },
      [`POST /assistant/${INV}/messages`]: (_u, init) => json({
        userMessage: msg('u1', 'user', JSON.parse(init.body).message),
        assistantMessage: msg('a1', 'assistant', 'Two URLs are rated malicious by URLhaus.')
      }, 201)
    });
    renderAt(<Assistant />, { route: `/assistant?investigationId=${INV}` });
    await screen.findByText('No messages yet');

    const send = screen.getByRole('button', { name: 'Send' });
    expect(send).toBeDisabled();
    await userEvent.click(screen.getByRole('button', { name: 'Which IOCs are malicious?' }));
    const box = screen.getByLabelText('Your question');
    expect(box).toHaveValue('Which IOCs are malicious?');
    expect(screen.getByText('25 / 2000')).toBeInTheDocument();

    await userEvent.click(send);
    expect(await screen.findByText('Two URLs are rated malicious by URLhaus.')).toBeInTheDocument();
    expect(screen.getByText('Which IOCs are malicious?', { selector: '[data-testid="message-content"]' })).toBeInTheDocument();
    expect(box).toHaveValue('');
    const post = spy.mock.calls.find(([, init]) => init?.method === 'POST');
    expect(JSON.parse(post[1].body)).toEqual({ message: 'Which IOCs are malicious?' });
  });

  it('shows the no-consent notice, disables the composer and mutes unavailable answers', async () => {
    mockFetchRoutes({
      'GET /investigations': LIST,
      [`GET /investigations/${INV}`]: investigation(false),
      [`GET /assistant/${INV}/messages`]: {
        messages: [msg('m1', 'user', 'Hi'), msg('m2', 'assistant', 'AI assistant unavailable: this investigation was created without consent for external processing.', 'unavailable')]
      }
    });
    renderAt(<Assistant />, { route: `/assistant?investigationId=${INV}` });
    expect(await screen.findByText(/AI answers are disabled for this investigation/)).toBeInTheDocument();
    expect(screen.getByText(/AI assistant unavailable/)).toBeInTheDocument();
    expect(screen.getByLabelText('Your question')).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Send' })).toBeDisabled();
  });

  it('clears history after confirmation', async () => {
    const spy = mockFetchRoutes({
      'GET /investigations': LIST,
      [`GET /investigations/${INV}`]: investigation(),
      [`GET /assistant/${INV}/messages`]: { messages: [msg('m1', 'user', 'Hello there')] },
      [`DELETE /assistant/${INV}/messages`]: () => new Response(null, { status: 204 })
    });
    renderAt(<Assistant />, { route: `/assistant?investigationId=${INV}` });
    await screen.findByText('Hello there');
    await userEvent.click(screen.getByRole('button', { name: 'Clear' }));
    await userEvent.click(screen.getByRole('button', { name: 'Clear history' }));
    expect(await screen.findByText('No messages yet')).toBeInTheDocument();
    expect(spy.mock.calls.some(([, init]) => init?.method === 'DELETE')).toBe(true);
  });
});
