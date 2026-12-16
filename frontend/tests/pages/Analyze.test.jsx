import { describe, it, expect, vi } from 'vitest';
import { screen, fireEvent, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockFetchRoutes, renderAt } from '../helpers.jsx';

vi.mock('../../src/auth/AuthContext.jsx', async () => (await import('../helpers.jsx')).mockAuthModule());
import Analyze, { CLIENT_MAX_BYTES, CONSENT_COPY } from '../../src/pages/Analyze.jsx';

const RAW = 'From: a@evil.test\nTo: b@example.test\nSubject: Hi\n\nBody';
const preview = {
  metadata: { subject: 'Reset your password', from: { address: 'a@evil.test', domain: 'evil.test' }, to: [{ address: 'b@example.test' }], replyTo: { address: 'x@other.test', domain: 'other.test' }, returnPath: null, date: null },
  textPreview: '<script>alert(1)</script> plain text', hasHtml: true, urlCount: 2, attachments: []
};

const pasteTab = async () => {
  await userEvent.click(screen.getByRole('tab', { name: /paste raw email/i }));
  fireEvent.change(screen.getByLabelText(/raw email source/i), { target: { value: RAW } });
};

describe('Analyze', () => {
  it('rejects non-.eml and oversized files on the client', () => {
    renderAt(<Analyze />, { route: '/analyze', path: '/analyze' });
    const input = screen.getByLabelText('Email file');
    fireEvent.change(input, { target: { files: [new File(['x'], 'evil.exe', { type: 'application/octet-stream' })] } });
    expect(screen.getByRole('alert')).toHaveTextContent(/\.eml/);
    const big = new File(['x'], 'big.eml', { type: 'message/rfc822' });
    Object.defineProperty(big, 'size', { value: CLIENT_MAX_BYTES + 1 });
    fireEvent.change(input, { target: { files: [big] } });
    expect(screen.getByRole('alert')).toHaveTextContent(/limit/);
    expect(screen.getByRole('button', { name: /run full analysis/i })).toBeDisabled();
  });

  it('shows the free-tier consent wording and defaults to off', () => {
    renderAt(<Analyze />, { route: '/analyze', path: '/analyze' });
    expect(screen.getByText(CONSENT_COPY)).toBeInTheDocument();
    expect(CONSENT_COPY).toMatch(/human reviewers may read/);
    expect(screen.getByRole('switch')).not.toBeChecked();
  });

  it('safe preview renders text only, never HTML', async () => {
    mockFetchRoutes({ 'POST /investigations/preview': preview });
    renderAt(<Analyze />, { route: '/analyze', path: '/analyze' });
    await pasteTab();
    await userEvent.click(screen.getByRole('button', { name: /safe preview/i }));
    expect(await screen.findByText('Reset your password')).toBeInTheDocument();
    expect(screen.getByText('differs from From')).toBeInTheDocument();
    expect(screen.getByText(/<script>alert\(1\)<\/script> plain text/)).toBeInTheDocument();
    expect(document.querySelector('script')).toBeNull();
  });

  it('sends consent and opens the new investigation', async () => {
    const fetchMock = mockFetchRoutes({ 'POST /investigations': { investigation: { id: 'inv123' } } });
    renderAt(<Analyze />, { route: '/analyze', path: '/analyze' });
    await pasteTab();
    await userEvent.click(screen.getByRole('switch'));
    await userEvent.click(screen.getByRole('button', { name: /run full analysis/i }));
    await waitFor(() => expect(screen.getByTestId('navigated-away')).toBeInTheDocument());
    const [, init] = fetchMock.mock.calls.find(([u]) => String(u).endsWith('/investigations'));
    expect(JSON.parse(init.body)).toEqual({ rawEmail: RAW, externalLookupConsent: true });
  });
});
