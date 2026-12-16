// Gemini (Phase 7): Mailbox Scanner page. Synthetic data only: no real mailbox, credentials or tokens.
import { describe, it, expect, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes, MemoryRouter, useLocation } from 'react-router-dom';
import { render } from '@testing-library/react';
import { renderAt, mockFetchRoutes, json } from '../helpers.jsx';

vi.mock('../../src/auth/AuthContext.jsx', async () =>
  (await import('../helpers.jsx')).mockAuthModule({
    user: { id: '64b000000000000000000001', email: 'analyst@example.test', displayName: 'Test Analyst', settings: { externalLookupDefault: true } }
  })
);

const { default: MailboxScanner, PRIVACY_COPY } = await import('../../src/pages/MailboxScanner.jsx');
const { externalNav } = await import('../../src/components/mailbox/ConnectPanel.jsx');
const { INVALID_GRANT_COPY } = await import('../../src/components/mailbox/PendingGrant.jsx');

const INV = '64b0000000000000000000f1';
const CONFIGURED = { gmail: true, imap: true };
const CONNECTED = { provider: 'gmail', emailAddress: 'analyst@example.test', status: 'connected', lastSyncedAt: '2026-12-16T08:00:00Z' };

const triaged = (over = {}) => ({
  id: 't1', externalMessageId: 'msg-001', folder: 'INBOX',
  sender: { name: 'Example Bank Support', address: 'alerts@example-bank.test' },
  subject: 'Verify your account <b>now</b>', receivedAt: '2026-12-16T07:00:00Z',
  authSummary: { spf: 'fail', dkim: 'none', dmarc: 'fail' },
  localRiskScore: 72, localRiskLevel: 'critical',
  localDetections: [{ ruleId: 'R-IMP-001', name: 'Brand impersonation', severity: 'high' }, { ruleId: 'R-URL-001', name: 'Link text mismatch', severity: 'high' }],
  skippedReason: null, linkedInvestigationId: null, syncedAt: '2026-12-16T08:00:00Z',
  ...over
});
const listOf = (items) => ({ items, page: 1, limit: 20, total: items.length });

const noEmailLinks = () => {
  for (const a of document.querySelectorAll('a[href]')) {
    expect(a.getAttribute('href')).toMatch(/^\/investigations\/[a-f0-9]{24}$/);
  }
};

function LocationProbe() {
  const loc = useLocation();
  return <div data-testid="location">{loc.pathname}{loc.search}{loc.hash}</div>;
}
function renderWithLocation(route) {
  return render(
    <MemoryRouter initialEntries={[route]} future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <Routes>
        <Route path="/mailbox" element={<><MailboxScanner /><LocationProbe /></>} />
        <Route path="*" element={<LocationProbe />} />
      </Routes>
    </MemoryRouter>
  );
}

describe('MailboxScanner page', () => {
  it('shows the unconfigured state with setting names only and no key inputs', async () => {
    mockFetchRoutes({ 'GET /mailbox/status': { configured: { gmail: false, imap: false }, connection: null } });
    renderAt(<MailboxScanner />, { route: '/mailbox' });
    expect(await screen.findByText('Mailbox integration is not configured')).toBeInTheDocument();
    expect(screen.getByText(/GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GOOGLE_REDIRECT_URI and MAILBOX_ENCRYPTION_KEY/)).toBeInTheDocument();
    expect(screen.getByText(PRIVACY_COPY)).toBeInTheDocument();
    expect(document.querySelector('input')).toBeNull();
  });

  it('shows a status load error with retry', async () => {
    mockFetchRoutes({ 'GET /mailbox/status': () => json({ error: { code: 'INTERNAL_ERROR', message: 'Status unavailable' } }, 500) });
    renderAt(<MailboxScanner />);
    expect(await screen.findByText('Status unavailable')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
    expect(screen.getByText(PRIVACY_COPY)).toBeInTheDocument();
  });

  it('follows only a Google consent URL for Gmail connect', async () => {
    const assign = vi.spyOn(externalNav, 'assign').mockImplementation(() => {});
    let url = 'https://evil.example.test/oauth?next=https://accounts.google.com/';
    mockFetchRoutes({
      'GET /mailbox/status': { configured: CONFIGURED, connection: null },
      'GET /mailbox/gmail/auth-url': () => json({ url })
    });
    renderAt(<MailboxScanner />);
    const button = await screen.findByRole('button', { name: 'Connect Gmail (read-only)' });

    await userEvent.click(button);
    expect(await screen.findByText(/unexpected sign-in address/)).toBeInTheDocument();
    expect(assign).not.toHaveBeenCalled();

    url = 'https://accounts.google.com.evil.example.test/o/oauth2';
    await userEvent.click(button);
    await screen.findByText(/unexpected sign-in address/);
    expect(assign).not.toHaveBeenCalled();

    url = 'https://accounts.google.com/o/oauth2/v2/auth?scope=gmail.readonly&state=synthetic';
    await userEvent.click(button);
    await vi.waitFor(() => expect(assign).toHaveBeenCalledWith(url));
  });

  it('validates the IMAP form, fixes the port at 993 and clears the app password after every submit', async () => {
    const spy = mockFetchRoutes({
      'GET /mailbox/status': { configured: CONFIGURED, connection: null },
      'POST /mailbox/imap/connect': () => json({ error: { code: 'IMAP_AUTH_FAILED', message: 'Could not sign in to the IMAP server' } }, 400)
    });
    renderAt(<MailboxScanner />);
    const password = await screen.findByLabelText('App password');
    expect(password).toHaveAttribute('type', 'password');
    expect(password).toHaveAttribute('autocomplete', 'off');
    expect(screen.getByLabelText('Port')).toHaveValue('993');
    expect(screen.getByLabelText('Port')).toBeDisabled();

    await userEvent.type(screen.getByLabelText('IMAP server'), 'https://imap.example.test:143');
    await userEvent.type(password, 'synthetic-app-pass');
    await userEvent.click(screen.getByRole('button', { name: 'Connect IMAP' }));
    expect(screen.getByText('Enter a server name only, without https:// or a port')).toBeInTheDocument();
    expect(screen.getByText(/Enter your mailbox username/)).toBeInTheDocument();
    expect(password).toHaveValue('');
    expect(spy.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(false);

    await userEvent.clear(screen.getByLabelText('IMAP server'));
    await userEvent.type(screen.getByLabelText('IMAP server'), 'imap.example.test');
    await userEvent.type(screen.getByLabelText('Username'), 'analyst@example.test');
    await userEvent.type(password, 'synthetic-app-pass');
    await userEvent.click(screen.getByRole('button', { name: 'Connect IMAP' }));
    expect(await screen.findByText('Could not sign in to the IMAP server')).toBeInTheDocument();
    expect(password).toHaveValue('');
    const post = spy.mock.calls.find(([, init]) => init?.method === 'POST');
    expect(JSON.parse(post[1].body)).toEqual({ host: 'imap.example.test', port: 993, username: 'analyst@example.test', appPassword: 'synthetic-app-pass' });
  });

  it('shows the connected mailbox and disconnects after confirmation', async () => {
    let connection = CONNECTED;
    const spy = mockFetchRoutes({
      'GET /mailbox/status': () => json({ configured: CONFIGURED, connection }),
      'GET /mailbox/messages': listOf([]),
      'DELETE /mailbox': () => { connection = null; return new Response(null, { status: 204 }); }
    });
    renderAt(<MailboxScanner />);
    expect(await screen.findByText('analyst@example.test')).toBeInTheDocument();
    expect(screen.getByText('Gmail')).toBeInTheDocument();
    expect(screen.getByText('Connected')).toBeInTheDocument();
    expect(await screen.findByText('No messages synced yet')).toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
    await userEvent.click(screen.getByRole('button', { name: 'Disconnect and delete triage' }));
    expect(await screen.findByRole('button', { name: 'Connect Gmail (read-only)' })).toBeInTheDocument();
    expect(spy.mock.calls.some(([, init]) => init?.method === 'DELETE')).toBe(true);
  });

  it('syncs the chosen folder and limit and lists triage rows with a defanged sender and no email links', async () => {
    let rows = [];
    const spy = mockFetchRoutes({
      'GET /mailbox/status': { configured: CONFIGURED, connection: CONNECTED },
      'GET /mailbox/messages': () => json(listOf(rows)),
      'POST /mailbox/sync': (_u, init) => {
        const body = JSON.parse(init.body);
        rows = [triaged({ folder: body.folder })];
        return json({ synced: 1, items: rows });
      }
    });
    const { container } = renderAt(<MailboxScanner />);
    await screen.findByText('No messages synced yet');
    await userEvent.selectOptions(screen.getByLabelText('Folder'), 'SPAM');
    await userEvent.selectOptions(screen.getByLabelText('Messages to sync'), '50');
    await userEvent.click(screen.getByRole('button', { name: 'Sync' }));

    expect(await screen.findByText('Synced 1 message from Spam.')).toBeInTheDocument();
    const row = (await screen.findAllByTestId('triage-row'))[0];
    expect(within(row).getByText('alerts[@]example-bank[.]test')).toBeInTheDocument();
    expect(within(row).queryByText('alerts@example-bank.test')).toBeNull();
    expect(within(row).getByText('Verify your account <b>now</b>')).toBeInTheDocument();
    expect(container.querySelector('b')).toBeNull();
    expect(within(row).getByText('SPF fail')).toBeInTheDocument();
    expect(within(row).getByText('DMARC fail')).toBeInTheDocument();
    expect(within(row).getByText('2')).toBeInTheDocument();
    noEmailLinks();

    const post = spy.mock.calls.find(([u, init]) => init?.method === 'POST' && String(u).includes('/mailbox/sync'));
    expect(JSON.parse(post[1].body)).toEqual({ folder: 'SPAM', limit: 50 });
    expect(spy.mock.calls.some(([u]) => String(u).includes('/mailbox/messages?folder=SPAM'))).toBe(true);
  });

  it('switches to the reconnect state when sync answers 409 and reloads the real status', async () => {
    let serverStatus = 'connected';
    const spy = mockFetchRoutes({
      'GET /mailbox/status': () => json({ configured: CONFIGURED, connection: { ...CONNECTED, status: serverStatus } }),
      'GET /mailbox/messages': listOf([]),
      'POST /mailbox/sync': () => { serverStatus = 'reconnect_required'; return json({ error: { code: 'RECONNECT_REQUIRED', message: 'Reconnect required' } }, 409); }
    });
    renderAt(<MailboxScanner />);
    await screen.findByText('No messages synced yet');
    await userEvent.click(screen.getByRole('button', { name: 'Sync' }));
    expect(await screen.findByText(/Mailbox access has expired or was revoked/)).toBeInTheDocument();
    expect(screen.getByText('Reconnect required')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Reconnect Gmail' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Sync' })).toBeDisabled();
    await vi.waitFor(() => expect(spy.mock.calls.filter(([u]) => String(u).includes('/mailbox/status')).length).toBe(2));
  });

  it('shows the credential-error copy when the reloaded status after a 409 is error (I1)', async () => {
    let serverStatus = 'connected';
    mockFetchRoutes({
      'GET /mailbox/status': () => json({ configured: CONFIGURED, connection: { ...CONNECTED, status: serverStatus } }),
      'GET /mailbox/messages': listOf([]),
      'POST /mailbox/sync': () => { serverStatus = 'error'; return json({ error: { code: 'RECONNECT_REQUIRED', message: 'x' } }, 409); }
    });
    renderAt(<MailboxScanner />);
    await screen.findByText('No messages synced yet');
    await userEvent.click(screen.getByRole('button', { name: 'Sync' }));
    expect(await screen.findByText(/could not use the stored mailbox credentials/)).toBeInTheDocument();
    expect(screen.getByText('Error')).toBeInTheDocument();
  });

  it('shows the usual copy on 429', async () => {
    mockFetchRoutes({
      'GET /mailbox/status': { configured: CONFIGURED, connection: CONNECTED },
      'GET /mailbox/messages': listOf([]),
      'POST /mailbox/sync': () => json({ error: { code: 'RATE_LIMITED', message: 'x' } }, 429)
    });
    renderAt(<MailboxScanner />);
    await screen.findByText('No messages synced yet');
    await userEvent.click(screen.getByRole('button', { name: 'Sync' }));
    expect(await screen.findByText('Too many requests. Wait a few minutes and try again.')).toBeInTheDocument();
  });

  it('on 503 keeps Disconnect reachable and shows the real missing settings from a status reload (L1)', async () => {
    let configured = CONFIGURED;
    const spy = mockFetchRoutes({
      'GET /mailbox/status': () => json({ configured, connection: CONNECTED }),
      'GET /mailbox/messages': listOf([]),
      'POST /mailbox/sync': () => { configured = { gmail: false, imap: true }; return json({ error: { code: 'UNCONFIGURED', message: 'x' } }, 503); },
      'DELETE /mailbox': () => new Response(null, { status: 204 })
    });
    renderAt(<MailboxScanner />);
    await screen.findByText('No messages synced yet');
    await userEvent.click(screen.getByRole('button', { name: 'Sync' }));
    expect(await screen.findByText(/Mailbox integration is not configured on the server/)).toBeInTheDocument();
    expect(await screen.findByText(/Gmail: needs GOOGLE_CLIENT_ID/)).toBeInTheDocument();
    expect(screen.queryByText(/IMAP: needs/)).toBeNull();
    expect(screen.getByText('analyst@example.test')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Sync' })).toBeNull();
    await userEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
    await userEvent.click(screen.getByRole('button', { name: 'Disconnect and delete triage' }));
    await vi.waitFor(() => expect(spy.mock.calls.some(([, init]) => init?.method === 'DELETE')).toBe(true));
  });

  it('on 503 without a connection shows the unconfigured card', async () => {
    let configured = CONFIGURED;
    mockFetchRoutes({
      'GET /mailbox/status': () => json({ configured, connection: null }),
      'GET /mailbox/gmail/auth-url': () => { configured = { gmail: false, imap: false }; return json({ error: { code: 'UNCONFIGURED', message: 'x' } }, 503); }
    });
    renderAt(<MailboxScanner />);
    await userEvent.click(await screen.findByRole('button', { name: 'Connect Gmail (read-only)' }));
    expect(await screen.findByText('Mailbox integration is not configured')).toBeInTheDocument();
  });

  it('treats a 404 from sync as a deleted connection and reloads the status (L3)', async () => {
    let connection = CONNECTED;
    mockFetchRoutes({
      'GET /mailbox/status': () => json({ configured: CONFIGURED, connection }),
      'GET /mailbox/messages': listOf([]),
      'POST /mailbox/sync': () => { connection = null; return json({ error: { code: 'NOT_FOUND', message: 'Mailbox not connected' } }, 404); }
    });
    renderAt(<MailboxScanner />);
    await screen.findByText('No messages synced yet');
    await userEvent.click(screen.getByRole('button', { name: 'Sync' }));
    expect(await screen.findByText(/no longer connected/)).toBeInTheDocument();
    expect(await screen.findByRole('button', { name: 'Connect Gmail (read-only)' })).toBeInTheDocument();
    expect(screen.queryByText('Connected mailbox')).toBeNull();
    expect(screen.queryByText('Sync failed')).toBeNull();
  });

  it('strips bidi control characters from the sender name and subject and isolates them (L2)', async () => {
    mockFetchRoutes({
      'GET /mailbox/status': { configured: CONFIGURED, connection: CONNECTED },
      'GET /mailbox/messages': listOf([
        triaged({ sender: { name: 'Support ‮gnp.exe', address: 'a⁦lerts@example-bank.test' }, subject: 'Invoice ‮fdp.exe‬ ready ⁧x⁩' })
      ])
    });
    renderAt(<MailboxScanner />);
    const row = (await screen.findAllByTestId('triage-row'))[0];
    expect(row.textContent).not.toMatch(/[‪-‮⁦-⁩]/);
    const subject = within(row).getByText('Invoice fdp.exe ready x');
    expect(subject.tagName).toBe('BDI');
    const name = within(row).getByText('Support gnp.exe');
    expect(name.tagName).toBe('BDI');
    expect(within(row).getByText('alerts[@]example-bank[.]test').tagName).toBe('BDI');
  });

  it('gives skipped rows no action and linked rows an Open investigation link', async () => {
    mockFetchRoutes({
      'GET /mailbox/status': { configured: CONFIGURED, connection: CONNECTED },
      'GET /mailbox/messages': listOf([
        triaged({ id: 't1', externalMessageId: 'm1', linkedInvestigationId: INV }),
        triaged({ id: 't2', externalMessageId: 'm2', skippedReason: 'too_large', localRiskScore: null, localRiskLevel: null, localDetections: [] })
      ])
    });
    renderAt(<MailboxScanner />);
    const rows = await screen.findAllByTestId('triage-row');
    expect(within(rows[0]).getByRole('link', { name: 'Open investigation' })).toHaveAttribute('href', `/investigations/${INV}`);
    expect(within(rows[1]).getByText('Skipped (too large)')).toBeInTheDocument();
    expect(within(rows[1]).queryByRole('button')).toBeNull();
    expect(within(rows[1]).queryByRole('link')).toBeNull();
    noEmailLinks();
  });

  it('labels deferred rows and keeps Deep Investigate for them (§2c)', async () => {
    const spy = mockFetchRoutes({
      'GET /mailbox/status': { configured: CONFIGURED, connection: CONNECTED },
      'GET /mailbox/messages': listOf([
        triaged({ id: 't3', externalMessageId: 'm3', skippedReason: 'deferred', localRiskScore: null, localRiskLevel: null, localDetections: [] })
      ]),
      'POST /mailbox/messages/m3/investigate': () => json({ investigation: { id: INV, incidentId: 'PX-20261216-AA12' } }, 201)
    });
    renderWithLocation('/mailbox');
    const row = (await screen.findAllByTestId('triage-row'))[0];
    expect(within(row).getByText('Not checked yet (sync size limit). Use Deep Investigate or sync again.')).toBeInTheDocument();
    await userEvent.click(within(row).getByRole('button', { name: 'Deep Investigate' }));
    await userEvent.click(screen.getByRole('button', { name: 'Start investigation' }));
    await vi.waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent(`/investigations/${INV}`));
    expect(spy.mock.calls.some(([u, init]) => init?.method === 'POST' && String(u).includes('/mailbox/messages/m3/investigate'))).toBe(true);
  });

  it('warns when some messages could not be fetched during sync (§2c)', async () => {
    let failed = 3;
    mockFetchRoutes({
      'GET /mailbox/status': { configured: CONFIGURED, connection: CONNECTED },
      'GET /mailbox/messages': listOf([]),
      'POST /mailbox/sync': () => json({ synced: 17, failed, items: [] })
    });
    renderAt(<MailboxScanner />);
    await screen.findByText('No messages synced yet');
    await userEvent.click(screen.getByRole('button', { name: 'Sync' }));
    expect(await screen.findByText('Synced 17 messages from Inbox.')).toBeInTheDocument();
    expect(screen.getByText('3 messages could not be fetched.')).toBeInTheDocument();

    failed = 1;
    await userEvent.click(screen.getByRole('button', { name: 'Sync' }));
    expect(await screen.findByText('1 message could not be fetched.')).toBeInTheDocument();

    failed = 0;
    await userEvent.click(screen.getByRole('button', { name: 'Sync' }));
    await screen.findByText('Synced 17 messages from Inbox.');
    expect(screen.queryByText(/could not be fetched/)).toBeNull();
  });

  it('shows the error state when sync answers 502 MAILBOX_UNAVAILABLE', async () => {
    mockFetchRoutes({
      'GET /mailbox/status': { configured: CONFIGURED, connection: CONNECTED },
      'GET /mailbox/messages': listOf([]),
      'POST /mailbox/sync': () => json({ error: { code: 'MAILBOX_UNAVAILABLE', message: 'The mailbox could not be reached' } }, 502)
    });
    renderAt(<MailboxScanner />);
    await screen.findByText('No messages synced yet');
    await userEvent.click(screen.getByRole('button', { name: 'Sync' }));
    expect(await screen.findByText('Sync failed')).toBeInTheDocument();
    expect(screen.getByText('The mailbox could not be reached')).toBeInTheDocument();
  });

  it('Deep Investigate defaults consent from settings, sends it and navigates to the investigation', async () => {
    const spy = mockFetchRoutes({
      'GET /mailbox/status': { configured: CONFIGURED, connection: CONNECTED },
      'GET /mailbox/messages': listOf([triaged()]),
      'POST /mailbox/messages/msg-001/investigate': () => json({ investigation: { id: INV, incidentId: 'PX-20261216-AA11' } }, 201)
    });
    renderWithLocation('/mailbox');
    await userEvent.click(await screen.findByRole('button', { name: 'Deep Investigate' }));
    const toggle = screen.getByRole('switch', { name: /allow threat-intel lookups/i });
    expect(toggle).toBeChecked();
    await userEvent.click(toggle);
    await userEvent.click(screen.getByRole('button', { name: 'Start investigation' }));
    await vi.waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent(`/investigations/${INV}`));
    const post = spy.mock.calls.find(([u, init]) => init?.method === 'POST' && String(u).includes('/investigate'));
    expect(JSON.parse(post[1].body)).toEqual({ folder: 'INBOX', externalLookupConsent: false });
  });

  it('shows the ?error=invalid_state notice and removes the query params', async () => {
    mockFetchRoutes({ 'GET /mailbox/status': { configured: CONFIGURED, connection: null } });
    renderWithLocation('/mailbox?error=invalid_state');
    expect(await screen.findByText(/The Gmail sign-in link expired or was already used/)).toBeInTheDocument();
    await vi.waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent(/^\/mailbox$/));
    expect(screen.getByText(/The Gmail sign-in link expired or was already used/)).toBeInTheDocument();
  });

  it('shows the ?connected=gmail notice', async () => {
    mockFetchRoutes({
      'GET /mailbox/status': { configured: CONFIGURED, connection: CONNECTED },
      'GET /mailbox/messages': listOf([])
    });
    renderWithLocation('/mailbox?connected=gmail');
    expect(await screen.findByText(/Gmail connected in read-only mode/)).toBeInTheDocument();
    await vi.waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent(/^\/mailbox$/));
  });

  describe('Gmail confirm step (H1)', () => {
    const PENDING = 'synthPendingId_0123456789abcdefghijklmnopqrs';
    const grantRoutes = (over = {}) => {
      let connection = null;
      const spy = mockFetchRoutes({
        'GET /mailbox/status': () => json({ configured: CONFIGURED, connection }),
        'GET /mailbox/messages': listOf([]),
        'POST /mailbox/gmail/pending': { emailAddress: 'victim‮moc.liamg@example.test', expiresAt: '2026-12-16T09:10:00Z' },
        'POST /mailbox/gmail/confirm': () => { connection = { ...CONNECTED, emailAddress: 'owner@example.test' }; return json({ connection }); },
        'POST /mailbox/gmail/discard': () => new Response(null, { status: 204 }),
        ...over
      });
      return spy;
    };
    const posts = (spy, path) => spy.mock.calls.filter(([u, init]) => init?.method === 'POST' && String(u).includes(path));

    it('reads pending= from the hash, removes the hash at once and previews the grant', async () => {
      const spy = grantRoutes();
      renderWithLocation(`/mailbox#pending=${PENDING}`);
      await vi.waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent(/^\/mailbox$/));
      const question = await screen.findByTestId('pending-question');
      expect(question).toHaveTextContent('Connect Gmail victimmoc.liamg@example.test to your PhantomX account (analyst@example.test)?');
      expect(question.textContent).not.toMatch(/[‪-‮⁦-⁩]/);
      expect(within(question).getByText('victimmoc.liamg@example.test').tagName).toBe('BDI');
      expect(screen.getByRole('button', { name: 'Connect' })).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Cancel' })).toBeInTheDocument();
      expect(screen.queryByRole('button', { name: 'Connect Gmail (read-only)' })).toBeNull();
      const [call] = posts(spy, '/mailbox/gmail/pending');
      expect(JSON.parse(call[1].body)).toEqual({ pendingId: PENDING });
      for (const [u] of spy.mock.calls) expect(String(u)).not.toContain(PENDING);
    });

    it('Connect confirms with the id and shows the connected mailbox', async () => {
      const spy = grantRoutes();
      renderWithLocation(`/mailbox#pending=${PENDING}`);
      await userEvent.click(await screen.findByRole('button', { name: 'Connect' }));
      expect(await screen.findByText('Connected mailbox')).toBeInTheDocument();
      expect(screen.getByText('owner@example.test')).toBeInTheDocument();
      expect(screen.getByText(/Gmail connected in read-only mode/)).toBeInTheDocument();
      expect(screen.queryByTestId('pending-question')).toBeNull();
      const [call] = posts(spy, '/mailbox/gmail/confirm');
      expect(JSON.parse(call[1].body)).toEqual({ pendingId: PENDING });
      expect(posts(spy, '/mailbox/gmail/discard')).toHaveLength(0);
    });

    it('Cancel discards the grant and shows the normal page', async () => {
      const spy = grantRoutes();
      renderWithLocation(`/mailbox#pending=${PENDING}`);
      await userEvent.click(await screen.findByRole('button', { name: 'Cancel' }));
      expect(await screen.findByRole('button', { name: 'Connect Gmail (read-only)' })).toBeInTheDocument();
      expect(screen.queryByTestId('pending-question')).toBeNull();
      const [call] = posts(spy, '/mailbox/gmail/discard');
      expect(JSON.parse(call[1].body)).toEqual({ pendingId: PENDING });
      expect(posts(spy, '/mailbox/gmail/confirm')).toHaveLength(0);
    });

    it('shows the generic notice when preview answers 404', async () => {
      grantRoutes({ 'POST /mailbox/gmail/pending': () => json({ error: { code: 'NOT_FOUND', message: 'Not found' } }, 404) });
      renderWithLocation(`/mailbox#pending=${PENDING}`);
      expect(await screen.findByText(INVALID_GRANT_COPY)).toBeInTheDocument();
      expect(screen.queryByTestId('pending-question')).toBeNull();
      expect(await screen.findByRole('button', { name: 'Connect Gmail (read-only)' })).toBeInTheDocument();
    });

    it('shows the generic notice when confirm answers 404', async () => {
      grantRoutes({ 'POST /mailbox/gmail/confirm': () => json({ error: { code: 'NOT_FOUND', message: 'Not found' } }, 404) });
      renderWithLocation(`/mailbox#pending=${PENDING}`);
      await userEvent.click(await screen.findByRole('button', { name: 'Connect' }));
      expect(await screen.findByText(INVALID_GRANT_COPY)).toBeInTheDocument();
      expect(screen.queryByText('Connected mailbox')).toBeNull();
    });

    it('a malformed pending id shows the notice without calling the server', async () => {
      const spy = grantRoutes();
      renderWithLocation('/mailbox#pending=bad%20id%3F');
      expect(await screen.findByText(INVALID_GRANT_COPY)).toBeInTheDocument();
      await vi.waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent(/^\/mailbox$/));
      expect(posts(spy, '/mailbox/gmail/')).toHaveLength(0);
    });

    it('uses the usual copy when confirm answers 429 and keeps the card', async () => {
      grantRoutes({ 'POST /mailbox/gmail/confirm': () => json({ error: { code: 'RATE_LIMITED', message: 'x' } }, 429) });
      renderWithLocation(`/mailbox#pending=${PENDING}`);
      await userEvent.click(await screen.findByRole('button', { name: 'Connect' }));
      expect(await screen.findByText('Too many requests. Wait a few minutes and try again.')).toBeInTheDocument();
      expect(screen.getByTestId('pending-question')).toBeInTheDocument();
    });

    it('treats a 503 from preview as unconfigured', async () => {
      let configured = CONFIGURED;
      mockFetchRoutes({
        'GET /mailbox/status': () => json({ configured, connection: null }),
        'POST /mailbox/gmail/pending': () => { configured = { gmail: false, imap: false }; return json({ error: { code: 'UNCONFIGURED', message: 'x' } }, 503); }
      });
      renderWithLocation(`/mailbox#pending=${PENDING}`);
      expect(await screen.findByText('Mailbox integration is not configured')).toBeInTheDocument();
      expect(screen.queryByTestId('pending-question')).toBeNull();
    });

    it('never writes the pending id to localStorage or sessionStorage or a query string', async () => {
      const setItem = vi.spyOn(Storage.prototype, 'setItem');
      grantRoutes();
      renderWithLocation(`/mailbox#pending=${PENDING}`);
      await userEvent.click(await screen.findByRole('button', { name: 'Connect' }));
      await screen.findByText('Connected mailbox');
      expect(setItem).not.toHaveBeenCalled();
      for (const store of [window.localStorage, window.sessionStorage]) {
        for (let i = 0; i < store.length; i++) expect(store.getItem(store.key(i))).not.toContain(PENDING);
      }
      expect(screen.getByTestId('location').textContent).not.toContain(PENDING);
      setItem.mockRestore();
    });
  });
});
