// Phase 7 Module L API tests. googleapis, imapflow and DNS are replaced with fakes
// (tests/helpers/mailboxFakes.js): no test talks to Google, an IMAP server or a real inbox.
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import { createHash } from 'node:crypto';
import { resetEnvCache } from '../../src/config/env.js';
import request from 'supertest';
import { startDb, clearDb, stopDb } from '../helpers/db.js';
import { createApp } from '../../src/app.js';
import { User } from '../../src/models/User.js';
import { Investigation } from '../../src/models/Investigation.js';
import { MailboxConnection } from '../../src/models/MailboxConnection.js';
import { TriagedMessage } from '../../src/models/TriagedMessage.js';
import { OAuthState } from '../../src/models/OAuthState.js';
import { PendingGmailGrant } from '../../src/models/PendingGmailGrant.js';
import { setPipelineForTests } from '../../src/controllers/investigationsController.js';
import { decryptCredentials, encryptCredentials } from '../../src/services/mailbox/crypto.js';
import {
  enableMailboxEnv, resetMailboxEnv, installFakeGoogle, installFakeImap, installFakeDns, restoreMailboxFakes,
  invalidGrantError, imapAuthError, eml, PHISH, FAKE_REFRESH_TOKEN, FAKE_APP_PASSWORD, GMAIL_SCOPE, PUBLIC_IP
} from '../helpers/mailboxFakes.js';

const FRONT = 'http://localhost:5173';
const sha256 = (s) => createHash('sha256').update(s).digest('hex');

let app;
let a; // { token, id }
let b;
let pipelineCalls;

async function register(email) {
  const res = await request(app).post('/api/auth/register').send({ email, password: 'CorrectHorse42', displayName: 'Analyst' });
  const user = await User.findOne({ email }).lean();
  return { token: res.body.token, id: String(user._id) };
}
const auth = (u) => ({ Authorization: `Bearer ${u.token}` });
const api = {
  status: (u) => request(app).get('/api/mailbox/status').set(auth(u)),
  authUrl: (u) => request(app).get('/api/mailbox/gmail/auth-url').set(auth(u)),
  callback: (query) => request(app).get('/api/mailbox/gmail/callback').query(query),
  imapConnect: (u, body) => request(app).post('/api/mailbox/imap/connect').set(auth(u)).send(body),
  sync: (u, body = {}) => request(app).post('/api/mailbox/sync').set(auth(u)).send(body),
  list: (u, query = {}) => request(app).get('/api/mailbox/messages').set(auth(u)).query(query),
  investigate: (u, id, body) => request(app).post(`/api/mailbox/messages/${encodeURIComponent(id)}/investigate`).set(auth(u)).send(body),
  disconnect: (u) => request(app).delete('/api/mailbox').set(auth(u)),
  pending: (u, body) => request(app).post('/api/mailbox/gmail/pending').set(auth(u)).send(body),
  confirm: (u, body) => request(app).post('/api/mailbox/gmail/confirm').set(auth(u)).send(body),
  discard: (u, body) => request(app).post('/api/mailbox/gmail/discard').set(auth(u)).send(body)
};
const IMAP_BODY = { host: 'imap.example.com', port: 993, username: 'riley@example.com', appPassword: FAKE_APP_PASSWORD };

/** The pendingId from a callback redirect `…/mailbox#pending=<id>` (null when absent). */
const pendingIdFrom = (location) => new URLSearchParams(new URL(location).hash.slice(1)).get('pending');

/** Runs auth-url → callback (no connection yet) against the fake Google client. */
async function startGmail(u) {
  const res = await api.authUrl(u);
  expect(res.status).toBe(200);
  const state = new URL(res.body.url).searchParams.get('state');
  const cb = await api.callback({ code: 'synthetic-code', state, scope: GMAIL_SCOPE, authuser: '0' });
  return { state, cb, pendingId: cb.headers.location ? pendingIdFrom(cb.headers.location) : null };
}

/** The full real flow: auth-url → callback → confirm with the same user's Bearer. */
async function connectGmail(u) {
  const started = await startGmail(u);
  expect(started.pendingId).toBeTruthy();
  const confirm = await api.confirm(u, { pendingId: started.pendingId });
  expect(confirm.status).toBe(200);
  return { ...started, confirm };
}

function stubPipeline() {
  setPipelineForTests(async (args) => {
    pipelineCalls.push(args);
    return {
      investigation: {
        source: args.source,
        status: 'completed',
        externalLookupConsent: args.consent,
        parseStatus: 'complete',
        parseWarnings: [],
        email: { subject: 'Quarterly invoice', from: { name: 'Sam', address: 'sam@example.org', domain: 'example.org' }, to: [], textBody: 'hi', urls: [], attachments: [] },
        headers: { raw: [{ key: 'subject', value: 'Quarterly invoice' }], receivedHops: [] },
        authResults: { spf: { result: 'unknown', evidence: 'No header evidence' }, dkim: [], dmarc: { result: 'unknown', evidence: 'No header evidence' }, alignment: {} },
        detections: [],
        threatIntel: [],
        tiBudget: { virusTotalUsed: 0, urlhausUsed: 0, abuseIpdbUsed: 0, skipped: [] },
        mitreMappings: [],
        riskScore: 12,
        riskLevel: 'low',
        scoreBreakdown: [],
        aiAnalysis: { status: args.consent ? 'unconfigured' : 'skipped_no_consent', unverifiedIocsDropped: [], confidenceModifier: 0 }
      },
      iocs: []
    };
  });
}

beforeAll(async () => {
  await startDb();
  await Promise.all([User.init(), Investigation.init(), MailboxConnection.init(), TriagedMessage.init(), OAuthState.init(), PendingGmailGrant.init()]);
});
afterAll(stopDb);
beforeEach(async () => {
  await clearDb();
  enableMailboxEnv();
  installFakeDns({ 'imap.example.com': [PUBLIC_IP], 'internal.example.com': ['10.1.2.3'] });
  pipelineCalls = [];
  stubPipeline();
  app = createApp();
  a = await register('a@example.com');
  b = await register('b@example.com');
});
afterEach(() => {
  vi.restoreAllMocks();
  setPipelineForTests(null);
  restoreMailboxFakes();
  resetMailboxEnv();
});

// ------------------------------------------------------------ config ----

describe('configuration', () => {
  it('status is 200 and every other route is 503 UNCONFIGURED when the keys are missing', async () => {
    enableMailboxEnv({ gmail: false, encryption: false });
    app = createApp();
    const s = await api.status(a);
    expect(s.status).toBe(200);
    expect(s.body).toEqual({ configured: { gmail: false, imap: false }, connection: null });
    const responses = await Promise.all([
      api.authUrl(a),
      api.imapConnect(a, IMAP_BODY),
      api.sync(a),
      api.list(a),
      api.investigate(a, 'm1', { folder: 'INBOX', externalLookupConsent: false }),
      api.pending(a, { pendingId: 'x' }),
      api.confirm(a, { pendingId: 'x' }),
      api.discard(a, { pendingId: 'x' })
    ]);
    for (const r of responses) {
      expect(r.status).toBe(503);
      expect(r.body.error.code).toBe('UNCONFIGURED');
    }
    const cb = await api.callback({ code: 'x', state: 'y' });
    expect(cb.status).toBe(302);
    expect(cb.headers.location).toBe(`${FRONT}/mailbox?error=unconfigured`);
  });

  it('IMAP works with only the encryption key; Gmail needs the Google keys too', async () => {
    enableMailboxEnv({ gmail: false, encryption: true });
    app = createApp();
    expect((await api.status(a)).body.configured).toEqual({ gmail: false, imap: true });
    expect((await api.authUrl(a)).status).toBe(503);
    expect((await api.confirm(a, { pendingId: 'x' })).status).toBe(503);
  });

  it('requires auth on every route except the OAuth callback', async () => {
    for (const r of [
      request(app).get('/api/mailbox/status'),
      request(app).get('/api/mailbox/gmail/auth-url'),
      request(app).post('/api/mailbox/imap/connect').send(IMAP_BODY),
      request(app).post('/api/mailbox/sync').send({}),
      request(app).get('/api/mailbox/messages'),
      request(app).post('/api/mailbox/messages/m1/investigate').send({ folder: 'INBOX', externalLookupConsent: false }),
      request(app).delete('/api/mailbox'),
      request(app).post('/api/mailbox/gmail/pending').send({ pendingId: 'x' }),
      request(app).post('/api/mailbox/gmail/confirm').send({ pendingId: 'x' }),
      request(app).post('/api/mailbox/gmail/discard').send({ pendingId: 'x' })
    ]) expect((await r).status).toBe(401);
  });
});

// -------------------------------------------------------------- Gmail ----

describe('Gmail OAuth', () => {
  it('auth-url asks for gmail.readonly only, offline + consent, and stores only the state hash', async () => {
    const g = installFakeGoogle();
    const res = await api.authUrl(a);
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toContain('no-store');
    const url = new URL(res.body.url);
    expect(url.searchParams.get('scope')).toBe(GMAIL_SCOPE);
    expect(g.authUrlOptions).toMatchObject({ scope: [GMAIL_SCOPE], access_type: 'offline', prompt: 'consent' });
    const state = url.searchParams.get('state');
    expect(Buffer.from(state, 'base64url')).toHaveLength(32);
    const rows = await OAuthState.find({}).lean();
    expect(rows).toHaveLength(1);
    expect(rows[0].stateHash).toBe(sha256(state));
    expect(JSON.stringify(rows)).not.toContain(state);
    expect(rows[0].expiresAt.getTime() - Date.now()).toBeLessThanOrEqual(10 * 60 * 1000);
  });

  it('callback + confirm: encrypted refresh token, address from getProfile, connection DTO only', async () => {
    installFakeGoogle();
    const { cb, confirm } = await connectGmail(a);
    expect(cb.status).toBe(302);
    expect(cb.headers.location).not.toContain(FAKE_REFRESH_TOKEN);
    expect(confirm.body).toEqual({ connection: { provider: 'gmail', emailAddress: 'riley@example.com', status: 'connected', lastSyncedAt: null } });
    expect(confirm.headers['cache-control']).toContain('no-store');
    const conn = await MailboxConnection.findOne({ userId: a.id }).select('+encryptedCredentials').lean();
    expect(conn).toMatchObject({ provider: 'gmail', emailAddress: 'riley@example.com', status: 'connected' });
    expect(JSON.stringify(conn)).not.toContain(FAKE_REFRESH_TOKEN);
    expect(decryptCredentials(conn.encryptedCredentials, { userId: a.id, connectionId: conn._id })).toEqual({ refreshToken: FAKE_REFRESH_TOKEN });
    expect(await OAuthState.countDocuments()).toBe(0);
    const s = await api.status(a);
    expect(s.body.connection).toEqual({ provider: 'gmail', emailAddress: 'riley@example.com', status: 'connected', lastSyncedAt: null });
  });

  it('callback with a missing, unknown, expired or reused state → ?error=invalid_state', async () => {
    const g = installFakeGoogle();
    const bad = `${FRONT}/mailbox?error=invalid_state`;
    expect((await api.callback({ code: 'c' })).headers.location).toBe(bad);
    expect((await api.callback({ code: 'c', state: 'unknown-state-value' })).headers.location).toBe(bad);

    const expired = 'expired-state-value-synthetic';
    await OAuthState.create({ userId: a.id, stateHash: sha256(expired), expiresAt: new Date(Date.now() - 1000) });
    expect((await api.callback({ code: 'c', state: expired })).headers.location).toBe(bad);

    const { state, cb } = await startGmail(a);
    expect(cb.headers.location).toMatch(new RegExp(`^${FRONT}/mailbox#pending=[A-Za-z0-9_-]{43}$`));
    const reused = await api.callback({ code: 'synthetic-code', state });
    expect(reused.headers.location).toBe(bad);
    expect(g.tokenCodes).toEqual(['synthetic-code']); // only the first, valid use reached Google
  });

  it('maps consent denied and a failed exchange without leaking Google text', async () => {
    installFakeGoogle({ tokenError: new Error('invalid_request: secret detail') });
    let res = await api.authUrl(a);
    let state = new URL(res.body.url).searchParams.get('state');
    expect((await api.callback({ error: 'access_denied', state })).headers.location).toBe(`${FRONT}/mailbox?error=access_denied`);
    res = await api.authUrl(a);
    state = new URL(res.body.url).searchParams.get('state');
    const cb = await api.callback({ code: 'c', state });
    expect(cb.headers.location).toBe(`${FRONT}/mailbox?error=exchange_failed`);
    expect(await MailboxConnection.countDocuments()).toBe(0);
  });

  it('sync ingests raw Gmail messages into the triage queue, riskiest first, without storing content', async () => {
    const g = installFakeGoogle({ messages: { plain1: { raw: eml() }, phish1: { raw: PHISH() } } });
    await connectGmail(a);
    const res = await api.sync(a, { folder: 'INBOX', limit: 10 });
    expect(res.status).toBe(200);
    expect(res.body.synced).toBe(2);
    expect(res.body.failed).toBe(0);
    expect(res.body.items.map((i) => i.externalMessageId)).toEqual(['phish1', 'plain1']);
    const item = res.body.items[0];
    expect(Object.keys(item).sort()).toEqual(
      ['authSummary', 'externalMessageId', 'folder', 'id', 'linkedInvestigationId', 'localDetections', 'localRiskLevel', 'localRiskScore', 'receivedAt', 'sender', 'skippedReason', 'subject', 'syncedAt'].sort()
    );
    expect(item.sender.address).toBe('alerts@paypa1-secure.example.com');
    expect(g.listCalls[0].params).toEqual({ userId: 'me', labelIds: ['INBOX'], maxResults: 10 });
    const stored = JSON.stringify(await TriagedMessage.find({}).lean());
    expect(stored).not.toContain('Verify your password');
    expect(JSON.stringify(res.body)).not.toContain('Verify your password');
    const conn = await MailboxConnection.findOne({ userId: a.id }).lean();
    expect(conn.lastSyncedAt).toBeInstanceOf(Date);
  });

  it('invalid_grant → 409 RECONNECT_REQUIRED and status reconnect_required', async () => {
    const g = installFakeGoogle({ messages: { m1: { raw: eml() } } });
    await connectGmail(a);
    g.listError = invalidGrantError();
    const res = await api.sync(a);
    expect(res.status).toBe(409);
    expect(res.body.error.code).toBe('RECONNECT_REQUIRED');
    expect((await api.status(a)).body.connection.status).toBe('reconnect_required');
    // Further calls stay 409 until the user reconnects.
    expect((await api.sync(a)).status).toBe(409);
  });

  it('Gmail re-auth upserts the same connection (same id, fresh IV, status connected)', async () => {
    const g = installFakeGoogle({ messages: { m1: { raw: eml() } } });
    await connectGmail(a);
    const before = await MailboxConnection.findOne({ userId: a.id }).select('+encryptedCredentials').lean();
    g.listError = invalidGrantError();
    await api.sync(a);
    g.listError = null;
    g.refreshToken = 'synthetic-refresh-token-second-grant';
    const { confirm } = await connectGmail(a);
    expect(confirm.body.connection.status).toBe('connected');
    const after = await MailboxConnection.find({ userId: a.id }).select('+encryptedCredentials').lean();
    expect(after).toHaveLength(1);
    expect(String(after[0]._id)).toBe(String(before._id));
    expect(after[0].status).toBe('connected');
    expect(after[0].encryptedCredentials.iv).not.toBe(before.encryptedCredentials.iv);
    expect(decryptCredentials(after[0].encryptedCredentials, { userId: a.id, connectionId: after[0]._id }).refreshToken).toBe('synthetic-refresh-token-second-grant');
    expect((await api.sync(a)).status).toBe(200);
  });

  it('oversized Gmail messages are stored as too_large without downloading the raw message', async () => {
    vi.stubEnv('MAX_EML_BYTES', '2048');
    resetEnvCache();
    const g = installFakeGoogle({ messages: { big1: { raw: Buffer.alloc(10), sizeEstimate: 999999 }, ok1: { raw: eml() } } });
    await connectGmail(a);
    const res = await api.sync(a);
    expect(res.status).toBe(200);
    const big = res.body.items.find((i) => i.externalMessageId === 'big1');
    expect(big).toMatchObject({ skippedReason: 'too_large', localRiskScore: null, localDetections: [] });
    expect(g.getCalls.filter((c) => c.id === 'big1').map((c) => c.format)).toEqual(['minimal']);
    const inv = await api.investigate(a, 'big1', { folder: 'INBOX', externalLookupConsent: false });
    expect(inv.status).toBe(413);
    expect(pipelineCalls).toHaveLength(0);
  });

  it('L4: per-message fetch failures are counted in `failed`; all failing → 502 MAILBOX_UNAVAILABLE', async () => {
    const g = installFakeGoogle({ messages: { m1: { raw: eml() }, m2: { raw: PHISH() }, m3: { raw: eml() } }, failIds: new Set(['m2']) });
    await connectGmail(a);
    const res = await api.sync(a);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ synced: 2, failed: 1 });
    expect(res.body.items.map((i) => i.externalMessageId).sort()).toEqual(['m1', 'm3']);
    g.failIds = new Set(['m1', 'm2', 'm3']);
    const all = await api.sync(a);
    expect(all.status).toBe(502);
    expect(all.body.error.code).toBe('MAILBOX_UNAVAILABLE');
    expect((await api.status(a)).body.connection.status).toBe('connected'); // not an auth problem
  });
});

// ------------------------------------------- Gmail confirm step (H1) ----

describe('Gmail confirm step (review H1, interfaces.md §2b)', () => {
  it('the callback creates NO connection; the fragment holds the pendingId and the query holds nothing', async () => {
    installFakeGoogle();
    const { cb, pendingId } = await startGmail(a);
    expect(cb.status).toBe(302);
    expect(cb.headers['cache-control']).toContain('no-store');
    expect(cb.headers['referrer-policy']).toBe('no-referrer');
    const loc = new URL(cb.headers.location);
    expect(`${loc.origin}${loc.pathname}`).toBe(`${FRONT}/mailbox`);
    expect(loc.search).toBe('');
    expect(pendingId).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(Buffer.from(pendingId, 'base64url')).toHaveLength(32);
    expect(await MailboxConnection.countDocuments()).toBe(0);
    expect(await OAuthState.countDocuments()).toBe(0);

    const rows = await PendingGmailGrant.find({}).select('+encryptedCredentials').lean();
    expect(rows).toHaveLength(1);
    expect(String(rows[0].userId)).toBe(a.id);
    expect(rows[0].pendingIdHash).toBe(sha256(pendingId));
    expect(rows[0].emailAddress).toBe('riley@example.com');
    expect(rows[0].expiresAt.getTime() - Date.now()).toBeLessThanOrEqual(10 * 60 * 1000);
    const stored = JSON.stringify(rows);
    expect(stored).not.toContain(pendingId);
    expect(stored).not.toContain(FAKE_REFRESH_TOKEN);
    // AAD `pending:${userId}:${rowId}`: it does not open as a connection blob.
    expect(decryptCredentials(rows[0].encryptedCredentials, { userId: `pending:${a.id}`, connectionId: rows[0]._id })).toEqual({ refreshToken: FAKE_REFRESH_TOKEN });
    expect(() => decryptCredentials(rows[0].encryptedCredentials, { userId: a.id, connectionId: rows[0]._id })).toThrow();
    expect((await api.status(a)).body.connection).toBeNull();
  });

  it('PKCE: S256 challenge in the auth URL, verifier kept server-side and sent on the exchange', async () => {
    const g = installFakeGoogle();
    const res = await api.authUrl(a);
    const url = new URL(res.body.url);
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    const challenge = url.searchParams.get('code_challenge');
    const row = await OAuthState.findOne({}).select('+codeVerifier').lean();
    expect(row.codeVerifier).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(createHash('sha256').update(row.codeVerifier).digest('base64url')).toBe(challenge);
    expect(res.body.url).not.toContain(row.codeVerifier);
    expect((await OAuthState.findOne({}).lean()).codeVerifier).toBeUndefined(); // select:false
    await api.callback({ code: 'synthetic-code', state: url.searchParams.get('state') });
    expect(g.tokenVerifiers).toEqual([row.codeVerifier]);
  });

  it('preview returns { emailAddress, expiresAt } to the owner only, and never the token', async () => {
    installFakeGoogle();
    const { pendingId } = await startGmail(a);
    const res = await api.pending(a, { pendingId });
    expect(res.status).toBe(200);
    expect(Object.keys(res.body).sort()).toEqual(['emailAddress', 'expiresAt']);
    expect(res.body.emailAddress).toBe('riley@example.com');
    expect(new Date(res.body.expiresAt).getTime()).toBeGreaterThan(Date.now());
    expect(res.headers['cache-control']).toContain('no-store');
    expect(JSON.stringify(res.body)).not.toContain(FAKE_REFRESH_TOKEN);
    // preview does not consume
    expect(await PendingGmailGrant.countDocuments()).toBe(1);
  });

  it('preview with another user\'s Bearer → 404, the row is deleted and the token revoked', async () => {
    const g = installFakeGoogle();
    const { pendingId } = await startGmail(a); // attacker a starts, victim b opens the link
    const res = await api.pending(b, { pendingId });
    expect(res.status).toBe(404);
    expect(res.body.error.code).toBe('NOT_FOUND');
    expect(JSON.stringify(res.body)).not.toContain('riley@example.com');
    expect(await PendingGmailGrant.countDocuments()).toBe(0);
    expect(g.revoked).toEqual([FAKE_REFRESH_TOKEN]);
    expect((await api.pending(a, { pendingId })).status).toBe(404);
  });

  it('confirm with another user\'s Bearer → 404, the row is deleted, the token revoked, nobody connected', async () => {
    const g = installFakeGoogle();
    const { pendingId } = await startGmail(a);
    const res = await api.confirm(b, { pendingId });
    expect(res.status).toBe(404);
    expect(res.body.error.code).toBe('NOT_FOUND');
    expect(await PendingGmailGrant.countDocuments()).toBe(0);
    expect(g.revoked).toEqual([FAKE_REFRESH_TOKEN]);
    expect(await MailboxConnection.countDocuments()).toBe(0);
    expect((await api.confirm(a, { pendingId })).status).toBe(404);
  });

  it('an unknown pendingId answers the same 404 as someone else\'s', async () => {
    installFakeGoogle();
    const { pendingId } = await startGmail(a);
    const unknown = await api.pending(b, { pendingId: 'A'.repeat(43) });
    const foreign = await api.pending(b, { pendingId });
    expect(unknown.status).toBe(404);
    expect(foreign.status).toBe(404);
    expect(unknown.body).toEqual(foreign.body);
  });

  it('an expired grant → 404 on preview and confirm (row removed, token revoked)', async () => {
    const g = installFakeGoogle();
    const first = await startGmail(a);
    const second = await startGmail(a);
    await PendingGmailGrant.updateMany({}, { $set: { expiresAt: new Date(Date.now() - 1000) } });
    expect((await api.pending(a, { pendingId: first.pendingId })).status).toBe(404);
    expect((await api.confirm(a, { pendingId: second.pendingId })).status).toBe(404);
    expect(await PendingGmailGrant.countDocuments()).toBe(0);
    expect(await MailboxConnection.countDocuments()).toBe(0);
    expect(g.revoked).toHaveLength(2);
  });

  it('confirm is single use', async () => {
    installFakeGoogle();
    const { pendingId } = await startGmail(a);
    expect((await api.confirm(a, { pendingId })).status).toBe(200);
    const again = await api.confirm(a, { pendingId });
    expect(again.status).toBe(404);
    expect(await MailboxConnection.countDocuments({ userId: a.id })).toBe(1);
    expect(await PendingGmailGrant.countDocuments()).toBe(0);
  });

  it('discard deletes the caller\'s grant and revokes it; always 204; never touches someone else\'s', async () => {
    const g = installFakeGoogle();
    const { pendingId } = await startGmail(a);
    expect((await api.discard(b, { pendingId })).status).toBe(204);
    expect(await PendingGmailGrant.countDocuments()).toBe(1);
    expect(g.revoked).toEqual([]);
    expect((await api.discard(a, { pendingId })).status).toBe(204);
    expect(await PendingGmailGrant.countDocuments()).toBe(0);
    expect(g.revoked).toEqual([FAKE_REFRESH_TOKEN]);
    expect((await api.discard(a, { pendingId })).status).toBe(204);
    expect((await api.discard(a, { pendingId: 'never-issued' })).status).toBe(204);
    expect(await MailboxConnection.countDocuments()).toBe(0);
  });

  it('bodies are strict: { pendingId: string ≤ 64 } only', async () => {
    installFakeGoogle();
    for (const body of [{}, { pendingId: '' }, { pendingId: 'x'.repeat(65) }, { pendingId: 42 }, { pendingId: { $ne: null } }, { pendingId: 'abc', extra: 1 }]) {
      expect((await api.pending(a, body)).status).toBe(400);
      expect((await api.confirm(a, body)).status).toBe(400);
      expect((await api.discard(a, body)).status).toBe(400);
    }
  });

  it('DELETE /mailbox also deletes (and revokes) the caller\'s pending grants, not other users\'', async () => {
    const g = installFakeGoogle();
    await startGmail(a);
    await startGmail(b);
    expect((await api.disconnect(a)).status).toBe(204);
    expect(await PendingGmailGrant.countDocuments({ userId: a.id })).toBe(0);
    expect(await PendingGmailGrant.countDocuments({ userId: b.id })).toBe(1);
    expect(g.revoked).toEqual([FAKE_REFRESH_TOKEN]);
  });

  it('N1: discarding a pending grant for an already connected address deletes it without revoking; the connection still syncs', async () => {
    const g = installFakeGoogle({ messages: { m1: { raw: eml() } } });
    await connectGmail(a);
    const { pendingId } = await startGmail(a); // a second sign-in for the same Google account
    expect((await api.discard(a, { pendingId })).status).toBe(204);
    expect(await PendingGmailGrant.countDocuments()).toBe(0);
    expect(g.revoked).toEqual([]);
    const sync = await api.sync(a);
    expect(sync.status).toBe(200);
    expect(sync.body.synced).toBe(1);
    expect((await api.status(a)).body.connection).toMatchObject({ provider: 'gmail', status: 'connected' });
  });

  it('N1: mismatch and expiry skip the revoke while any saved Gmail connection uses that address', async () => {
    const g = installFakeGoogle();
    await connectGmail(a); // riley@example.com is connected (on a's account)
    const foreign = await startGmail(b); // b signs in to the same Google account
    expect((await api.confirm(a, { pendingId: foreign.pendingId })).status).toBe(404);
    const expired = await startGmail(a);
    await PendingGmailGrant.updateMany({}, { $set: { expiresAt: new Date(Date.now() - 1000) } });
    expect((await api.pending(a, { pendingId: expired.pendingId })).status).toBe(404);
    expect(await PendingGmailGrant.countDocuments()).toBe(0);
    expect(g.revoked).toEqual([]);
    expect(await MailboxConnection.countDocuments({ userId: a.id, provider: 'gmail' })).toBe(1);
    // A different address is not protected: it is revoked as before.
    g.emailAddress = 'other@example.net';
    const other = await startGmail(b);
    expect((await api.discard(b, { pendingId: other.pendingId })).status).toBe(204);
    expect(g.revoked).toEqual([FAKE_REFRESH_TOKEN]);
  });

  it('N1: DELETE /mailbox still revokes pending grants even when the same address is connected', async () => {
    const g = installFakeGoogle();
    await connectGmail(a);
    await startGmail(a);
    expect((await api.disconnect(a)).status).toBe(204);
    expect(g.revoked).toEqual([FAKE_REFRESH_TOKEN, FAKE_REFRESH_TOKEN]); // the connection and the pending grant
    expect(await PendingGmailGrant.countDocuments()).toBe(0);
  });

  it('N2: a confirm that fails after the row is consumed revokes the token and answers a generic 502', async () => {
    const g = installFakeGoogle();
    const { pendingId } = await startGmail(a);
    vi.spyOn(MailboxConnection.prototype, 'save').mockRejectedValue(Object.assign(new Error('db down'), { name: 'MongoServerError' }));
    const res = await api.confirm(a, { pendingId });
    expect(res.status).toBe(502);
    expect(res.body.error.code).toBe('MAILBOX_UNAVAILABLE');
    const body = JSON.stringify(res.body);
    expect(body).not.toContain(FAKE_REFRESH_TOKEN);
    expect(body).not.toContain('db down');
    expect(g.revoked).toEqual([FAKE_REFRESH_TOKEN]);
    expect(await PendingGmailGrant.countDocuments()).toBe(0);
    expect(await MailboxConnection.countDocuments()).toBe(0);
  });

  it('N2: an unreadable pending grant on confirm → 502, nothing connected, row gone', async () => {
    const g = installFakeGoogle();
    const { pendingId } = await startGmail(a);
    // Re-encrypted under the wrong AAD (a connection's, not `pending:…`): it no longer opens.
    const row = await PendingGmailGrant.findOne({});
    row.encryptedCredentials = encryptCredentials({ refreshToken: FAKE_REFRESH_TOKEN }, { userId: a.id, connectionId: row._id });
    await row.save();
    const res = await api.confirm(a, { pendingId });
    expect(res.status).toBe(502);
    expect(res.body.error.code).toBe('MAILBOX_UNAVAILABLE');
    expect(g.revoked).toEqual([]); // nothing readable to revoke
    expect(await PendingGmailGrant.countDocuments()).toBe(0);
    expect(await MailboxConnection.countDocuments()).toBe(0);
  });

  it('N2 + N1: a failed reconnect confirm for the connected address keeps the existing grant (no revoke)', async () => {
    const g = installFakeGoogle();
    await connectGmail(a);
    const { pendingId } = await startGmail(a);
    vi.spyOn(MailboxConnection.prototype, 'save').mockRejectedValue(new Error('db down'));
    expect((await api.confirm(a, { pendingId })).status).toBe(502);
    expect(g.revoked).toEqual([]);
    expect(await MailboxConnection.countDocuments({ userId: a.id })).toBe(1);
  });

  it('L3: a failure after the code exchange redirects ?error=exchange_failed (no JSON 500) and revokes the token', async () => {
    const g = installFakeGoogle();
    vi.spyOn(PendingGmailGrant.prototype, 'save').mockRejectedValueOnce(Object.assign(new Error('db down'), { name: 'MongoServerError' }));
    const { cb } = await startGmail(a);
    expect(cb.status).toBe(302);
    expect(cb.headers.location).toBe(`${FRONT}/mailbox?error=exchange_failed`);
    expect(g.revoked).toEqual([FAKE_REFRESH_TOKEN]);
    expect(await PendingGmailGrant.countDocuments()).toBe(0);
  });

  it('L3: a concurrent first connect (E11000 on userId) retries once and becomes a reconnect', async () => {
    installFakeGoogle();
    const { pendingId } = await startGmail(a);
    // Simulate the other request winning the race: insert a connection just before our save.
    const realSave = MailboxConnection.prototype.save;
    let raced = false;
    vi.spyOn(MailboxConnection.prototype, 'save').mockImplementation(async function save(...args) {
      if (!raced) {
        raced = true;
        await MailboxConnection.collection.insertOne({ userId: this.userId, provider: 'imap', status: 'connected', imap: { host: 'imap.example.com', port: 993 } });
      }
      return realSave.apply(this, args);
    });
    const res = await api.confirm(a, { pendingId });
    expect(res.status).toBe(200);
    expect(res.body.connection).toMatchObject({ provider: 'gmail', status: 'connected' });
    const rows = await MailboxConnection.find({ userId: a.id }).select('+encryptedCredentials').lean();
    expect(rows).toHaveLength(1);
    expect(decryptCredentials(rows[0].encryptedCredentials, { userId: a.id, connectionId: rows[0]._id })).toEqual({ refreshToken: FAKE_REFRESH_TOKEN });
  });
});

// --------------------------------------------------------------- IMAP ----

describe('IMAP', () => {
  it('connect tests the login, then saves encrypted { username, appPassword } and never echoes them', async () => {
    const s = installFakeImap();
    const res = await api.imapConnect(a, IMAP_BODY);
    expect(res.status).toBe(200);
    expect(res.body.connection).toEqual({ provider: 'imap', emailAddress: 'riley@example.com', status: 'connected', lastSyncedAt: null });
    expect(JSON.stringify(res.body)).not.toContain(FAKE_APP_PASSWORD);
    expect(s.instances).toHaveLength(1);
    expect(s.instances[0].options).toMatchObject({ host: PUBLIC_IP, servername: 'imap.example.com', port: 993, secure: true });
    const conn = await MailboxConnection.findOne({ userId: a.id }).select('+encryptedCredentials').lean();
    expect(JSON.stringify(conn)).not.toContain(FAKE_APP_PASSWORD);
    expect(conn.imap).toEqual({ host: 'imap.example.com', port: 993 });
    expect(decryptCredentials(conn.encryptedCredentials, { userId: a.id, connectionId: conn._id })).toEqual({ username: 'riley@example.com', appPassword: FAKE_APP_PASSWORD });
  });

  it('a rejected login is a generic 400 IMAP_LOGIN_FAILED and saves nothing', async () => {
    installFakeImap({ connectError: imapAuthError() });
    const res = await api.imapConnect(a, IMAP_BODY);
    expect(res.status).toBe(400);
    expect(res.body.error).toMatchObject({ code: 'IMAP_LOGIN_FAILED', message: 'Could not sign in to the IMAP server' });
    expect(await MailboxConnection.countDocuments()).toBe(0);
  });

  it.each([
    ['127.0.0.1', 993],
    ['169.254.169.254', 993],
    ['10.0.0.5', 993],
    ['::1', 993],
    ['[::1]', 993],
    ['internal.example.com', 993], // resolves to 10.1.2.3
    ['localhost', 993],
    ['imap.example.com', 25],
    ['imap.example.com', 143]
  ])('SSRF guard: host %s port %s → 400 and no connection attempt', async (host, port) => {
    const s = installFakeImap();
    const res = await api.imapConnect(a, { ...IMAP_BODY, host, port });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
    expect(s.instances).toHaveLength(0);
    expect(await MailboxConnection.countDocuments()).toBe(0);
  });

  it('rejects unknown body fields (strict)', async () => {
    installFakeImap();
    expect((await api.imapConnect(a, { ...IMAP_BODY, tls: false })).status).toBe(400);
  });

  it('sync ingests raw IMAP messages with `${uidValidity}:${uid}` ids; SPAM uses \\Junk', async () => {
    const s = installFakeImap();
    s.folders.INBOX.messages = [{ uid: 10, source: eml() }, { uid: 11, source: PHISH() }];
    s.folders.Junk.messages = [{ uid: 3, source: PHISH() }];
    await api.imapConnect(a, IMAP_BODY);
    const inbox = await api.sync(a, { folder: 'INBOX' });
    expect(inbox.status).toBe(200);
    expect(inbox.body.items.map((i) => i.externalMessageId)).toEqual(['777:11', '777:10']);
    const spam = await api.sync(a, { folder: 'SPAM' });
    expect(spam.body.items).toHaveLength(1);
    expect(spam.body.items[0]).toMatchObject({ externalMessageId: '778:3', folder: 'SPAM' });
    expect(s.locks.every((l) => l.options.readOnly === true)).toBe(true);
    const list = await api.list(a, { folder: 'INBOX' });
    expect(list.body).toMatchObject({ page: 1, limit: 20, total: 2 });
  });

  it('IMAP auth failure during sync → 409 RECONNECT_REQUIRED + reconnect_required', async () => {
    const s = installFakeImap();
    await api.imapConnect(a, IMAP_BODY);
    s.connectError = imapAuthError();
    const res = await api.sync(a);
    expect(res.status).toBe(409);
    expect(res.body.error.code).toBe('RECONNECT_REQUIRED');
    expect((await api.status(a)).body.connection.status).toBe('reconnect_required');
  });

  it('Reconnect: imap/connect again upserts the same connection (same id, fresh IV, status connected)', async () => {
    const s = installFakeImap();
    s.folders.INBOX.messages = [{ uid: 10, source: eml() }];
    await api.imapConnect(a, IMAP_BODY);
    await api.sync(a);
    const before = await MailboxConnection.findOne({ userId: a.id }).select('+encryptedCredentials').lean();
    s.connectError = imapAuthError();
    await api.sync(a);
    expect((await api.status(a)).body.connection.status).toBe('reconnect_required');

    s.connectError = null;
    const res = await api.imapConnect(a, { ...IMAP_BODY, appPassword: 'synthetic-new-app-password' });
    expect(res.status).toBe(200);
    expect(res.body.connection.status).toBe('connected');
    const after = await MailboxConnection.find({ userId: a.id }).select('+encryptedCredentials').lean();
    expect(after).toHaveLength(1);
    expect(String(after[0]._id)).toBe(String(before._id));
    expect(after[0].lastError).toBeNull();
    expect(after[0].encryptedCredentials.iv).not.toBe(before.encryptedCredentials.iv);
    expect(decryptCredentials(after[0].encryptedCredentials, { userId: a.id, connectionId: after[0]._id }).appPassword).toBe('synthetic-new-app-password');
    // Same mailbox: the triage queue is kept.
    expect(await TriagedMessage.countDocuments({ userId: a.id })).toBe(1);
    expect((await api.sync(a)).status).toBe(200);
  });

  it('L2: a reconnect to another IMAP host or another username clears the triage queue; same host + username keeps it', async () => {
    installFakeDns({ 'imap.example.com': [PUBLIC_IP], 'imap.other-host.example.net': [PUBLIC_IP] });
    const s = installFakeImap();
    s.folders.INBOX.messages = [{ uid: 10, source: eml() }];
    const seed = async (body) => {
      expect((await api.imapConnect(a, body)).status).toBe(200);
      await api.sync(a);
      expect(await TriagedMessage.countDocuments({ userId: a.id })).toBe(1);
    };
    await seed(IMAP_BODY);
    // Same host (different case / trailing dot) and same username: kept.
    await api.imapConnect(a, { ...IMAP_BODY, host: 'IMAP.Example.com.', appPassword: 'synthetic-rotated-app-password' });
    expect(await TriagedMessage.countDocuments({ userId: a.id })).toBe(1);
    // Same username, different host (the address alone would look identical): cleared.
    await api.imapConnect(a, { ...IMAP_BODY, host: 'imap.other-host.example.net' });
    expect(await TriagedMessage.countDocuments({ userId: a.id })).toBe(0);
    expect((await MailboxConnection.findOne({ userId: a.id }).lean()).lastSyncedAt).toBeNull();
    // Same host, different username without an @ (emailAddress stays null on both): cleared.
    await seed({ ...IMAP_BODY, host: 'imap.other-host.example.net', username: 'riley' });
    await api.imapConnect(a, { ...IMAP_BODY, host: 'imap.other-host.example.net', username: 'morgan' });
    expect(await TriagedMessage.countDocuments({ userId: a.id })).toBe(0);
  });

  it('L5: a forged spf=pass Authentication-Results from a foreign authserv-id is reported as unknown', async () => {
    const s = installFakeImap();
    const forged = eml({ extraHeaders: ['Authentication-Results: mx.forged-relay.example.net; spf=pass smtp.mailfrom=example.org; dkim=pass header.d=example.org; dmarc=pass header.from=example.org'] });
    const genuine = eml({ subject: 'Genuine', extraHeaders: ['Authentication-Results: mx1.example.com; spf=pass smtp.mailfrom=example.org; dmarc=pass header.from=example.org'] });
    s.folders.INBOX.messages = [{ uid: 1, source: forged }, { uid: 2, source: genuine }];
    await api.imapConnect(a, IMAP_BODY);
    const res = await api.sync(a);
    const byId = Object.fromEntries(res.body.items.map((i) => [i.externalMessageId, i]));
    expect(byId['777:1'].authSummary).toMatchObject({ spf: 'unknown', dmarc: 'unknown' });
    expect(byId['777:2'].authSummary).toMatchObject({ spf: 'pass', dmarc: 'pass' }); // mx1.example.com ~ imap.example.com
  });

  it('M2: sync and Deep Investigate fetch at most MAX_EML_BYTES + 1 bytes; a lying RFC822.SIZE → too_large / 413', async () => {
    vi.stubEnv('MAX_EML_BYTES', '2048');
    resetEnvCache();
    const s = installFakeImap();
    s.folders.INBOX.messages = [{ uid: 1, source: Buffer.concat([eml(), Buffer.alloc(40_000, 0x41)]), size: 100 }, { uid: 2, source: eml() }];
    await api.imapConnect(a, IMAP_BODY);
    const res = await api.sync(a);
    expect(res.status).toBe(200);
    expect(s.sourceQueries.every((q) => q.maxLength === 2049)).toBe(true);
    expect(res.body.items.find((i) => i.externalMessageId === '777:1')).toMatchObject({ skippedReason: 'too_large', localRiskScore: null });
    // Force a re-fetch of the liar through Deep Investigate: the row says too_large → 413 before any fetch.
    expect((await api.investigate(a, '777:1', { folder: 'INBOX', externalLookupConsent: false })).status).toBe(413);
    // And if the row had been triaged earlier, the re-fetch itself still refuses it.
    await TriagedMessage.updateOne({ userId: a.id, externalMessageId: '777:1' }, { $set: { skippedReason: null } });
    const inv = await api.investigate(a, '777:1', { folder: 'INBOX', externalLookupConsent: false });
    expect(inv.status).toBe(413);
    expect(pipelineCalls).toHaveLength(0);
    expect(s.sourceQueries.every((q) => q.maxLength === 2049)).toBe(true);
  });

  it('a decrypt failure marks the connection error and answers 409 without details', async () => {
    installFakeImap();
    await api.imapConnect(a, IMAP_BODY);
    await MailboxConnection.updateOne({ userId: a.id }, { $set: { 'encryptedCredentials.authTag': Buffer.alloc(16).toString('base64') } });
    const res = await api.sync(a);
    expect(res.status).toBe(409);
    expect(JSON.stringify(res.body)).not.toMatch(/decrypt|aes|gcm/i);
    expect((await api.status(a)).body.connection.status).toBe('error');
  });
});

// ------------------------------------------------ triage + Stage 2 ----

describe('triage queue and Deep Investigate', () => {
  async function seedImap(u = a) {
    const s = installFakeImap();
    s.folders.INBOX.messages = [{ uid: 10, source: eml() }, { uid: 11, source: PHISH() }];
    await api.imapConnect(u, IMAP_BODY);
    await api.sync(u);
    return s;
  }

  it('re-sync is idempotent and keeps linkedInvestigationId', async () => {
    await seedImap();
    const first = await api.investigate(a, '777:11', { folder: 'INBOX', externalLookupConsent: false });
    expect(first.status).toBe(201);
    const again = await api.sync(a);
    expect(again.status).toBe(200);
    expect(await TriagedMessage.countDocuments({ userId: a.id })).toBe(2);
    const row = again.body.items.find((i) => i.externalMessageId === '777:11');
    expect(row.linkedInvestigationId).toBe(first.body.investigation.id);
  });

  it('Deep Investigate re-fetches the raw message, runs the pipeline with source mailbox, links it (201), then 200 without re-running', async () => {
    await seedImap();
    const res = await api.investigate(a, '777:11', { folder: 'INBOX', externalLookupConsent: true });
    expect(res.status).toBe(201);
    expect(pipelineCalls).toHaveLength(1);
    expect(pipelineCalls[0]).toMatchObject({ source: 'mailbox', consent: true });
    expect(Buffer.isBuffer(pipelineCalls[0].input) && pipelineCalls[0].input.equals(PHISH())).toBe(true);
    expect(res.body.investigation).toMatchObject({ source: 'mailbox', externalLookupConsent: true });
    expect(res.body.investigation.userId).toBeUndefined();
    const row = await TriagedMessage.findOne({ userId: a.id, externalMessageId: '777:11' }).lean();
    expect(String(row.linkedInvestigationId)).toBe(res.body.investigation.id);

    const again = await api.investigate(a, '777:11', { folder: 'INBOX', externalLookupConsent: true });
    expect(again.status).toBe(200);
    expect(again.body.investigation.id).toBe(res.body.investigation.id);
    expect(pipelineCalls).toHaveLength(1);
  });

  it('Deep Investigate body is strict and needs a boolean consent', async () => {
    await seedImap();
    expect((await api.investigate(a, '777:11', { folder: 'INBOX' })).status).toBe(400);
    expect((await api.investigate(a, '777:11', { folder: 'INBOX', externalLookupConsent: 'yes' })).status).toBe(400);
    expect((await api.investigate(a, '777:11', { folder: 'INBOX', externalLookupConsent: false, extra: 1 })).status).toBe(400);
    expect((await api.investigate(a, '../etc', { folder: 'INBOX', externalLookupConsent: false })).status).toBe(400);
  });

  it('IDOR: another user sees an empty queue and gets 404 on investigate', async () => {
    await seedImap(a);
    const list = await api.list(b);
    expect(list.status).toBe(200);
    expect(list.body).toMatchObject({ items: [], total: 0 });
    const inv = await api.investigate(b, '777:11', { folder: 'INBOX', externalLookupConsent: false });
    expect(inv.status).toBe(404);
    expect(pipelineCalls).toHaveLength(0);
  });

  it('messages list is sorted by local risk (nulls last) and the query is strict', async () => {
    const s = installFakeImap();
    s.folders.INBOX.messages = [{ uid: 1, source: eml() }, { uid: 2, source: PHISH() }, { uid: 3, source: Buffer.alloc(10), size: 99999999 }];
    await api.imapConnect(a, IMAP_BODY);
    await api.sync(a);
    const res = await api.list(a);
    expect(res.body.items.map((i) => i.externalMessageId)).toEqual(['777:2', '777:1', '777:3']);
    expect(res.body.items[2]).toMatchObject({ skippedReason: 'too_large', localRiskScore: null });
    expect((await api.list(a, { limit: 51 })).status).toBe(400);
    expect((await api.list(a, { sort: 'x' })).status).toBe(400);
  });

  it('deleting the investigation unlinks the triage row', async () => {
    await seedImap();
    const res = await api.investigate(a, '777:11', { folder: 'INBOX', externalLookupConsent: false });
    const id = res.body.investigation.id;
    const del = await request(app).delete(`/api/investigations/${id}`).set(auth(a));
    expect(del.status).toBe(204);
    const row = await TriagedMessage.findOne({ userId: a.id, externalMessageId: '777:11' }).lean();
    expect(row.linkedInvestigationId).toBeNull();
    // Investigating again runs a fresh pipeline.
    expect((await api.investigate(a, '777:11', { folder: 'INBOX', externalLookupConsent: false })).status).toBe(201);
  });
});

// ------------------------------------------------------------- delete ----

describe('DELETE /mailbox', () => {
  it('deletes the connection, triage rows and OAuth states (204), and only for the caller', async () => {
    installFakeImap().folders.INBOX.messages = [{ uid: 1, source: eml() }];
    await api.imapConnect(a, IMAP_BODY);
    await api.sync(a);
    await api.imapConnect(b, IMAP_BODY);
    await api.sync(b);
    installFakeGoogle();
    await api.authUrl(a);
    const res = await api.disconnect(a);
    expect(res.status).toBe(204);
    expect(await MailboxConnection.countDocuments({ userId: a.id })).toBe(0);
    expect(await TriagedMessage.countDocuments({ userId: a.id })).toBe(0);
    expect(await OAuthState.countDocuments({ userId: a.id })).toBe(0);
    expect(await MailboxConnection.countDocuments({ userId: b.id })).toBe(1);
    expect(await TriagedMessage.countDocuments({ userId: b.id })).toBe(1);
    expect((await api.status(a)).body.connection).toBeNull();
  });

  it('revokes the Gmail token best effort; a failed revoke still deletes locally', async () => {
    const g = installFakeGoogle({ revokeFails: true });
    await connectGmail(a);
    const res = await api.disconnect(a);
    expect(res.status).toBe(204);
    expect(g.revoked).toEqual([FAKE_REFRESH_TOKEN]);
    expect(await MailboxConnection.countDocuments()).toBe(0);
  });

  it('still deletes local data when the server keys were removed', async () => {
    installFakeImap();
    await api.imapConnect(a, IMAP_BODY);
    enableMailboxEnv({ gmail: false, encryption: false });
    app = createApp();
    expect((await api.disconnect(a)).status).toBe(204);
    expect(await MailboxConnection.countDocuments()).toBe(0);
  });
});

// ------------------------------------------------------------ secrecy ----

describe('no credential ever leaves the server', () => {
  it('no response body, header or redirect contains the refresh token or app password', async () => {
    const g = installFakeGoogle({ messages: { m1: { raw: eml() } } });
    const seen = [];
    const keep = (r) => {
      seen.push(JSON.stringify(r.body ?? {}), JSON.stringify(r.headers ?? {}), r.text ?? '');
      return r;
    };
    const url = keep(await api.authUrl(a));
    const state = new URL(url.body.url).searchParams.get('state');
    const cb = keep(await api.callback({ code: 'synthetic-code', state }));
    const pendingId = pendingIdFrom(cb.headers.location);
    keep(await api.pending(b, { pendingId: 'A'.repeat(43) }));
    keep(await api.pending(a, { pendingId }));
    keep(await api.confirm(a, { pendingId }));
    keep(await api.confirm(a, { pendingId }));
    keep(await api.discard(a, { pendingId }));
    keep(await api.status(a));
    keep(await api.sync(a));
    keep(await api.list(a));
    keep(await api.investigate(a, 'm1', { folder: 'INBOX', externalLookupConsent: false }));
    installFakeImap();
    keep(await api.imapConnect(b, IMAP_BODY));
    keep(await api.status(b));
    keep(await api.sync(b));
    const all = seen.join('\n');
    expect(all).not.toContain(FAKE_REFRESH_TOKEN);
    expect(all).not.toContain(FAKE_APP_PASSWORD);
    expect(all).not.toContain('synthetic-access-token');
    expect(all).not.toContain('encryptedCredentials');
    expect(all).not.toContain('ciphertext');
    expect(all).not.toContain('codeVerifier');
    expect(all).not.toContain('pendingIdHash');
    expect(g.revoked).toEqual([]);
  });
});
