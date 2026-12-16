import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { createHash } from 'node:crypto';
import * as gmail from '../../../src/services/mailbox/gmailConnector.js';
import { createByteBudget } from '../../../src/services/mailbox/byteBudget.js';
import * as imap from '../../../src/services/mailbox/imapConnector.js';
import {
  enableMailboxEnv, resetMailboxEnv, installFakeGoogle, installFakeImap, installFakeDns, restoreMailboxFakes,
  invalidGrantError, imapAuthError, eml, FAKE_REFRESH_TOKEN, FAKE_APP_PASSWORD, GMAIL_SCOPE, PUBLIC_IP
} from '../../helpers/mailboxFakes.js';

beforeEach(() => enableMailboxEnv());
afterEach(() => {
  restoreMailboxFakes();
  resetMailboxEnv();
});

/** Runs a streaming list call and collects what it hands to onMessage. */
async function collect(listFn, args) {
  const items = [];
  const result = await listFn({ ...args, onMessage: async (m) => { items.push(m); } });
  return { items, result };
}

const VERIFIER = 'synthetic-pkce-verifier-0123456789abcdefghijklmnop';

describe('gmailConnector (mocked googleapis)', () => {
  it('builds a consent URL with only the read-only scope, offline access, forced consent and PKCE S256', async () => {
    const g = installFakeGoogle();
    const url = new URL(await gmail.buildAuthUrl('synthetic-state', 'synthetic-challenge'));
    expect(url.origin).toBe('https://accounts.google.com');
    expect(g.authUrlOptions).toMatchObject({
      scope: [GMAIL_SCOPE], access_type: 'offline', prompt: 'consent', state: 'synthetic-state', include_granted_scopes: false,
      code_challenge_method: 'S256', code_challenge: 'synthetic-challenge'
    });
    expect(url.searchParams.get('scope')).toBe(GMAIL_SCOPE);
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    await expect(gmail.buildAuthUrl('synthetic-state')).rejects.toThrow(/PKCE/);
  });

  it('createPkcePair returns a random verifier and its S256 challenge', () => {
    const a = gmail.createPkcePair();
    const b = gmail.createPkcePair();
    expect(a.codeVerifier).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(a.codeVerifier).not.toBe(b.codeVerifier);
    expect(a.codeChallenge).toBe(createHash('sha256').update(a.codeVerifier).digest('base64url'));
  });

  it('exchangeCode sends the PKCE verifier and returns the refresh token and the profile address', async () => {
    const g = installFakeGoogle();
    await expect(gmail.exchangeCode('synthetic-code', VERIFIER)).resolves.toEqual({ refreshToken: FAKE_REFRESH_TOKEN, emailAddress: 'riley@example.com' });
    expect(g.tokenCodes).toEqual(['synthetic-code']);
    expect(g.tokenVerifiers).toEqual([VERIFIER]);
  });

  it('exchangeCode fails closed on a missing verifier, a missing refresh token, an extra scope or a Google error', async () => {
    const g0 = installFakeGoogle();
    await expect(gmail.exchangeCode('c')).rejects.toThrow('exchange_failed');
    expect(g0.tokenCodes).toEqual([]); // never sent without a verifier
    installFakeGoogle({ refreshToken: undefined });
    await expect(gmail.exchangeCode('c', VERIFIER)).rejects.toThrow('exchange_failed');
    installFakeGoogle({ scope: `${GMAIL_SCOPE} https://www.googleapis.com/auth/gmail.send` });
    await expect(gmail.exchangeCode('c', VERIFIER)).rejects.toThrow('exchange_failed');
    installFakeGoogle({ tokenError: new Error('Google said: bad code xyz') });
    await expect(gmail.exchangeCode('c', VERIFIER)).rejects.toThrow(/^exchange_failed$/);
  });

  it('lists INBOX/SPAM, checks the size with format=minimal before downloading format=raw', async () => {
    const big = Buffer.alloc(4096, 0x41);
    const g = installFakeGoogle({ messages: { m1: { raw: eml() }, m2: { raw: big, sizeEstimate: 4096 }, 'bad id!': { raw: eml() } } });
    const { items: out, result } = await collect(gmail.listGmailMessages, { refreshToken: FAKE_REFRESH_TOKEN, folder: 'SPAM', limit: 10, maxBytes: 2048 });
    expect(result).toEqual({ listed: 2, failed: 0 });
    expect(g.listCalls[0].params).toEqual({ userId: 'me', labelIds: ['SPAM'], maxResults: 10 });
    expect(g.listCalls[0].refreshToken).toBe(FAKE_REFRESH_TOKEN);
    expect(out.map((m) => m.externalMessageId).sort()).toEqual(['m1', 'm2']); // the malformed id is dropped
    const byId = Object.fromEntries(out.map((m) => [m.externalMessageId, m]));
    expect(byId.m1.raw.equals(eml())).toBe(true);
    expect(byId.m2).toMatchObject({ raw: null, skippedReason: 'too_large' });
    expect(g.getCalls.filter((c) => c.id === 'm2').map((c) => c.format)).toEqual(['minimal']); // never downloaded
  });

  it('M1: hands each message to onMessage before fetching message i+5; at most 5 raw buffers alive', async () => {
    const messages = {};
    for (let i = 0; i < 14; i += 1) messages[`m${i}`] = { raw: eml({ subject: `Synthetic ${i}` }) };
    const events = [];
    installFakeGoogle({ messages, events });
    const onMessage = async (m) => {
      await new Promise((r) => setTimeout(r, 2)); // a slow triage must not let the fetcher run ahead
      events.push(`on:${m.externalMessageId}`);
    };
    const result = await gmail.listGmailMessages({ refreshToken: 'x', folder: 'INBOX', limit: 50, maxBytes: 1 << 20, onMessage });
    expect(result).toEqual({ listed: 14, failed: 0 });
    for (let i = 0; i + 5 < 14; i += 1) {
      const handed = events.indexOf(`on:m${i}`);
      expect(handed).toBeGreaterThanOrEqual(0);
      expect(events.indexOf(`raw:m${i + 5}`)).toBeGreaterThan(handed);
    }
    // Raw buffers downloaded but not yet handed over never exceed CONCURRENCY (5).
    let alive = 0;
    let maxAlive = 0;
    for (const e of events) {
      if (e.startsWith('raw:')) alive += 1;
      if (e.startsWith('on:')) alive -= 1;
      maxAlive = Math.max(maxAlive, alive);
    }
    expect(maxAlive).toBeLessThanOrEqual(5);
  });

  it('M1: stops downloading once the per-sync byte budget is used; the rest are deferred', async () => {
    const messages = {};
    for (let i = 0; i < 5; i += 1) messages[`m${i}`] = { raw: Buffer.alloc(1000, 0x41), sizeEstimate: 1000 };
    const g = installFakeGoogle({ messages });
    const { items } = await collect(gmail.listGmailMessages, { refreshToken: 'x', folder: 'INBOX', limit: 10, maxBytes: 4096, budget: createByteBudget(2500) });
    expect(items.filter((m) => m.raw).length).toBe(2);
    const deferred = items.filter((m) => m.skippedReason === 'deferred');
    expect(deferred).toHaveLength(3);
    for (const d of deferred) expect(g.getCalls.some((c) => c.id === d.externalMessageId && c.format === 'raw')).toBe(false);
  });

  it('I1: a raw download that throws or returns no raw gives its reserved bytes back to the budget', async () => {
    // 7 × 1000 bytes, budget 2500, 5 workers: m0 and m1 reserve 2000, m2–m4 are deferred. m0's raw get
    // throws and m1's has no raw; with the refunds the budget is free again, so m5 and m6 download.
    const messages = {};
    for (let i = 0; i < 7; i += 1) messages[`m${i}`] = { raw: Buffer.alloc(1000, 0x41), sizeEstimate: 1000 };
    installFakeGoogle({
      messages,
      rawErrors: new Map([['m0', Object.assign(new Error('Backend Error'), { code: 500, response: { status: 500 } })]]),
      rawMissing: new Set(['m1'])
    });
    const budget = createByteBudget(2500);
    const items = [];
    const onMessage = async (m) => {
      await new Promise((r) => setTimeout(r, 5)); // the refunds land before any worker takes m5/m6
      items.push(m);
    };
    const result = await gmail.listGmailMessages({ refreshToken: 'x', folder: 'INBOX', limit: 10, maxBytes: 4096, budget, onMessage });
    expect(result).toEqual({ listed: 7, failed: 1 });
    const byId = Object.fromEntries(items.map((m) => [m.externalMessageId, m]));
    expect(byId.m1).toMatchObject({ raw: null, skippedReason: 'parse_failed' });
    expect(['m2', 'm3', 'm4'].map((id) => byId[id].skippedReason)).toEqual(['deferred', 'deferred', 'deferred']);
    // Without the refunds the 2000 reserved bytes would stay used and m5/m6 would be deferred too.
    expect(byId.m5.raw).toBeTruthy();
    expect(byId.m6.raw).toBeTruthy();
    expect(budget.used).toBe(2000);
  });

  it('I2: after RECONNECT_REQUIRED no worker starts another fetch', async () => {
    const messages = {};
    for (let i = 0; i < 20; i += 1) messages[`m${i}`] = { raw: eml({ subject: `Synthetic ${i}` }) };
    const g = installFakeGoogle({ messages, rawErrors: new Map([['m0', invalidGrantError()]]) });
    const handed = [];
    const onMessage = async (m) => {
      await new Promise((r) => setTimeout(r, 5));
      handed.push(m.externalMessageId);
    };
    await expect(gmail.listGmailMessages({ refreshToken: 'x', folder: 'INBOX', limit: 50, maxBytes: 1 << 20, onMessage }))
      .rejects.toMatchObject({ status: 409, code: 'RECONNECT_REQUIRED' });
    const fetchedAtThrow = new Set(g.getCalls.map((c) => c.id)).size;
    await new Promise((r) => setTimeout(r, 60)); // let the other workers finish their current item
    const fetchedLater = new Set(g.getCalls.map((c) => c.id)).size;
    expect(fetchedLater).toBe(fetchedAtThrow); // nobody took a new message after the abort
    expect(fetchedLater).toBeLessThanOrEqual(5); // only the first CONCURRENCY messages were ever touched
    expect(handed.length).toBeLessThanOrEqual(4);
  });

  it('L4: counts messages that fail to fetch; all failing → 502', async () => {
    installFakeGoogle({ messages: { m1: { raw: eml() }, m2: { raw: eml() }, m3: { raw: eml() } }, failIds: new Set(['m2']) });
    const { items, result } = await collect(gmail.listGmailMessages, { refreshToken: 'x', folder: 'INBOX', limit: 10, maxBytes: 4096 });
    expect(result).toEqual({ listed: 3, failed: 1 });
    expect(items.map((m) => m.externalMessageId).sort()).toEqual(['m1', 'm3']);
    installFakeGoogle({ messages: { m1: { raw: eml() }, m2: { raw: eml() } }, failIds: new Set(['m1', 'm2']) });
    await expect(collect(gmail.listGmailMessages, { refreshToken: 'x', folder: 'INBOX', limit: 10, maxBytes: 4096 })).rejects.toMatchObject({ status: 502, code: 'MAILBOX_UNAVAILABLE' });
  });

  it('maps invalid_grant to 409 RECONNECT_REQUIRED and other Google errors to a generic 502', async () => {
    installFakeGoogle({ listError: invalidGrantError() });
    await expect(gmail.listGmailMessages({ refreshToken: 'x', folder: 'INBOX', limit: 5, maxBytes: 1024 })).rejects.toMatchObject({ status: 409, code: 'RECONNECT_REQUIRED' });
    installFakeGoogle({ listError: new Error('backend text that must not leak') });
    const err = await gmail.listGmailMessages({ refreshToken: 'x', folder: 'INBOX', limit: 5, maxBytes: 1024 }).catch((e) => e);
    expect(err).toMatchObject({ status: 502, code: 'MAILBOX_UNAVAILABLE' });
    expect(err.message).not.toContain('must not leak');
  });

  it('revoke is best effort', async () => {
    const g = installFakeGoogle();
    await expect(gmail.revokeGmail(FAKE_REFRESH_TOKEN)).resolves.toBe(true);
    expect(g.revoked).toEqual([FAKE_REFRESH_TOKEN]);
    installFakeGoogle({ revokeFails: true });
    await expect(gmail.revokeGmail(FAKE_REFRESH_TOKEN)).resolves.toBe(false);
  });
});

describe('imapConnector (mocked imapflow)', () => {
  const creds = { host: 'imap.example.com', username: 'riley@example.com', appPassword: FAKE_APP_PASSWORD };

  it('dials the vetted IP on 993 with TLS verification, SNI for the host name and logging off', async () => {
    installFakeDns();
    const s = installFakeImap();
    await imap.testImapLogin(creds);
    const o = s.instances[0].options;
    expect(o).toMatchObject({ host: PUBLIC_IP, port: 993, secure: true, servername: 'imap.example.com', doSTARTTLS: false, logger: false, emitLogs: false, connectionTimeout: 10000, greetingTimeout: 10000 });
    expect(o.tls).toMatchObject({ rejectUnauthorized: true, servername: 'imap.example.com' });
    expect(s.instances[0].loggedOut).toBe(true);
  });

  it('never constructs a client for a blocked host', async () => {
    installFakeDns({ 'evil.example.com': ['10.0.0.8'] });
    const s = installFakeImap();
    await expect(imap.testImapLogin({ ...creds, host: 'evil.example.com' })).rejects.toMatchObject({ status: 400 });
    await expect(imap.testImapLogin({ ...creds, host: '169.254.169.254' })).rejects.toMatchObject({ status: 400 });
    expect(s.instances).toHaveLength(0);
  });

  it('reports a rejected login as ImapAuthError and other failures as a generic 502', async () => {
    installFakeDns();
    installFakeImap({ connectError: imapAuthError() });
    await expect(imap.testImapLogin(creds)).rejects.toBeInstanceOf(imap.ImapAuthError);
    installFakeImap({ connectError: new Error('* BYE server banner v1.2.3') });
    const err = await imap.testImapLogin(creds).catch((e) => e);
    expect(err).toMatchObject({ status: 502, code: 'MAILBOX_UNAVAILABLE' });
    expect(err.message).not.toContain('banner');
  });

  it('lists newest first with `${uidValidity}:${uid}` ids, read-only, skipping oversized sources', async () => {
    installFakeDns();
    const s = installFakeImap();
    s.folders.INBOX.messages = [{ uid: 5, source: eml() }, { uid: 9, source: eml({ subject: 'Newer' }) }, { uid: 7, source: Buffer.alloc(10), size: 99999 }];
    const { items: out, result } = await collect(imap.listImapMessages, { creds, folder: 'INBOX', limit: 10, maxBytes: 4096 });
    expect(result).toEqual({ listed: 3, failed: 0 });
    expect(out.map((m) => m.externalMessageId)).toEqual(['777:9', '777:7', '777:5']);
    expect(out[1]).toMatchObject({ raw: null, skippedReason: 'too_large' });
    expect(out[0].raw.equals(eml({ subject: 'Newer' }))).toBe(true);
    expect(s.sourceFetches).not.toContain(7);
    expect(s.locks[0]).toEqual({ path: 'INBOX', options: { readOnly: true } });
  });

  it('uses the \\Junk special-use folder for SPAM, or 400 FOLDER_NOT_FOUND', async () => {
    installFakeDns();
    const s = installFakeImap();
    s.folders.Junk.messages = [{ uid: 1, source: eml() }];
    const { items: out } = await collect(imap.listImapMessages, { creds, folder: 'SPAM', limit: 5, maxBytes: 4096 });
    expect(out[0].externalMessageId).toBe('778:1');
    expect(s.locks[0].path).toBe('Junk');
    installFakeImap({ boxes: [{ path: 'INBOX', specialUse: '\\Inbox' }] });
    await expect(collect(imap.listImapMessages, { creds, folder: 'SPAM', limit: 5, maxBytes: 4096 })).rejects.toMatchObject({ status: 400, code: 'FOLDER_NOT_FOUND' });
  });

  it('M1: hands message i to onMessage before fetching message i+1 (one buffer alive at a time)', async () => {
    installFakeDns();
    const s = installFakeImap();
    s.folders.INBOX.messages = [1, 2, 3, 4, 5, 6, 7].map((uid) => ({ uid, source: eml({ subject: `Synthetic ${uid}` }) }));
    const fetchedAtHandOff = [];
    await imap.listImapMessages({
      creds, folder: 'INBOX', limit: 10, maxBytes: 4096,
      onMessage: async () => { fetchedAtHandOff.push(s.sourceFetches.length); await new Promise((r) => setTimeout(r, 1)); }
    });
    expect(fetchedAtHandOff).toEqual([1, 2, 3, 4, 5, 6, 7]);
  });

  it('M1: messages past the per-sync byte budget are deferred without downloading them', async () => {
    installFakeDns();
    const s = installFakeImap();
    s.folders.INBOX.messages = [1, 2, 3, 4].map((uid) => ({ uid, source: Buffer.alloc(1000, 0x41) }));
    const { items } = await collect(imap.listImapMessages, { creds, folder: 'INBOX', limit: 10, maxBytes: 4096, budget: createByteBudget(2500) });
    expect(items.map((m) => m.skippedReason)).toEqual([null, null, 'deferred', 'deferred']);
    expect(s.sourceFetches).toEqual([4, 3]);
  });

  it('M2: asks for at most maxBytes + 1 bytes, so a server lying about RFC822.SIZE gets too_large', async () => {
    installFakeDns();
    const s = installFakeImap();
    // claims 100 bytes, actually sends 50 000
    s.folders.INBOX.messages = [{ uid: 1, source: Buffer.alloc(50_000, 0x41), size: 100 }, { uid: 2, source: eml() }];
    const { items } = await collect(imap.listImapMessages, { creds, folder: 'INBOX', limit: 10, maxBytes: 4096 });
    expect(s.sourceQueries).toEqual([{ maxLength: 4097 }, { maxLength: 4097 }]);
    const liar = items.find((m) => m.externalMessageId === '777:1');
    expect(liar).toMatchObject({ raw: null, skippedReason: 'too_large' });
    expect(items.find((m) => m.externalMessageId === '777:2').raw.equals(eml())).toBe(true);
  });

  it('fetchImapRaw returns null when UIDVALIDITY changed and 413 when oversized (declared or real)', async () => {
    installFakeDns();
    const s = installFakeImap();
    s.folders.INBOX.messages = [{ uid: 3, source: eml() }, { uid: 4, source: Buffer.alloc(10), size: 99999 }, { uid: 5, source: Buffer.alloc(50_000, 0x41), size: 100 }];
    expect((await imap.fetchImapRaw({ creds, folder: 'INBOX', externalMessageId: '777:3', maxBytes: 4096 })).equals(eml())).toBe(true);
    await expect(imap.fetchImapRaw({ creds, folder: 'INBOX', externalMessageId: '111:3', maxBytes: 4096 })).resolves.toBeNull();
    await expect(imap.fetchImapRaw({ creds, folder: 'INBOX', externalMessageId: '777:4', maxBytes: 4096 })).rejects.toMatchObject({ status: 413 });
    await expect(imap.fetchImapRaw({ creds, folder: 'INBOX', externalMessageId: '777:5', maxBytes: 4096 })).rejects.toMatchObject({ status: 413 });
    expect(s.sourceQueries.every((q) => q.maxLength === 4097)).toBe(true);
  });
});
