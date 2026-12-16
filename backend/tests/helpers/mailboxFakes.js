// Fakes for the Phase 7 mailbox tests. Nothing here talks to Google, an IMAP server or DNS.
// Every address, token and message below is synthetic.
import { vi } from 'vitest';
import { resetEnvCache } from '../../src/config/env.js';
import { setGoogleLibForTests } from '../../src/services/mailbox/gmailConnector.js';
import { setImapFlowForTests } from '../../src/services/mailbox/imapConnector.js';
import { setLookupForTests } from '../../src/services/mailbox/hostGuard.js';

export const TEST_KEY = '0123456789abcdef'.repeat(4); // synthetic 64-hex test key
export const FAKE_REFRESH_TOKEN = 'synthetic-refresh-token-DO-NOT-LEAK-7f3a';
export const FAKE_APP_PASSWORD = 'synthetic-app-password-DO-NOT-LEAK-91c2';
export const GMAIL_SCOPE = 'https://www.googleapis.com/auth/gmail.readonly';
export const PUBLIC_IP = '93.184.216.34';

/** Turns on the mailbox features with synthetic values. */
export function enableMailboxEnv({ gmail = true, encryption = true } = {}) {
  if (encryption) vi.stubEnv('MAILBOX_ENCRYPTION_KEY', TEST_KEY);
  else vi.stubEnv('MAILBOX_ENCRYPTION_KEY', '');
  vi.stubEnv('GOOGLE_CLIENT_ID', gmail ? 'synthetic-client-id.apps.example' : '');
  vi.stubEnv('GOOGLE_CLIENT_SECRET', gmail ? 'synthetic-client-secret' : '');
  vi.stubEnv('GOOGLE_REDIRECT_URI', gmail ? 'http://localhost:5000/api/mailbox/gmail/callback' : '');
  vi.stubEnv('FRONTEND_URL', 'http://localhost:5173');
  resetEnvCache();
}

export function resetMailboxEnv() {
  vi.unstubAllEnvs();
  resetEnvCache();
}

export const eml = ({ from = '"Sam Example" <sam@example.org>', subject = 'Quarterly invoice', body = 'See https://docs.example.org/notes for details.', extraHeaders = [] } = {}) =>
  Buffer.from(
    [
      `From: ${from}`,
      'To: riley@example.net',
      `Subject: ${subject}`,
      'Date: Mon, 1 Jun 2026 09:00:00 +0000',
      'Message-ID: <synthetic-1@example.org>',
      ...extraHeaders,
      '',
      body,
      ''
    ].join('\r\n')
  );

export const PHISH = () =>
  eml({
    from: '"PayPal Security" <alerts@paypa1-secure.example.com>',
    subject: 'URGENT: your account will be suspended',
    body: 'Your account will be suspended within 24 hours. Verify your password immediately at http://198.51.100.7/login to avoid closure.',
    extraHeaders: ['Reply-To: collect@another-domain.example.net']
  });

// ------------------------------------------------------------------ Gmail --

export const invalidGrantError = () => Object.assign(new Error('invalid_grant'), { response: { status: 400, data: { error: 'invalid_grant' } } });

/**
 * Installs a fake `{ OAuth2, gmail }`. `state.messages` maps a Gmail id to
 * `{ raw: Buffer, sizeEstimate?, internalDate? }`. Returns the mutable state for assertions.
 */
export function installFakeGoogle(overrides = {}) {
  const state = {
    refreshToken: FAKE_REFRESH_TOKEN,
    scope: GMAIL_SCOPE,
    emailAddress: 'riley@example.com',
    messages: {},
    clients: [],
    authUrlOptions: null,
    tokenCodes: [],
    tokenVerifiers: [],
    listCalls: [],
    getCalls: [],
    revoked: [],
    tokenError: null,
    listError: null,
    getError: null,
    failIds: new Set(), // ids whose `get` fails with a transient 500
    rawErrors: new Map(), // id → error thrown only by the format=raw get (after the size check passed)
    rawMissing: new Set(), // ids whose format=raw get returns no `raw` string
    revokeFails: false,
    ...overrides
  };
  class FakeOAuth2 {
    constructor(clientId, clientSecret, redirectUri) {
      this.clientId = clientId;
      this.redirectUri = redirectUri;
      this.hasSecret = Boolean(clientSecret);
      state.clients.push(this);
    }
    generateAuthUrl(options) {
      state.authUrlOptions = options;
      const u = new URL('https://accounts.google.com/o/oauth2/v2/auth');
      u.searchParams.set('client_id', this.clientId);
      u.searchParams.set('redirect_uri', this.redirectUri);
      u.searchParams.set('response_type', 'code');
      u.searchParams.set('scope', options.scope.join(' '));
      u.searchParams.set('access_type', options.access_type);
      u.searchParams.set('prompt', options.prompt);
      u.searchParams.set('state', options.state);
      if (options.code_challenge_method) u.searchParams.set('code_challenge_method', options.code_challenge_method);
      if (options.code_challenge) u.searchParams.set('code_challenge', options.code_challenge);
      return u.toString();
    }
    async getToken(arg) {
      const { code, codeVerifier } = typeof arg === 'string' ? { code: arg } : arg ?? {};
      state.tokenCodes.push(code);
      state.tokenVerifiers.push(codeVerifier);
      if (state.tokenError) throw state.tokenError;
      return { tokens: { access_token: 'synthetic-access-token', refresh_token: state.refreshToken, scope: state.scope, token_type: 'Bearer' } };
    }
    setCredentials(tokens) {
      this.credentials = tokens;
    }
    async revokeToken(token) {
      state.revoked.push(token);
      if (state.revokeFails) throw new Error('revoke failed');
      return { data: {} };
    }
  }
  const gmail = ({ auth }) => ({
    users: {
      getProfile: async () => ({ data: { emailAddress: state.emailAddress } }),
      messages: {
        list: async (params) => {
          state.listCalls.push({ params, refreshToken: auth.credentials?.refresh_token });
          if (state.listError) throw state.listError;
          return { data: { messages: Object.keys(state.messages).map((id) => ({ id, threadId: id })) } };
        },
        get: async ({ id, format }) => {
          state.getCalls.push({ id, format });
          state.events?.push(`${format}:${id}`); // shared ordering log for the M1 test
          if (state.getError) throw state.getError;
          if (state.failIds.has(id)) throw Object.assign(new Error('Backend Error'), { code: 500, response: { status: 500 } });
          const m = state.messages[id];
          if (!m) throw Object.assign(new Error('Not Found'), { code: 404, response: { status: 404 } });
          const base = { id, internalDate: String(m.internalDate ?? Date.UTC(2026, 5, 1, 9)), sizeEstimate: m.sizeEstimate ?? m.raw.length };
          if (format === 'raw' && state.rawErrors.has(id)) throw state.rawErrors.get(id);
          if (format === 'raw' && state.rawMissing.has(id)) return { data: base };
          return { data: format === 'raw' ? { ...base, raw: m.raw.toString('base64url') } : base };
        }
      }
    }
  });
  setGoogleLibForTests({ OAuth2: FakeOAuth2, gmail });
  return state;
}

// ------------------------------------------------------------------- IMAP --

export const imapAuthError = () => Object.assign(new Error('Command failed'), { authenticationFailed: true, serverResponseCode: 'AUTHENTICATIONFAILED' });

/**
 * Installs a fake ImapFlow class. `state.folders` maps a path to `{ uidValidity, messages: [{ uid, source, size? }] }`.
 */
export function installFakeImap(overrides = {}) {
  const state = {
    instances: [],
    locks: [],
    boxes: [{ path: 'INBOX', specialUse: '\\Inbox' }, { path: 'Junk', specialUse: '\\Junk' }],
    folders: { INBOX: { uidValidity: 777, messages: [] }, Junk: { uidValidity: 778, messages: [] } },
    connectError: null,
    sourceFetches: [],
    sourceQueries: [], // the `source` part of every fetchOne query (records maxLength, review M2)
    ...overrides
  };
  class FakeImapFlow {
    constructor(options) {
      this.options = options;
      this.mailbox = null;
      this.loggedOut = false;
      state.instances.push(this);
    }
    on() {}
    async connect() {
      if (state.connectError) throw state.connectError;
    }
    async logout() {
      this.loggedOut = true;
    }
    close() {}
    async list() {
      return state.boxes;
    }
    async getMailboxLock(path, options) {
      state.locks.push({ path, options });
      const f = state.folders[path] ?? { uidValidity: 1, messages: [] };
      this.current = f;
      this.mailbox = { path, exists: f.messages.length, uidValidity: BigInt(f.uidValidity) };
      return { release() {} };
    }
    async *fetch(_range, _query) {
      for (const m of this.current.messages) yield { uid: m.uid, size: m.size ?? m.source.length, internalDate: new Date(Date.UTC(2026, 5, 1, 9, m.uid)) };
    }
    async fetchOne(uid, query) {
      const m = this.current.messages.find((x) => String(x.uid) === String(uid));
      if (!m) return false;
      if (query.source) {
        state.sourceFetches.push(m.uid);
        state.sourceQueries.push(query.source);
        // Like a real server: BODY.PEEK[]<0.n> returns at most n bytes.
        const max = typeof query.source === 'object' ? Number(query.source.maxLength) : NaN;
        return { uid: m.uid, source: Number.isFinite(max) ? m.source.subarray(0, max) : m.source };
      }
      return { uid: m.uid, size: m.size ?? m.source.length };
    }
  }
  setImapFlowForTests(FakeImapFlow);
  return state;
}

/** DNS stub: a name → list of addresses. Unknown names fail to resolve. */
export function installFakeDns(map = { 'imap.example.com': [PUBLIC_IP] }) {
  const calls = [];
  setLookupForTests(async (host) => {
    calls.push(host);
    const list = map[host];
    if (!list) throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
    return list.map((address) => ({ address, family: address.includes(':') ? 6 : 4 }));
  });
  return calls;
}

export function restoreMailboxFakes() {
  setGoogleLibForTests(null);
  setImapFlowForTests(null);
  setLookupForTests(null);
}
