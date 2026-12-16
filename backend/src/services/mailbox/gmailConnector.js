// Gmail connector (Module L): OAuth 2.0 with the read-only scope only. Only the refresh token is kept
// (encrypted by the controller). Loads the Gmail-only part of googleapis: the full package takes
// about a minute to import, too slow for a serverless cold start.
import { createHash, randomBytes } from 'node:crypto';
import { getEnv } from '../../config/env.js';
import { HttpError } from '../../utils/httpError.js';

export const GMAIL_SCOPE = 'https://www.googleapis.com/auth/gmail.readonly';
const CONCURRENCY = 5;
const LABELS = { INBOX: 'INBOX', SPAM: 'SPAM' };

let libImpl = null;
/** Test hook: inject `{ OAuth2, gmail }` fakes (tests never call Google). Pass null to restore. */
export function setGoogleLibForTests(lib) {
  libImpl = lib;
}
async function lib() {
  if (!libImpl) {
    const m = await import('googleapis/build/src/apis/gmail/index.js');
    libImpl = { OAuth2: m.auth.OAuth2, gmail: m.gmail };
  }
  return libImpl;
}

async function oauthClient() {
  const env = getEnv();
  const { OAuth2 } = await lib();
  return new OAuth2(env.GOOGLE_CLIENT_ID, env.GOOGLE_CLIENT_SECRET, env.GOOGLE_REDIRECT_URI);
}

async function gmailFor(refreshToken) {
  const auth = await oauthClient();
  auth.setCredentials({ refresh_token: refreshToken });
  const { gmail } = await lib();
  return gmail({ version: 'v1', auth });
}

/** True for Google's "refresh token revoked/expired" answer (Testing-mode tokens expire after 7 days, R2). */
export function isInvalidGrant(err) {
  const data = err?.response?.data;
  return data?.error === 'invalid_grant' || err?.code === 'invalid_grant' || /invalid_grant/.test(String(err?.message ?? ''));
}

export const reconnectRequired = () => new HttpError(409, 'RECONNECT_REQUIRED', 'Gmail access expired or was revoked. Reconnect the mailbox.');
const unavailable = () => new HttpError(502, 'MAILBOX_UNAVAILABLE', 'Could not reach Gmail');

/** Wraps Google calls: invalid_grant → typed 409, anything else → generic 502 (no Google text leaks). */
async function google(work) {
  try {
    return await work();
  } catch (err) {
    if (err instanceof HttpError) throw err;
    if (isInvalidGrant(err)) throw reconnectRequired();
    if (err?.response?.status === 404 || err?.code === 404 || err?.status === 404) throw new HttpError(404, 'NOT_FOUND', 'The message is no longer in the mailbox');
    throw unavailable();
  }
}

/** PKCE pair (RFC 7636): 32 random bytes as the verifier, S256 challenge. */
export function createPkcePair() {
  const codeVerifier = randomBytes(32).toString('base64url');
  const codeChallenge = createHash('sha256').update(codeVerifier).digest('base64url');
  return { codeVerifier, codeChallenge };
}

/** Consent URL: read-only scope, offline access, forced consent so a refresh token is always issued; PKCE S256. */
export async function buildAuthUrl(state, codeChallenge) {
  if (!codeChallenge) throw new Error('PKCE code challenge required');
  const client = await oauthClient();
  return client.generateAuthUrl({
    access_type: 'offline',
    prompt: 'consent',
    scope: [GMAIL_SCOPE],
    include_granted_scopes: false,
    state,
    code_challenge_method: 'S256',
    code_challenge: codeChallenge
  });
}

/**
 * Exchanges the callback code with the PKCE verifier. Returns `{ refreshToken, emailAddress }`.
 * Throws a plain Error('exchange_failed') on any failure (no Google detail is passed on).
 */
export async function exchangeCode(code, codeVerifier) {
  try {
    if (!codeVerifier) throw new Error('no verifier');
    const client = await oauthClient();
    const { tokens } = await client.getToken({ code, codeVerifier });
    if (!tokens?.refresh_token) throw new Error('no refresh token');
    const granted = String(tokens.scope ?? GMAIL_SCOPE).split(/\s+/);
    if (granted.some((s) => s && s !== GMAIL_SCOPE)) throw new Error('unexpected scope');
    client.setCredentials(tokens);
    const { gmail } = await lib();
    const profile = await gmail({ version: 'v1', auth: client }).users.getProfile({ userId: 'me' });
    const emailAddress = String(profile?.data?.emailAddress ?? '').slice(0, 320) || null;
    return { refreshToken: tokens.refresh_token, emailAddress };
  } catch {
    throw new Error('exchange_failed');
  }
}

/**
 * Runs fn over items with `size` workers. Each worker finishes one item (fetch + hand-off) before taking
 * the next. When any call throws, the shared `aborted` flag stops every worker before its next item, so no
 * Gmail call continues after the sync has already answered (review I2).
 */
async function pool(items, size, fn) {
  let next = 0;
  let aborted = false;
  const worker = async () => {
    while (!aborted && next < items.length) {
      const i = next++;
      try {
        await fn(items[i], i);
      } catch (err) {
        aborted = true;
        throw err;
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, worker));
}

/**
 * Newest `limit` messages in INBOX or SPAM. Size is checked with format=minimal before the raw download.
 * Each message is handed to `onMessage({ externalMessageId, receivedAt, raw, skippedReason })` as soon as
 * it is fetched, and the worker waits for it before fetching another one, so at most CONCURRENCY raw
 * buffers are alive at a time (security review M1). Messages past the byte budget are 'deferred'.
 * A message that fails to fetch is counted in `failed` and logged by the caller (review L4); when
 * every message fails, the sync fails with 502.
 * @returns {Promise<{ listed: number, failed: number }>}
 */
export async function listGmailMessages({ refreshToken, folder, limit, maxBytes, budget, onMessage }) {
  const gmail = await gmailFor(refreshToken);
  const list = await google(() => gmail.users.messages.list({ userId: 'me', labelIds: [LABELS[folder]], maxResults: limit }));
  const ids = (list?.data?.messages ?? []).map((m) => m?.id).filter((id) => typeof id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(id)).slice(0, limit);
  let failed = 0;
  await pool(ids, CONCURRENCY, async (id) => {
    let item;
    try {
      item = await fetchOne(gmail, id, maxBytes, budget);
    } catch (err) {
      if (err?.code === 'RECONNECT_REQUIRED') throw err;
      failed += 1; // deleted between list and get, or a transient error: this one message is skipped
      return;
    }
    await onMessage(item);
  });
  if (ids.length && failed === ids.length) throw unavailable();
  return { listed: ids.length, failed };
}

async function fetchOne(gmail, id, maxBytes, budget) {
  const meta = await google(() => gmail.users.messages.get({ userId: 'me', id, format: 'minimal' }));
  const receivedAt = meta?.data?.internalDate ? new Date(Number(meta.data.internalDate)) : null;
  const base = { externalMessageId: id, receivedAt };
  // Same clamp as budget.take(), so every refund/adjust below matches exactly what was reserved.
  const estimate = Math.max(0, Number(meta?.data?.sizeEstimate ?? 0) || 0);
  if (estimate > maxBytes) return { ...base, raw: null, skippedReason: 'too_large' };
  if (budget && !budget.take(estimate)) return { ...base, raw: null, skippedReason: 'deferred' };
  let full;
  try {
    full = await google(() => gmail.users.messages.get({ userId: 'me', id, format: 'raw' }));
  } catch (err) {
    budget?.adjust(-estimate); // nothing was downloaded: give the reserved bytes back (review I1)
    throw err;
  }
  if (typeof full?.data?.raw !== 'string') {
    budget?.adjust(-estimate);
    return { ...base, raw: null, skippedReason: 'parse_failed' };
  }
  const raw = Buffer.from(full.data.raw, 'base64url');
  budget?.adjust(raw.length - estimate);
  if (raw.length > maxBytes) return { ...base, raw: null, skippedReason: 'too_large' };
  return { ...base, raw, skippedReason: null };
}

/** Re-fetches one message for Deep Investigate. */
export async function fetchGmailRaw({ refreshToken, externalMessageId, maxBytes }) {
  const gmail = await gmailFor(refreshToken);
  const meta = await google(() => gmail.users.messages.get({ userId: 'me', id: externalMessageId, format: 'minimal' }));
  if (Number(meta?.data?.sizeEstimate ?? 0) > maxBytes) throw new HttpError(413, 'PAYLOAD_TOO_LARGE', 'This message is larger than the allowed size');
  const full = await google(() => gmail.users.messages.get({ userId: 'me', id: externalMessageId, format: 'raw' }));
  return typeof full?.data?.raw === 'string' ? Buffer.from(full.data.raw, 'base64url') : null;
}

/** Best effort: a failed revoke never blocks the local delete. */
export async function revokeGmail(refreshToken) {
  try {
    const client = await oauthClient();
    await client.revokeToken(refreshToken);
    return true;
  } catch {
    return false;
  }
}
