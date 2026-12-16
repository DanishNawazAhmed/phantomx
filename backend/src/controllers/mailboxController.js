// Mailbox (Module L): Gmail OAuth (read-only) and IMAP connections, Stage-1 local triage sync,
// Stage-2 Deep Investigate. docs/phase7/interfaces.md §2, threat model T06/T12/T16/T20/T25.
// Never log or return credentials, tokens, `code`, `state`, app passwords or message content.
import { createHash, randomBytes } from 'node:crypto';
import mongoose from 'mongoose';
import { getEnv } from '../config/env.js';
import { MailboxConnection } from '../models/MailboxConnection.js';
import { TriagedMessage, triagedDto } from '../models/TriagedMessage.js';
import { OAuthState, OAUTH_STATE_TTL_MS } from '../models/OAuthState.js';
import { PendingGmailGrant, PENDING_GRANT_TTL_MS } from '../models/PendingGmailGrant.js';
import { createByteBudget, SYNC_BYTE_BUDGET } from '../services/mailbox/byteBudget.js';
import { User } from '../models/User.js';
import { encryptCredentials, decryptCredentials, MailboxCryptoError } from '../services/mailbox/crypto.js';
import * as gmail from '../services/mailbox/gmailConnector.js';
import * as imap from '../services/mailbox/imapConnector.js';
import { triageRaw, skippedFields, GMAIL_AUTHSERV_IDS } from '../services/mailbox/triage.js';
import { gmailCallbackQuerySchema } from '../validators/mailbox.js';
import { runAndPersistInvestigation, loadInvestigationDto } from './investigationsController.js';
import { HttpError, notFound } from '../utils/httpError.js';
import { logger } from '../utils/logger.js';

const unconfigured = () => new HttpError(503, 'UNCONFIGURED', 'Mailbox integration is not configured on the server');
const reconnectRequired = () => new HttpError(409, 'RECONNECT_REQUIRED', 'Reconnect the mailbox to continue');
const notConnected = () => notFound('No mailbox is connected');
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
const reqId = (req) => String(req.get?.('x-request-id') ?? req.get?.('x-vercel-id') ?? '').slice(0, 128) || undefined;
const logMeta = (req, extra = {}) => ({ userId: req.user?.id, requestId: reqId(req), ...extra });

/** Guards: Gmail needs Google keys + encryption key; everything else needs the encryption key. */
export const requireFeature = (feature) => (_req, _res, next) => {
  let on = false;
  try { on = Boolean(getEnv().features[feature]); } catch { on = false; }
  next(on ? undefined : unconfigured());
};

const connectionDto = (c) => (c ? { provider: c.provider, emailAddress: c.emailAddress ?? null, status: c.status, lastSyncedAt: c.lastSyncedAt ?? null } : null);

/** GET /mailbox/status: always 200, even when nothing is configured. */
export async function status(req, res) {
  let features = {};
  try { ({ features } = getEnv()); } catch { features = {}; }
  const conn = await MailboxConnection.findOne({ userId: req.user.id }).lean();
  res.json({ configured: { gmail: Boolean(features.gmailOAuth), imap: Boolean(features.mailboxEncryption) }, connection: connectionDto(conn) });
}

const normHost = (h) => String(h ?? '').trim().toLowerCase().replace(/\.+$/, '');
const sameText = (a, b) => (a ?? '').toLowerCase() === (b ?? '').toLowerCase();

/**
 * Same mailbox = same provider and, for Gmail, the same address; for IMAP, the same normalised host
 * AND the same username (security review L2). Unreadable old credentials count as different.
 */
function isSameMailbox(existing, { provider, emailAddress, imapSettings, secret }, userId) {
  if (existing.provider !== provider) return false;
  if (provider === 'gmail') return Boolean(emailAddress) && sameText(existing.emailAddress, emailAddress);
  if (normHost(existing.imap?.host) !== normHost(imapSettings?.host)) return false;
  try {
    const old = decryptCredentials(existing.encryptedCredentials, { userId, connectionId: existing._id });
    return typeof old?.username === 'string' && old.username.trim() === String(secret?.username ?? '').trim();
  } catch {
    return false;
  }
}

/**
 * Creates or replaces the user's single connection. A reconnect keeps the same document (_id), so
 * the AAD `${userId}:${connectionId}` stays consistent; a fresh IV is used every time. Triage rows
 * from a different mailbox are removed. Two first-connects racing on the unique userId index: the
 * loser retries once and becomes a reconnect (security review L3).
 */
async function upsertConnection(userId, input, attempt = 0) {
  const { provider, emailAddress, imapSettings, secret } = input;
  const existing = await MailboxConnection.findOne({ userId }).select('+encryptedCredentials');
  const doc = existing ?? new MailboxConnection({ userId, provider });
  const sameMailbox = Boolean(existing) && isSameMailbox(existing, input, userId);
  doc.set({
    provider,
    emailAddress,
    imap: imapSettings,
    status: 'connected',
    lastError: null,
    encryptedCredentials: encryptCredentials(secret, { userId, connectionId: doc._id })
  });
  if (existing && !sameMailbox) doc.set({ lastSyncedAt: null });
  try {
    await doc.save();
  } catch (err) {
    if (err?.code === 11000 && !existing && attempt === 0) return upsertConnection(userId, input, 1);
    throw err;
  }
  if (existing && !sameMailbox) await TriagedMessage.deleteMany({ userId });
  return doc;
}

// ---------------------------------------------------------------- Gmail --

/** GET /mailbox/gmail/auth-url (PKCE S256: the verifier stays in the OAuthState row). */
export async function gmailAuthUrl(req, res) {
  const state = randomBytes(32).toString('base64url');
  const { codeVerifier, codeChallenge } = gmail.createPkcePair();
  await OAuthState.create({ userId: req.user.id, stateHash: sha256(state), codeVerifier, expiresAt: new Date(Date.now() + OAUTH_STATE_TTL_MS) });
  const url = await gmail.buildAuthUrl(state, codeChallenge);
  res.set('Cache-Control', 'no-store').json({ url });
}

const pendingAad = (row) => ({ userId: `pending:${String(row.userId)}`, connectionId: row._id });

/**
 * Revokes a stray (never saved) refresh token. Google's revoke likely drops the app's whole grant for
 * that Google account, which would also kill a working connection to the same address, so the token is
 * only deleted locally while any saved Gmail connection uses that address (review N1). Never throws.
 */
async function revokeUnlessConnected(refreshToken, emailAddress) {
  try {
    if (await MailboxConnection.exists({ provider: 'gmail', emailAddress: emailAddress ?? null })) return false;
    return await gmail.revokeGmail(refreshToken);
  } catch {
    return false;
  }
}

/**
 * Best effort: revoke the refresh token held by a pending grant. Never throws. `keepIfConnected`
 * (default) applies the N1 skip; DELETE /mailbox passes false and always revokes.
 */
async function revokePendingGrant(row, { keepIfConnected = true } = {}) {
  try {
    const secret = decryptCredentials(row.encryptedCredentials, pendingAad(row));
    if (!secret?.refreshToken) return false;
    return keepIfConnected
      ? await revokeUnlessConnected(secret.refreshToken, row.emailAddress)
      : await gmail.revokeGmail(secret.refreshToken);
  } catch { /* unreadable: nothing to revoke */ }
  return false;
}

/**
 * GET /mailbox/gmail/callback (no Bearer: the user is found through the single-use state).
 * It never connects the mailbox (security review H1, interfaces.md §2b): the grant is parked as an
 * encrypted PendingGmailGrant and the signed-in user must confirm it. The pendingId travels in the
 * URL fragment, so it never reaches server logs or a Referer.
 */
export async function gmailCallback(req, res) {
  const front = getEnv().FRONTEND_URL.replace(/\/+$/, '');
  const noStore = () => res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
  const fail = (code) => {
    noStore();
    res.redirect(302, `${front}/mailbox?${new URLSearchParams({ error: code }).toString()}`);
  };

  if (!getEnv().features.gmailOAuth) return fail('unconfigured');
  const parsed = gmailCallbackQuerySchema.safeParse(req.query ?? {});
  const { code, state, error } = parsed.success ? parsed.data : {};
  if (!state) return fail('invalid_state');

  let row;
  let result;
  try {
    // Atomic and single use: a second request with the same state finds nothing.
    row = await OAuthState.findOneAndDelete({ stateHash: sha256(state), expiresAt: mongoose.trusted({ $gt: new Date() }) }).select('+codeVerifier').lean();
    if (!row) return fail('invalid_state');

    if (error) {
      logger.info('gmail consent not granted', { userId: String(row.userId) });
      return fail(error === 'access_denied' ? 'access_denied' : 'exchange_failed');
    }
    if (!code) return fail('exchange_failed');

    try {
      result = await gmail.exchangeCode(code, row.codeVerifier);
    } catch {
      logger.warn('gmail code exchange failed', { userId: String(row.userId) });
      return fail('exchange_failed');
    }
    if (!(await User.exists({ _id: row.userId }))) {
      await gmail.revokeGmail(result.refreshToken);
      return fail('invalid_state');
    }

    const pendingId = randomBytes(32).toString('base64url');
    const grant = new PendingGmailGrant({
      userId: row.userId,
      pendingIdHash: sha256(pendingId),
      emailAddress: result.emailAddress,
      expiresAt: new Date(Date.now() + PENDING_GRANT_TTL_MS)
    });
    grant.encryptedCredentials = encryptCredentials({ refreshToken: result.refreshToken }, pendingAad(grant));
    await grant.save();
    logger.info('gmail grant pending confirmation', { userId: String(row.userId), requestId: reqId(req) });
    noStore();
    return res.redirect(302, `${front}/mailbox#pending=${pendingId}`);
  } catch (err) {
    logger.error('gmail callback failed', { userId: row ? String(row.userId) : undefined, requestId: reqId(req), errorName: err?.name });
    if (result?.refreshToken) await revokeUnlessConnected(result.refreshToken, result.emailAddress);
    return fail('exchange_failed');
  }
}

const pendingNotFound = () => notFound('This Gmail sign-in is not valid for your account or has expired');

/**
 * Checks a pending grant that was just read (or atomically removed). Anything that is not the
 * caller's own live grant → 404 with no hint that it exists; a grant presented by another user, or
 * an expired one, is deleted and its token revoked.
 */
async function ownGrantOr404(req, row, { alreadyDeleted }) {
  if (!row) throw pendingNotFound();
  const mine = String(row.userId) === String(req.user.id);
  const live = row.expiresAt instanceof Date ? row.expiresAt.getTime() > Date.now() : false;
  if (mine && live) return row;
  if (!alreadyDeleted) await PendingGmailGrant.deleteOne({ _id: row._id });
  await revokePendingGrant(row);
  if (!mine) logger.warn('gmail pending grant presented by another user', logMeta(req));
  throw pendingNotFound();
}

/** POST /mailbox/gmail/pending: preview, `{ emailAddress, expiresAt }`. */
export async function gmailPendingPreview(req, res) {
  const row = await PendingGmailGrant.findOne({ pendingIdHash: sha256(req.valid.body.pendingId) }).select('+encryptedCredentials');
  await ownGrantOr404(req, row, { alreadyDeleted: false });
  res.set('Cache-Control', 'no-store').json({ emailAddress: row.emailAddress ?? null, expiresAt: row.expiresAt });
}

/** POST /mailbox/gmail/confirm: single use (find-and-delete), then the normal connect/reconnect. */
export async function gmailPendingConfirm(req, res) {
  const row = await PendingGmailGrant.findOneAndDelete({ pendingIdHash: sha256(req.valid.body.pendingId) }).select('+encryptedCredentials');
  await ownGrantOr404(req, row, { alreadyDeleted: true });
  // The row is already gone, so a failure here must not strand a live token: revoke it (with the N1
  // skip) and answer with a generic 502 that carries no detail (review N2).
  let doc;
  try {
    const secret = decryptCredentials(row.encryptedCredentials, pendingAad(row));
    if (!secret?.refreshToken) throw new Error('pending grant has no token');
    doc = await upsertConnection(req.user.id, { provider: 'gmail', emailAddress: row.emailAddress, imapSettings: undefined, secret: { refreshToken: secret.refreshToken } });
  } catch (err) {
    logger.error('gmail confirm failed', logMeta(req, { errorName: err?.name }));
    await revokePendingGrant(row);
    throw new HttpError(502, 'MAILBOX_UNAVAILABLE', 'Could not connect the mailbox, please sign in with Google again');
  }
  logger.info('mailbox connected', logMeta(req, { provider: 'gmail' }));
  res.set('Cache-Control', 'no-store').json({ connection: connectionDto(doc) });
}

/** POST /mailbox/gmail/discard: deletes the caller's pending grant and revokes it. Always 204. */
export async function gmailPendingDiscard(req, res) {
  const row = await PendingGmailGrant.findOneAndDelete({ pendingIdHash: sha256(req.valid.body.pendingId), userId: req.user.id }).select('+encryptedCredentials');
  if (row) await revokePendingGrant(row);
  res.status(204).end();
}

// ----------------------------------------------------------------- IMAP --

/** POST /mailbox/imap/connect: test login first, then save encrypted { username, appPassword }. */
export async function imapConnect(req, res) {
  const { host, username, appPassword } = req.valid.body;
  try {
    await imap.testImapLogin({ host, username, appPassword });
  } catch (err) {
    logger.warn('imap connect failed', logMeta(req, { reason: err instanceof imap.ImapAuthError ? 'auth' : err?.code ?? 'error' }));
    if (err instanceof imap.ImapAuthError) throw new HttpError(400, 'IMAP_LOGIN_FAILED', imap.LOGIN_FAILED);
    throw err; // hostGuard 400 or generic 502, both without server text
  }
  const normalisedHost = host.trim().toLowerCase().replace(/\.$/, '');
  const doc = await upsertConnection(req.user.id, {
    provider: 'imap',
    emailAddress: username.includes('@') ? username : null,
    imapSettings: { host: normalisedHost, port: imap.IMAP_PORT },
    secret: { username, appPassword }
  });
  logger.info('mailbox connected', logMeta(req, { provider: 'imap' }));
  res.json({ connection: connectionDto(doc) });
}

// ------------------------------------------------------- shared helpers --

/** Loads the connection with credentials and decrypts them. Decrypt failure → status `error` + 409. */
async function openConnection(req) {
  const conn = await MailboxConnection.findOne({ userId: req.user.id }).select('+encryptedCredentials');
  if (!conn) throw notConnected();
  if (conn.provider === 'gmail' && !getEnv().features.gmailOAuth) throw unconfigured();
  if (conn.status === 'reconnect_required') throw reconnectRequired();
  try {
    const secret = decryptCredentials(conn.encryptedCredentials, { userId: req.user.id, connectionId: conn._id });
    return { conn, secret };
  } catch (err) {
    if (!(err instanceof MailboxCryptoError)) throw err;
    await MailboxConnection.updateOne({ _id: conn._id }, { $set: { status: 'error', lastError: 'credentials_unreadable' } });
    logger.error('mailbox credentials unreadable', logMeta(req, { reason: err.reason }));
    throw reconnectRequired();
  }
}

/** Maps connector failures: expired grant / rejected login → reconnect_required + 409. */
async function withConnector(req, conn, work) {
  try {
    return await work();
  } catch (err) {
    const authLost = err?.code === 'RECONNECT_REQUIRED' || err instanceof imap.ImapAuthError;
    if (authLost) {
      await MailboxConnection.updateOne({ _id: conn._id }, { $set: { status: 'reconnect_required', lastError: conn.provider === 'gmail' ? 'invalid_grant' : 'auth_failed' } });
      logger.warn('mailbox reconnect required', logMeta(req, { provider: conn.provider }));
      throw reconnectRequired();
    }
    if (!(err instanceof HttpError)) logger.error('mailbox provider error', logMeta(req, { provider: conn.provider, errorName: err?.name }));
    throw err instanceof HttpError ? err : new HttpError(502, 'MAILBOX_UNAVAILABLE', 'Could not reach the mailbox');
  }
}

// ----------------------------------------------------------------- Sync --

/** POST /mailbox/sync: Stage-1 local triage only. Zero TI / Gemini / fetch calls. */
export async function sync(req, res) {
  const { folder, limit } = req.valid.body;
  const maxBytes = getEnv().MAX_EML_BYTES;
  const { conn, secret } = await openConnection(req);
  const user = await User.findById(req.user.id).lean();
  const settings = user?.settings?.scoring ?? undefined;
  // Gmail: trust only Google's own Authentication-Results. IMAP: trust the top-most one only when its
  // authserv-id is in the IMAP host's registrable domain (review L5); otherwise auth is unknown.
  const authTrust = conn.provider === 'gmail' ? { trustedAuthservIds: [...GMAIL_AUTHSERV_IDS] } : { imapHost: conn.imap?.host ?? null };
  const now = new Date();
  const ops = [];
  const ids = [];

  // Triage runs inside the fetch loop (review M1): each message is analysed and dropped before the
  // connector fetches more, and the whole sync downloads at most SYNC_BYTE_BUDGET bytes.
  const onMessage = async (m) => {
    const fields = m.raw ? await triageRaw(m.raw, { maxBytes, settings, ...authTrust }) : skippedFields(m.skippedReason ?? 'too_large');
    m.raw = null;
    const { date, ...row } = fields;
    ids.push(m.externalMessageId);
    ops.push({
      updateOne: {
        filter: { userId: conn.userId, folder, externalMessageId: m.externalMessageId },
        // linkedInvestigationId is only set on insert: a re-sync keeps the link.
        update: {
          $set: { ...row, connectionId: conn._id, receivedAt: m.receivedAt ?? date ?? null, syncedAt: now },
          $setOnInsert: { linkedInvestigationId: null }
        },
        upsert: true
      }
    });
  };

  const budget = createByteBudget(SYNC_BYTE_BUDGET);
  const { failed } = await withConnector(req, conn, () =>
    conn.provider === 'gmail'
      ? gmail.listGmailMessages({ refreshToken: secret.refreshToken, folder, limit, maxBytes, budget, onMessage })
      : imap.listImapMessages({ creds: { host: conn.imap?.host, username: secret.username, appPassword: secret.appPassword }, folder, limit, maxBytes, budget, onMessage })
  );
  if (failed) logger.warn('mailbox sync skipped messages that failed to fetch', logMeta(req, { provider: conn.provider, folder, failed }));

  if (ops.length) await TriagedMessage.bulkWrite(ops, { ordered: false });
  await MailboxConnection.updateOne({ _id: conn._id }, { $set: { lastSyncedAt: now, status: 'connected', lastError: null } });

  const rows = ids.length
    ? await TriagedMessage.find({ userId: req.user.id, folder, externalMessageId: mongoose.trusted({ $in: ids }) }).sort({ localRiskScore: -1, receivedAt: -1, _id: -1 }).lean()
    : [];
  logger.info('mailbox synced', logMeta(req, { provider: conn.provider, folder, synced: rows.length, skipped: rows.filter((r) => r.skippedReason).length, failed, bytes: budget.used }));
  res.json({ synced: rows.length, failed, items: rows.map(triagedDto) });
}

/** GET /mailbox/messages: the caller's triage queue, riskiest first (nulls last), then newest. */
export async function listMessages(req, res) {
  const { folder, page, limit } = req.valid.query;
  const filter = { userId: req.user.id, ...(folder ? { folder } : {}) };
  const [rows, total] = await Promise.all([
    TriagedMessage.find(filter).sort({ localRiskScore: -1, receivedAt: -1, _id: -1 }).skip((page - 1) * limit).limit(limit).lean(),
    TriagedMessage.countDocuments(filter)
  ]);
  res.json({ items: rows.map(triagedDto), page, limit, total });
}

// --------------------------------------------------------------- Stage 2 --

/** POST /mailbox/messages/:externalId/investigate: re-fetch the raw message and run the full pipeline. */
export async function investigate(req, res) {
  const { externalId } = req.valid.params;
  const { folder, externalLookupConsent } = req.valid.body;
  const row = await TriagedMessage.findOne({ userId: req.user.id, folder, externalMessageId: externalId });
  if (!row) throw notFound('Message not found');

  if (row.linkedInvestigationId) {
    const existing = await loadInvestigationDto(req.user.id, row.linkedInvestigationId);
    if (existing) return res.status(200).json({ investigation: existing });
  }
  if (row.skippedReason === 'too_large') throw new HttpError(413, 'PAYLOAD_TOO_LARGE', 'This message is larger than the allowed size');

  const maxBytes = getEnv().MAX_EML_BYTES;
  const { conn, secret } = await openConnection(req);
  const raw = await withConnector(req, conn, () =>
    conn.provider === 'gmail'
      ? gmail.fetchGmailRaw({ refreshToken: secret.refreshToken, externalMessageId: externalId, maxBytes })
      : imap.fetchImapRaw({ creds: { host: conn.imap?.host, username: secret.username, appPassword: secret.appPassword }, folder, externalMessageId: externalId, maxBytes })
  );
  if (!raw) throw notFound('The message is no longer in the mailbox');

  const { doc, dto } = await runAndPersistInvestigation({ userId: req.user.id, input: raw, consent: externalLookupConsent === true, source: 'mailbox' });
  await TriagedMessage.updateOne({ _id: row._id, userId: req.user.id }, { $set: { linkedInvestigationId: doc._id } });
  logger.info('mailbox message investigated', logMeta(req, { investigationId: String(doc._id), consent: externalLookupConsent === true }));
  res.status(201).json({ investigation: dto });
}

// ---------------------------------------------------------------- Delete --

/** DELETE /mailbox: best-effort Google revoke, then delete the connection, triage rows, OAuth states and pending grants. */
export async function disconnect(req, res) {
  const conn = await MailboxConnection.findOne({ userId: req.user.id }).select('+encryptedCredentials');
  if (conn?.provider === 'gmail') {
    let revoked = false;
    try {
      const secret = decryptCredentials(conn.encryptedCredentials, { userId: req.user.id, connectionId: conn._id });
      if (secret?.refreshToken && getEnv().features.gmailOAuth) revoked = await gmail.revokeGmail(secret.refreshToken);
    } catch { revoked = false; }
    if (!revoked) logger.warn('gmail revoke failed, deleting locally', logMeta(req));
  }
  // Pending (unconfirmed) Gmail grants: revoke best-effort, then delete with everything else.
  const pending = await PendingGmailGrant.find({ userId: req.user.id }).select('+encryptedCredentials').limit(50);
  if (pending.length && getEnv().features.gmailOAuth) await Promise.all(pending.map((p) => revokePendingGrant(p, { keepIfConnected: false })));
  await Promise.all([
    MailboxConnection.deleteMany({ userId: req.user.id }),
    TriagedMessage.deleteMany({ userId: req.user.id }),
    OAuthState.deleteMany({ userId: req.user.id }),
    PendingGmailGrant.deleteMany({ userId: req.user.id })
  ]);
  logger.info('mailbox disconnected', logMeta(req, { provider: conn?.provider ?? null }));
  res.status(204).end();
}
