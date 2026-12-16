// IMAP connector (Module L). Port 993 with implicit TLS only, certificate verification on, 10 s
// connect/greeting timeouts, imapflow logging off (it would print server banners and commands).
// Every connection goes through hostGuard: we dial the vetted IP and verify the certificate for the
// user's host name (SNI), so DNS rebinding can't redirect us. Errors are generic on purpose.
import { resolvePublicHost } from './hostGuard.js';
import { HttpError } from '../../utils/httpError.js';

export const IMAP_PORT = 993;
const CONNECT_TIMEOUT_MS = 10_000;
const SOCKET_TIMEOUT_MS = 30_000;

export const LOGIN_FAILED = 'Could not sign in to the IMAP server';
const UNAVAILABLE = 'Could not reach the IMAP server';

let ImapFlowImpl = null;
/** Test hook: inject a fake ImapFlow class (tests never touch a real server). Pass null to restore. */
export function setImapFlowForTests(Cls) {
  ImapFlowImpl = Cls;
}
async function getImapFlow() {
  if (!ImapFlowImpl) ({ ImapFlow: ImapFlowImpl } = await import('imapflow'));
  return ImapFlowImpl;
}

/** Error raised when the server rejected the username/app password. */
export class ImapAuthError extends Error {
  constructor() {
    super(LOGIN_FAILED);
    this.name = 'ImapAuthError';
  }
}

async function openClient({ host, username, appPassword }) {
  const target = await resolvePublicHost(host);
  const ImapFlow = await getImapFlow();
  const client = new ImapFlow({
    host: target.address,
    port: IMAP_PORT,
    secure: true,
    ...(target.servername ? { servername: target.servername } : {}),
    tls: { rejectUnauthorized: true, minVersion: 'TLSv1.2', ...(target.servername ? { servername: target.servername } : {}) },
    doSTARTTLS: false,
    auth: { user: username, pass: appPassword },
    connectionTimeout: CONNECT_TIMEOUT_MS,
    greetingTimeout: CONNECT_TIMEOUT_MS,
    socketTimeout: SOCKET_TIMEOUT_MS,
    disableAutoIdle: true,
    logger: false,
    emitLogs: false
  });
  client.on?.('error', () => {}); // a late socket error must not crash the process
  try {
    await client.connect();
  } catch (err) {
    await safeClose(client);
    if (err?.authenticationFailed || /auth/i.test(String(err?.serverResponseCode ?? ''))) throw new ImapAuthError();
    throw new HttpError(502, 'MAILBOX_UNAVAILABLE', UNAVAILABLE);
  }
  return client;
}

async function safeClose(client) {
  try {
    await client.logout();
  } catch {
    try { client.close?.(); } catch { /* ignore */ }
  }
}

/** Test login only. Returns the normalised host. Throws ImapAuthError or a generic HttpError. */
export async function testImapLogin({ host, username, appPassword }) {
  const client = await openClient({ host, username, appPassword });
  await safeClose(client);
}

async function folderPath(client, folder) {
  if (folder === 'INBOX') return 'INBOX';
  const boxes = await client.list();
  const junk = (boxes ?? []).find((b) => b?.specialUse === '\\Junk');
  if (!junk) throw new HttpError(400, 'FOLDER_NOT_FOUND', 'This mailbox has no Spam/Junk folder');
  return junk.path;
}

/** Runs work inside a locked, read-only mailbox session. Always logs out. */
async function withMailbox(creds, folder, work) {
  const client = await openClient(creds);
  try {
    const path = await folderPath(client, folder);
    const lock = await client.getMailboxLock(path, { readOnly: true });
    try {
      return await work(client);
    } finally {
      lock.release();
    }
  } catch (err) {
    if (err instanceof HttpError || err instanceof ImapAuthError) throw err;
    throw new HttpError(502, 'MAILBOX_UNAVAILABLE', UNAVAILABLE);
  } finally {
    await safeClose(client);
  }
}

/**
 * Partial fetch (security review M2): ask for at most maxBytes + 1 bytes (BODY.PEEK[]<0.n>), so a
 * server that under-reports RFC822.SIZE can't make us download a huge body. One extra byte tells us
 * the message was larger than allowed. The length is checked again after the fetch, because a
 * hostile server could still send a bigger literal.
 */
const sourceQuery = (maxBytes) => ({ source: { maxLength: maxBytes + 1 } });
const tooLarge = () => new HttpError(413, 'PAYLOAD_TOO_LARGE', 'This message is larger than the allowed size');

/**
 * Newest `limit` messages of the folder. Oversized messages are reported without downloading `source`.
 * Messages are fetched one at a time and each is handed to `onMessage(item)` before the next fetch
 * (security review M1). Messages past the byte budget are 'deferred'.
 * @returns {Promise<{ listed: number, failed: number }>}
 */
export async function listImapMessages({ creds, folder, limit, maxBytes, budget, onMessage }) {
  return withMailbox(creds, folder, async (client) => {
    const exists = Number(client.mailbox?.exists ?? 0);
    if (!exists) return { listed: 0, failed: 0 };
    const uidValidity = String(client.mailbox?.uidValidity ?? '0');
    const from = Math.max(1, exists - limit + 1);
    const meta = [];
    for await (const m of client.fetch(`${from}:*`, { uid: true, size: true, internalDate: true })) {
      meta.push({ uid: m.uid, size: Number(m.size ?? 0), internalDate: m.internalDate ?? null });
    }
    meta.sort((a, b) => b.uid - a.uid);
    const picked = meta.slice(0, limit);
    for (const m of picked) {
      const base = { externalMessageId: `${uidValidity}:${m.uid}`, receivedAt: m.internalDate ? new Date(m.internalDate) : null };
      if (m.size > maxBytes) {
        await onMessage({ ...base, raw: null, skippedReason: 'too_large' });
        continue;
      }
      if (budget && !budget.take(m.size)) {
        await onMessage({ ...base, raw: null, skippedReason: 'deferred' });
        continue;
      }
      let full = await client.fetchOne(String(m.uid), sourceQuery(maxBytes), { uid: true });
      let raw = full?.source ? Buffer.from(full.source) : null;
      full = null;
      budget?.adjust((raw?.length ?? 0) - m.size);
      let item;
      if (!raw) item = { ...base, raw: null, skippedReason: 'parse_failed' };
      else if (raw.length > maxBytes) item = { ...base, raw: null, skippedReason: 'too_large' };
      else item = { ...base, raw, skippedReason: null };
      raw = null;
      await onMessage(item);
    }
    return { listed: picked.length, failed: 0 };
  });
}

/** Re-fetches one message for Deep Investigate. Returns null when it's gone or UIDVALIDITY changed. */
export async function fetchImapRaw({ creds, folder, externalMessageId, maxBytes }) {
  const [validity, uid] = String(externalMessageId).split(':');
  return withMailbox(creds, folder, async (client) => {
    if (String(client.mailbox?.uidValidity ?? '') !== validity) return null;
    const meta = await client.fetchOne(uid, { uid: true, size: true }, { uid: true });
    if (!meta) return null;
    if (Number(meta.size ?? 0) > maxBytes) throw tooLarge();
    const full = await client.fetchOne(uid, sourceQuery(maxBytes), { uid: true });
    const raw = full?.source ? Buffer.from(full.source) : null;
    if (raw && raw.length > maxBytes) throw tooLarge();
    return raw;
  });
}
