// Single fetch wrapper. Base URL comes only from VITE_API_URL (no hardcoded localhost).
const BASE_URL = (import.meta.env.VITE_API_URL ?? '/api').replace(/\/$/, '');

let authToken = null;
let onUnauthorized = null;
export const setAuthToken = (token) => { authToken = token; };
export const getAuthToken = () => authToken;
/** Called once by AuthProvider: invoked when an authenticated request gets 401 (expired/invalid token). */
export const setUnauthorizedHandler = (fn) => { onUnauthorized = fn; };

export class ApiError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

/** Builds a query string, skipping empty values. */
export function qs(params = {}) {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === '') continue;
    sp.set(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : '';
}

async function rawFetch(path, { method = 'GET', body, headers = {}, signal, accept = 'application/json' } = {}) {
  const isForm = typeof FormData !== 'undefined' && body instanceof FormData;
  const hadToken = Boolean(authToken);
  let res;
  try {
    res = await fetch(`${BASE_URL}${path}`, {
      method,
      signal,
      headers: {
        Accept: accept,
        ...(body && !isForm ? { 'Content-Type': 'application/json' } : {}),
        ...(authToken ? { Authorization: `Bearer ${authToken}` } : {}),
        ...headers
      },
      body: body ? (isForm ? body : JSON.stringify(body)) : undefined
    });
  } catch (err) {
    if (err?.name === 'AbortError') throw err;
    throw new ApiError(0, 'NETWORK_ERROR', 'Cannot reach the PhantomX API');
  }
  if (!res.ok) {
    const data = await res.json().catch(() => null);
    const e = data?.error ?? {};
    if (res.status === 401 && hadToken && onUnauthorized) onUnauthorized();
    // Vercel rejects bodies over ~4.5 MB itself, with a plain-text 413 that has no JSON envelope.
    if (res.status === 413 && !data?.error) {
      throw new ApiError(413, 'PAYLOAD_TOO_LARGE', 'The email is too large to upload. The limit is 4 MB.');
    }
    throw new ApiError(res.status, e.code ?? 'HTTP_ERROR', e.message ?? `Request failed (${res.status})`, e.details);
  }
  return res;
}

export async function apiFetch(path, opts = {}) {
  const res = await rawFetch(path, opts);
  if (res.status === 204) return null;
  return res.json().catch(() => null);
}

/** Downloads a file endpoint as a Blob. Returns { blob, filename, truncated }. */
export async function apiDownload(path, { signal, fallbackName = 'download' } = {}) {
  const res = await rawFetch(path, { signal, accept: '*/*' });
  const cd = res.headers.get('Content-Disposition') ?? '';
  const m = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(cd);
  let raw = fallbackName;
  if (m) {
    try { raw = decodeURIComponent(m[1]); } catch { raw = m[1]; } // malformed %-escape must not break the download (P6-3)
  }
  const filename = raw.replace(/[^A-Za-z0-9._-]/g, '_').replace(/^\.+/, '') || 'download';
  return { blob: await res.blob(), filename, truncated: res.headers.get('X-PhantomX-Export-Truncated') === 'true' };
}

/** Saves a Blob through a temporary object URL (no new window, no inline rendering). */
export function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const enc = encodeURIComponent;

/** Email input: either a File (.eml upload) or a raw string (paste). */
function emailBody(input, extra = {}) {
  if (typeof File !== 'undefined' && input instanceof File) {
    const fd = new FormData();
    fd.append('file', input);
    for (const [k, v] of Object.entries(extra)) fd.append(k, String(v));
    return fd;
  }
  return { rawEmail: input, ...extra };
}

export const api = {
  health: (opts) => apiFetch('/health', opts),

  // Auth
  register: (body) => apiFetch('/auth/register', { method: 'POST', body }),
  login: (body) => apiFetch('/auth/login', { method: 'POST', body }),
  me: (opts) => apiFetch('/auth/me', opts),

  // Investigations
  previewEmail: (input, opts) => apiFetch('/investigations/preview', { method: 'POST', body: emailBody(input), ...opts }),
  createInvestigation: (input, externalLookupConsent, opts) =>
    apiFetch('/investigations', { method: 'POST', body: emailBody(input, { externalLookupConsent: Boolean(externalLookupConsent) }), ...opts }),
  listInvestigations: (params, opts) => apiFetch(`/investigations${qs(params)}`, opts),
  getInvestigation: (id, opts) => apiFetch(`/investigations/${enc(id)}`, opts),
  deleteInvestigation: (id) => apiFetch(`/investigations/${enc(id)}`, { method: 'DELETE' }),
  setFeedback: (id, body) => apiFetch(`/investigations/${enc(id)}/feedback`, { method: 'PUT', body }),

  // IOCs
  listIocs: (params, opts) => apiFetch(`/iocs${qs(params)}`, opts),
  exportIocs: (params) => apiDownload(`/iocs/export${qs(params)}`, { fallbackName: `phantomx-iocs.${params?.format ?? 'csv'}` }),

  // Threat intelligence
  listThreatIntel: (params, opts) => apiFetch(`/threat-intel${qs(params)}`, opts),
  lookupIndicator: (body) => apiFetch('/threat-intel/lookup', { method: 'POST', body }),
  threatIntelStatus: (opts) => apiFetch('/threat-intel/status', opts),

  // Assistant
  assistantMessages: (investigationId, opts) => apiFetch(`/assistant/${enc(investigationId)}/messages`, opts),
  askAssistant: (investigationId, message) =>
    apiFetch(`/assistant/${enc(investigationId)}/messages`, { method: 'POST', body: { message } }),
  clearAssistant: (investigationId) => apiFetch(`/assistant/${enc(investigationId)}/messages`, { method: 'DELETE' }),

  // Reports
  createReport: (investigationId) => apiFetch('/reports', { method: 'POST', body: { investigationId } }),
  listReports: (params, opts) => apiFetch(`/reports${qs(params)}`, opts),
  getReport: (id, opts) => apiFetch(`/reports/${enc(id)}`, opts),
  downloadReportPdf: (id) => apiDownload(`/reports/${enc(id)}/pdf`, { fallbackName: 'report.pdf' }),
  downloadReportJson: (id) => apiDownload(`/reports/${enc(id)}/json`, { fallbackName: 'report.json' }),

  // Metrics & settings
  dashboard: (params, opts) => apiFetch(`/metrics/dashboard${qs(params)}`, opts),
  integrations: (opts) => apiFetch('/settings/integrations', opts),
  scoringSettings: (opts) => apiFetch('/settings/scoring', opts),
  updateScoring: (body) => apiFetch('/settings/scoring', { method: 'PUT', body }),
  updatePreferences: (body) => apiFetch('/settings/preferences', { method: 'PUT', body }),

  // Mailbox (Phase 7, docs/phase7/interfaces.md). Credentials go only to POST /mailbox/imap/connect and are never returned.
  mailboxStatus: (opts) => apiFetch('/mailbox/status', opts),
  gmailAuthUrl: () => apiFetch('/mailbox/gmail/auth-url'),
  connectImap: (body) => apiFetch('/mailbox/imap/connect', { method: 'POST', body }),
  disconnectMailbox: () => apiFetch('/mailbox', { method: 'DELETE' }),
  syncMailbox: (body) => apiFetch('/mailbox/sync', { method: 'POST', body }),
  listTriaged: (params, opts) => apiFetch(`/mailbox/messages${qs(params)}`, opts),
  investigateTriaged: (externalId, body) =>
    apiFetch(`/mailbox/messages/${enc(externalId)}/investigate`, { method: 'POST', body }),
  // Gmail confirm step (H1 fix): the OAuth callback only parks the grant; the signed-in user must confirm it.
  previewGmailGrant: (pendingId) => apiFetch('/mailbox/gmail/pending', { method: 'POST', body: { pendingId } }),
  confirmGmailGrant: (pendingId) => apiFetch('/mailbox/gmail/confirm', { method: 'POST', body: { pendingId } }),
  discardGmailGrant: (pendingId) => apiFetch('/mailbox/gmail/discard', { method: 'POST', body: { pendingId } })
};
