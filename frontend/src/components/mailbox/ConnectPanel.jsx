// Gemini (Phase 7): mailbox connection UI for Page 11. Credentials are only ever sent to POST /mailbox/imap/connect.
import { useId, useState } from 'react';
import { Mail, Server, Unplug } from 'lucide-react';
import { api } from '../../services/api.js';
import { Badge, Button, Card, ConfirmButton, ErrorState, Field, Input, Iso, Notice } from '../ui.jsx';
import { formatDate } from '../../lib/format.js';

export const GOOGLE_AUTH_PREFIX = 'https://accounts.google.com/';
export const IMAP_PORT = 993;

/** Indirection so tests can observe the redirect (jsdom cannot navigate). */
export const externalNav = { assign: (url) => window.location.assign(url) };

/** True only for an https URL on accounts.google.com. */
export function isGoogleAuthUrl(url) {
  if (typeof url !== 'string' || !url.startsWith(GOOGLE_AUTH_PREFIX)) return false;
  try {
    return new URL(url).origin === 'https://accounts.google.com';
  } catch {
    return false;
  }
}

const HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const IPV4_RE = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

/** Client-side checks for the IMAP form. Returns { field: message }. */
export function validateImap({ host, username, appPassword }) {
  const errors = {};
  const h = host.trim();
  if (!h) errors.host = 'Enter the IMAP server name, for example imap.example.com';
  else if (!HOST_RE.test(h) && !IPV4_RE.test(h)) errors.host = 'Enter a server name only, without https:// or a port';
  const u = username.trim();
  if (!u) errors.username = 'Enter your mailbox username (usually your email address)';
  else if (u.length > 254) errors.username = 'Username is too long';
  if (!appPassword) errors.appPassword = 'Enter an app password';
  else if (appPassword.length > 256) errors.appPassword = 'App password is too long';
  return errors;
}

/** "Connect Gmail (read-only)": fetches the consent URL and follows it only when it is Google's. */
export function GmailConnectButton({ children = 'Connect Gmail (read-only)', onMailboxError, variant = 'primary' }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const start = async () => {
    setBusy(true);
    setError(null);
    try {
      const { url } = (await api.gmailAuthUrl()) ?? {};
      if (!isGoogleAuthUrl(url)) {
        setError({ message: 'The server returned an unexpected sign-in address, so PhantomX did not open it.' });
        setBusy(false);
        return;
      }
      externalNav.assign(url);
    } catch (err) {
      setBusy(false);
      if (!onMailboxError?.(err)) setError(err);
    }
  };
  return (
    <div className="flex flex-col gap-2">
      <div><Button variant={variant} icon={Mail} loading={busy} onClick={start}>{children}</Button></div>
      {error && <ErrorState error={error} title="Could not start Gmail sign-in" />}
    </div>
  );
}

export function ImapForm({ onConnected, onMailboxError, submitLabel = 'Connect IMAP' }) {
  const hostId = useId();
  const portId = useId();
  const userId = useId();
  const passId = useId();
  const [host, setHost] = useState('');
  const [username, setUsername] = useState('');
  const [appPassword, setAppPassword] = useState('');
  const [errors, setErrors] = useState({});
  const [busy, setBusy] = useState(false);
  const [serverError, setServerError] = useState(null);

  const submit = async (e) => {
    e.preventDefault();
    const password = appPassword;
    setAppPassword(''); // never keep the secret in state after a submit attempt
    setServerError(null);
    const found = validateImap({ host, username, appPassword: password });
    setErrors(found);
    if (Object.keys(found).length) return;
    setBusy(true);
    try {
      await api.connectImap({ host: host.trim(), port: IMAP_PORT, username: username.trim(), appPassword: password });
      onConnected?.();
    } catch (err) {
      if (!onMailboxError?.(err)) setServerError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-3" aria-label="IMAP connection">
      <div className="grid gap-3 sm:grid-cols-[1fr_6rem]">
        <Field id={hostId} label="IMAP server" error={errors.host}>
          <Input id={hostId} value={host} onChange={(e) => setHost(e.target.value)} placeholder="imap.example.com" maxLength={253}
            autoComplete="off" spellCheck={false} aria-invalid={errors.host ? true : undefined} />
        </Field>
        <Field id={portId} label="Port" hint="TLS only">
          <Input id={portId} value={IMAP_PORT} readOnly disabled className="font-mono" />
        </Field>
      </div>
      <Field id={userId} label="Username" error={errors.username}>
        <Input id={userId} value={username} onChange={(e) => setUsername(e.target.value)} placeholder="you@example.com" maxLength={254}
          autoComplete="username" spellCheck={false} aria-invalid={errors.username ? true : undefined} />
      </Field>
      <Field id={passId} label="App password" error={errors.appPassword}
        hint="Create an app password in your mail provider's security settings. It is encrypted on the server and never shown again.">
        <Input id={passId} type="password" value={appPassword} onChange={(e) => setAppPassword(e.target.value)} maxLength={256}
          autoComplete="off" spellCheck={false} aria-invalid={errors.appPassword ? true : undefined} />
      </Field>
      {serverError && <ErrorState error={serverError} title="Could not connect the mailbox" />}
      <div><Button type="submit" icon={Server} loading={busy}>{submitLabel}</Button></div>
    </form>
  );
}

const MISSING = {
  gmail: 'GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GOOGLE_REDIRECT_URI and MAILBOX_ENCRYPTION_KEY',
  imap: 'MAILBOX_ENCRYPTION_KEY'
};

/** Names of the server settings each provider needs (names only, never values or inputs). */
export function MissingSettings({ configured }) {
  const lines = [];
  if (!configured?.gmail) lines.push(`Gmail: needs ${MISSING.gmail} set on the server.`);
  if (!configured?.imap) lines.push(`IMAP: needs ${MISSING.imap} set on the server.`);
  if (!lines.length) return null;
  return (
    <ul className="list-disc pl-5 text-xs text-slate-400">
      {lines.map((l) => <li key={l}>{l}</li>)}
    </ul>
  );
}

export function UnconfiguredCard({ configured }) {
  return (
    <Card title="Mailbox integration is not configured">
      <div className="flex flex-col gap-3">
        <p className="text-sm text-slate-300">
          The server administrator has not set up mailbox access yet. Settings are environment variables on the server; they cannot be entered here.
        </p>
        <MissingSettings configured={configured ?? { gmail: false, imap: false }} />
      </div>
    </Card>
  );
}

export function ConnectCard({ configured, onConnected, onMailboxError }) {
  return (
    <Card title="Connect a mailbox">
      <div className="grid gap-6 lg:grid-cols-2">
        <section className="flex flex-col gap-3" aria-label="Gmail">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-200"><Mail className="h-4 w-4" aria-hidden="true" />Gmail</h3>
          {configured.gmail ? (
            <>
              <p className="text-sm text-slate-400">Sign in with Google and grant read-only access. PhantomX can never send, delete or change messages.</p>
              <GmailConnectButton onMailboxError={onMailboxError} />
            </>
          ) : (
            <Notice tone="neutral">Gmail is not available: {MISSING.gmail} not set on the server.</Notice>
          )}
        </section>
        <section className="flex flex-col gap-3" aria-label="IMAP">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-200"><Server className="h-4 w-4" aria-hidden="true" />Other provider (IMAP)</h3>
          {configured.imap ? (
            <ImapForm onConnected={onConnected} onMailboxError={onMailboxError} />
          ) : (
            <Notice tone="neutral">IMAP is not available: {MISSING.imap} not set on the server.</Notice>
          )}
        </section>
      </div>
    </Card>
  );
}

const STATUS_TONE = { connected: 'safe', reconnect_required: 'moderate', error: 'high' };
const STATUS_TEXT = { connected: 'Connected', reconnect_required: 'Reconnect required', error: 'Error' };
const PROVIDER = { gmail: 'Gmail', imap: 'IMAP' };

export function ConnectionCard({ connection, configured, onDisconnected, onConnected, onMailboxError }) {
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const needsReconnect = connection.status === 'reconnect_required' || connection.status === 'error';

  const disconnect = async () => {
    setError(null);
    setBusy(true);
    try {
      await api.disconnectMailbox();
      onDisconnected?.();
    } catch (err) {
      if (!onMailboxError?.(err)) setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Connected mailbox" actions={<ConfirmButton icon={Unplug} confirmLabel="Disconnect and delete triage" loading={busy} onConfirm={disconnect}>Disconnect</ConfirmButton>}>
      <div className="flex flex-col gap-4">
        <dl className="grid grid-cols-[7rem_minmax(0,1fr)] gap-y-2 text-sm">
          <dt className="text-slate-500">Provider</dt>
          <dd className="text-slate-200">{PROVIDER[connection.provider] ?? connection.provider}</dd>
          <dt className="text-slate-500">Address</dt>
          <dd className="break-all text-slate-200"><Iso>{connection.emailAddress}</Iso></dd>
          <dt className="text-slate-500">Status</dt>
          <dd><Badge tone={STATUS_TONE[connection.status] ?? 'neutral'} dot>{STATUS_TEXT[connection.status] ?? connection.status}</Badge></dd>
          <dt className="text-slate-500">Last synced</dt>
          <dd className="text-slate-300">{connection.lastSyncedAt ? formatDate(connection.lastSyncedAt) : 'Never'}</dd>
        </dl>
        <p className="text-xs text-slate-500">Disconnecting deletes the stored credentials and every triaged message. Investigations you already opened are kept.</p>

        {needsReconnect && (
          <div className="flex flex-col gap-3 rounded border border-moderate/40 bg-moderate/5 p-3" role="region" aria-label="Reconnect">
            <Notice tone="moderate" role="alert">
              {connection.status === 'error'
                ? 'PhantomX could not use the stored mailbox credentials. Reconnect to keep syncing.'
                : 'Mailbox access has expired or was revoked. Reconnect to keep syncing.'}
            </Notice>
            {connection.provider === 'gmail' ? (
              configured?.gmail
                ? <GmailConnectButton variant="secondary" onMailboxError={onMailboxError}>Reconnect Gmail</GmailConnectButton>
                : <Notice tone="neutral">Gmail is not configured on the server.</Notice>
            ) : configured?.imap ? (
              <ImapForm submitLabel="Reconnect" onConnected={onConnected} onMailboxError={onMailboxError} />
            ) : (
              <Notice tone="neutral">IMAP is not configured on the server.</Notice>
            )}
          </div>
        )}
        {error && <ErrorState error={error} title="Could not disconnect" />}
      </div>
    </Card>
  );
}

