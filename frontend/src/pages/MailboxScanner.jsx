// Page 11: Mailbox Scanner (Gemini, Phase 7). Contract: docs/phase7/interfaces.md §3.
// Read-only mailbox sync with local triage only. No credentials are ever shown, and nothing from an email becomes a link.
import { useState, useEffect } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { Inbox, RefreshCw, ShieldCheck, X } from 'lucide-react';
import { api } from '../services/api.js';
import { useApi } from '../hooks/useApi.js';
import { AsyncView, Button, Card, EmptyState, ErrorState, Field, Notice, PageHeader, Pagination, Select } from '../components/ui.jsx';
import { ConnectCard, ConnectionCard, MissingSettings, UnconfiguredCard } from '../components/mailbox/ConnectPanel.jsx';
import { TriageTable } from '../components/mailbox/TriageTable.jsx';
import { INVALID_GRANT_COPY, PendingGrantCard, readPendingHash } from '../components/mailbox/PendingGrant.jsx';

export const PRIVACY_COPY =
  'Sync reads your mailbox read-only and runs only PhantomX’s local checks. Nothing is sent to VirusTotal, URLhaus, AbuseIPDB or Google Gemini unless you click Deep Investigate with external lookups allowed. Raw messages are not stored.';

export const CALLBACK_ERRORS = {
  access_denied: 'Gmail access was not granted, so nothing was connected.',
  invalid_state: 'The Gmail sign-in link expired or was already used. Start again with Connect Gmail.',
  exchange_failed: 'Google sign-in could not be completed. Try again in a moment.',
  unconfigured: 'Gmail is not configured on the server.'
};

const FOLDERS = [{ value: 'INBOX', label: 'Inbox' }, { value: 'SPAM', label: 'Spam' }];
const LIMITS = [10, 20, 50].map((n) => ({ value: String(n), label: `${n} messages` }));
const PAGE_SIZE = 20;

const CONNECTED_NOTICE = { tone: 'safe', text: 'Gmail connected in read-only mode. Choose a folder and sync to triage recent messages.' };
const INVALID_GRANT_NOTICE = { tone: 'high', text: INVALID_GRANT_COPY };

/** Notice for ?connected= (kept for backward compatibility) / ?error= after the Gmail callback redirect. Only known codes are shown. */
function callbackNotice(params) {
  if (params.get('connected') === 'gmail') return CONNECTED_NOTICE;
  const code = params.get('error');
  if (code !== null) return { tone: 'high', text: CALLBACK_ERRORS[code] ?? 'The mailbox could not be connected. Try again.' };
  return null;
}

function Queue({ connection, onMailboxError, onSynced, onConnectionGone }) {
  const [folder, setFolder] = useState('INBOX');
  const [limit, setLimit] = useState('20');
  const [page, setPage] = useState(1);
  const [sync, setSync] = useState({ busy: false, error: null, done: null });
  const list = useApi((signal) => api.listTriaged({ folder, page, limit: PAGE_SIZE }, { signal }), [folder, page]);
  const canSync = connection.status === 'connected';
  const folderName = FOLDERS.find((f) => f.value === folder)?.label;

  const changeFolder = (v) => { setFolder(v); setPage(1); setSync((s) => ({ ...s, done: null, error: null })); };

  const runSync = async () => {
    setSync({ busy: true, error: null, done: null });
    try {
      const res = await api.syncMailbox({ folder, limit: Number(limit) });
      const failed = Number(res?.failed) > 0 ? Number(res.failed) : 0;
      setSync({
        busy: false,
        error: null,
        done: `Synced ${res?.synced ?? 0} message${res?.synced === 1 ? '' : 's'} from ${folderName}.`,
        failed: failed ? `${failed} message${failed === 1 ? '' : 's'} could not be fetched.` : null
      });
      if (page === 1) list.reload(); else setPage(1);
      onSynced?.();
    } catch (err) {
      if (err?.status === 404) { setSync({ busy: false, error: null, done: null }); onConnectionGone?.(); return; }
      if (onMailboxError(err)) { setSync({ busy: false, error: null, done: null }); return; }
      const error = err?.code === 'FOLDER_NOT_FOUND' ? { message: 'This mailbox has no Spam (Junk) folder.' } : err;
      setSync({ busy: false, error, done: null });
    }
  };

  return (
    <Card title="Triage queue">
      <div className="flex flex-col gap-4">
        <div className="grid gap-3 sm:grid-cols-[10rem_10rem_auto] sm:items-end">
          <Field id="mailbox-folder" label="Folder">
            <Select id="mailbox-folder" value={folder} onChange={(e) => changeFolder(e.target.value)} options={FOLDERS} />
          </Field>
          <Field id="mailbox-limit" label="Messages to sync">
            <Select id="mailbox-limit" value={limit} onChange={(e) => setLimit(e.target.value)} options={LIMITS} />
          </Field>
          <div><Button variant="primary" icon={RefreshCw} loading={sync.busy} disabled={!canSync} onClick={runSync}>Sync</Button></div>
        </div>
        {!canSync && <p className="text-xs text-slate-500">Reconnect the mailbox to sync again. Already triaged messages stay listed.</p>}
        <div aria-live="polite" className="empty:hidden">
          {sync.done && <Notice tone="safe">{sync.done}</Notice>}
          {sync.failed && <Notice tone="moderate" className="mt-2">{sync.failed}</Notice>}
        </div>
        {sync.error && <ErrorState error={sync.error} title="Sync failed" />}

        <AsyncView
          loading={list.loading}
          error={list.error}
          data={list.data}
          onRetry={list.reload}
          isEmpty={(d) => !d.items?.length}
          empty={
            <EmptyState icon={Inbox} title="No messages synced yet">
              Choose {folderName} and press Sync to run PhantomX&apos;s local checks on recent messages.
            </EmptyState>
          }
        >
          {(d) => (
            <>
              <p className="text-xs text-slate-500">Sorted by local risk (rules and authentication only). Deep Investigate runs the full analysis.</p>
              <TriageTable items={d.items} onMailboxError={onMailboxError} />
              <Pagination page={d.page ?? page} limit={d.limit ?? PAGE_SIZE} total={d.total} onPage={setPage} />
            </>
          )}
        </AsyncView>
      </div>
    </Card>
  );
}

export default function MailboxScanner() {
  const location = useLocation();
  const navigate = useNavigate();
  // The callback puts the pending grant id in the fragment (#pending=...). It is read once and kept only in memory.
  const [initialPending] = useState(() => readPendingHash(location.hash));
  const [pendingId, setPendingId] = useState(initialPending.id);
  const [notice, setNotice] = useState(() =>
    initialPending.present && !initialPending.id ? INVALID_GRANT_NOTICE : callbackNotice(new URLSearchParams(location.search))
  );
  const [unconfigured, setUnconfigured] = useState(false);
  const status = useApi((signal) => api.mailboxStatus({ signal }), []);

  // Remove the fragment and the callback query params right away, replacing the history entry.
  useEffect(() => {
    const params = new URLSearchParams(location.search);
    const hasQuery = params.has('connected') || params.has('error');
    if (!location.hash && !hasQuery) return;
    params.delete('connected');
    params.delete('error');
    const search = params.toString();
    navigate({ pathname: location.pathname, search: search ? `?${search}` : '', hash: '' }, { replace: true });
  }, [location.hash, location.search, location.pathname, navigate]);

  const closePending = () => setPendingId(null);
  const onGrantConfirmed = (connection) => {
    setPendingId(null);
    setUnconfigured(false);
    setNotice(CONNECTED_NOTICE);
    if (connection) status.setData((d) => (d ? { ...d, connection } : d));
    status.reload();
  };
  const onGrantInvalid = () => { setPendingId(null); setNotice(INVALID_GRANT_NOTICE); };

  /**
   * Central handling for mailbox error codes. Returns true when handled here.
   * 409 and 503 reload the status so the real connection status (reconnect_required or error)
   * and the real `configured` flags are shown.
   */
  const onMailboxError = (err) => {
    if (err?.status === 409 || err?.code === 'RECONNECT_REQUIRED') {
      status.setData((d) => (d?.connection ? { ...d, connection: { ...d.connection, status: 'reconnect_required' } } : d));
      status.reload();
      return true;
    }
    if (err?.status === 503 || err?.code === 'UNCONFIGURED') {
      setUnconfigured(true);
      status.reload();
      return true;
    }
    return false;
  };

  /** Sync answered 404: the connection was deleted elsewhere (for example in another tab). */
  const onConnectionGone = () => {
    setNotice({ tone: 'moderate', text: 'This mailbox is no longer connected (it may have been disconnected in another tab). Connect again to keep syncing.' });
    status.reload();
  };

  const refresh = () => { setUnconfigured(false); status.reload(); };

  return (
    <>
      <PageHeader title="Mailbox Scanner" description="Connect a mailbox in read-only mode and triage recent messages locally." />
      <div className="flex flex-col gap-6">
        <Notice tone="info" className="flex items-start gap-2">
          <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{PRIVACY_COPY}</span>
        </Notice>

        {notice && (
          <Notice tone={notice.tone} role={notice.tone === 'high' ? 'alert' : 'status'} className="flex items-start justify-between gap-3">
            <span>{notice.text}</span>
            <button type="button" className="shrink-0 text-slate-400 hover:text-white" aria-label="Dismiss" onClick={() => setNotice(null)}>
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </Notice>
        )}

        {pendingId ? (
          <PendingGrantCard
            pendingId={pendingId}
            hasConnection={Boolean(status.data?.connection)}
            onConfirmed={onGrantConfirmed}
            onClosed={closePending}
            onInvalid={onGrantInvalid}
            onMailboxError={onMailboxError}
          />
        ) : (
        <AsyncView loading={status.loading} error={status.error} data={status.data} onRetry={status.reload}>
          {(d) => {
            const configured = d.configured ?? { gmail: false, imap: false };
            if (unconfigured && !d.connection) return <UnconfiguredCard configured={configured} />;
            if (unconfigured) {
              // DELETE /mailbox works without keys, so Disconnect must stay reachable.
              return (
                <>
                  <Notice tone="moderate" role="alert" className="flex flex-col gap-2">
                    <span>Mailbox integration is not configured on the server, so syncing and Deep Investigate are unavailable. You can still disconnect and delete your mailbox data.</span>
                    <MissingSettings configured={configured} />
                  </Notice>
                  <ConnectionCard connection={d.connection} configured={configured} onConnected={refresh} onDisconnected={refresh} onMailboxError={onMailboxError} />
                </>
              );
            }
            if (!d.connection) {
              if (!configured.gmail && !configured.imap) return <UnconfiguredCard configured={configured} />;
              return <ConnectCard configured={configured} onConnected={refresh} onMailboxError={onMailboxError} />;
            }
            return (
              <>
                <ConnectionCard connection={d.connection} configured={configured} onConnected={refresh} onDisconnected={refresh} onMailboxError={onMailboxError} />
                <Queue connection={d.connection} onMailboxError={onMailboxError} onSynced={status.reload} onConnectionGone={onConnectionGone} />
              </>
            );
          }}
        </AsyncView>
        )}
      </div>
    </>
  );
}
