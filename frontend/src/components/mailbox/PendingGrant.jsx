// Gmail confirm step (Gemini, Phase 7, security finding H1). Contract: docs/phase7/interfaces.md §2b "Frontend".
// The OAuth callback only parks the grant and redirects to /mailbox#pending=<id>. The signed-in user must confirm it here.
// The pendingId lives only in React state: never in localStorage, sessionStorage or a query string.
import { useEffect, useState } from 'react';
import { MailCheck } from 'lucide-react';
import { api } from '../../services/api.js';
import { useApi } from '../../hooks/useApi.js';
import { useAuth } from '../../auth/AuthContext.jsx';
import { Button, Card, ErrorState, Loading } from '../ui.jsx';
import { stripBidi } from './TriageTable.jsx';

export const INVALID_GRANT_COPY = 'This Gmail sign-in link is not valid for your account or has expired. Start again with Connect Gmail.';

// Server ids are 32 random bytes in base64url (43 chars). The contract caps the body at 64 characters.
const PENDING_ID = /^[A-Za-z0-9_-]{16,64}$/;

/**
 * Reads `pending=` from a location hash such as "#pending=abc".
 * Returns { present, id }: present is true when the key exists, and id is null when the value is malformed.
 */
export function readPendingHash(hash) {
  const raw = typeof hash === 'string' ? hash.replace(/^#/, '') : '';
  if (!raw) return { present: false, id: null };
  const params = new URLSearchParams(raw);
  if (!params.has('pending')) return { present: false, id: null };
  const id = params.get('pending');
  return { present: true, id: PENDING_ID.test(id) ? id : null };
}

/**
 * Confirm card for a parked Gmail grant.
 * onConfirmed(connection): the grant is now the user's connection.
 * onClosed(): the user cancelled, or the card closed after an error handled by the parent.
 * onInvalid(): 404 from preview or confirm (wrong account, expired or already used).
 */
export function PendingGrantCard({ pendingId, hasConnection, onConfirmed, onClosed, onInvalid, onMailboxError }) {
  const { user } = useAuth();
  const preview = useApi(() => api.previewGmailGrant(pendingId), [pendingId]);
  const [action, setAction] = useState({ busy: null, error: null });

  const handleError = (err) => {
    if (err?.status === 404) { onInvalid(); return true; }
    if (err?.status === 503 || err?.code === 'UNCONFIGURED') { onMailboxError(err); onClosed(); return true; }
    return false;
  };

  useEffect(() => {
    if (preview.error) handleError(preview.error);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [preview.error]);

  const confirm = async () => {
    setAction({ busy: 'confirm', error: null });
    try {
      const res = await api.confirmGmailGrant(pendingId);
      onConfirmed(res?.connection ?? null);
    } catch (err) {
      if (handleError(err)) return;
      setAction({ busy: null, error: err });
    }
  };

  const cancel = async () => {
    setAction({ busy: 'cancel', error: null });
    try {
      await api.discardGmailGrant(pendingId);
    } catch {
      // Discard is best-effort; the server also expires the grant after 10 minutes.
    }
    onClosed();
  };

  if (preview.loading && !preview.data) return <Card title="Confirm Gmail connection"><Loading /></Card>;
  if (preview.error) {
    if (preview.error.status === 404 || preview.error.status === 503 || preview.error.code === 'UNCONFIGURED') return null;
    return (
      <Card title="Confirm Gmail connection">
        <div className="flex flex-col gap-3">
          <ErrorState error={preview.error} onRetry={preview.reload} title="Could not check the Gmail sign-in" />
          <div><Button loading={action.busy === 'cancel'} onClick={cancel}>Cancel</Button></div>
        </div>
      </Card>
    );
  }

  const address = preview.data?.emailAddress ?? '';
  const account = user?.email ?? '';
  return (
    <Card title="Confirm Gmail connection">
      <div className="flex flex-col gap-4">
        <p className="flex items-start gap-2 text-sm text-slate-200">
          <MailCheck className="mt-0.5 h-4 w-4 shrink-0 text-info" aria-hidden="true" />
          <span data-testid="pending-question" className="min-w-0 [overflow-wrap:anywhere]">
            Connect Gmail <strong><bdi>{stripBidi(address)}</bdi></strong> to your PhantomX account (<bdi>{stripBidi(account)}</bdi>)?
          </span>
        </p>
        <p className="text-xs text-slate-500">
          Only continue if you just started Connect Gmail yourself. If you did not, press Cancel.
          {hasConnection && ' This replaces your current mailbox connection.'}
        </p>
        {action.error && <ErrorState error={action.error} title="Could not connect Gmail" />}
        <div className="flex gap-2">
          <Button variant="primary" loading={action.busy === 'confirm'} disabled={action.busy === 'cancel'} onClick={confirm}>Connect</Button>
          <Button loading={action.busy === 'cancel'} disabled={action.busy === 'confirm'} onClick={cancel}>Cancel</Button>
        </div>
      </div>
    </Card>
  );
}
