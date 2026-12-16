// Gemini (Phase 7): triage queue for Page 11. Email data is rendered as plain text only; no link targets come from a message.
import { Fragment, useId, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Microscope } from 'lucide-react';
import { api } from '../../services/api.js';
import { useAuth } from '../../auth/AuthContext.jsx';
import { Badge, Button, ErrorState, RiskBadge, Table, Td, Th, Toggle, Mono } from '../ui.jsx';
import { authTone, defangText, formatDate, label } from '../../lib/format.js';
import { CONSENT_COPY } from '../../pages/Analyze.jsx';

/** Removes Unicode bidi embedding/override/isolate controls (U+202A–202E, U+2066–2069) that can visually reorder text. */
// eslint-disable-next-line no-misleading-character-class
const BIDI_CONTROLS = /[\u202A-\u202E\u2066-\u2069]/g;
export const stripBidi = (s) => (s === null || s === undefined ? s : String(s).replace(BIDI_CONTROLS, ''));

const SKIPPED = {
  too_large: 'Skipped (too large)',
  parse_failed: 'Skipped (could not parse)',
  deferred: 'Not checked yet (sync size limit). Use Deep Investigate or sync again.'
};
// Deferred rows went over the per-sync byte budget (interfaces.md §2c): not triaged locally, but Deep Investigate works.
const CAN_INVESTIGATE_SKIPPED = new Set(['deferred']);

function AuthBadges({ auth }) {
  return (
    <span className="flex flex-wrap gap-1">
      {[['SPF', auth?.spf], ['DKIM', auth?.dkim], ['DMARC', auth?.dmarc]].map(([name, result]) => (
        <Badge key={name} tone={authTone(result)} title={`${name}: ${label(result ?? 'none')}`}>
          {name} {result ? label(result).toLowerCase() : 'none'}
        </Badge>
      ))}
    </span>
  );
}

function InvestigatePanel({ message, onCancel, onMailboxError }) {
  const { user } = useAuth();
  const navigate = useNavigate();
  const id = useId();
  const [consent, setConsent] = useState(Boolean(user?.settings?.externalLookupDefault));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const start = async () => {
    setBusy(true);
    setError(null);
    try {
      const { investigation } = await api.investigateTriaged(message.externalMessageId, { folder: message.folder, externalLookupConsent: consent });
      navigate(`/investigations/${investigation.id}`);
    } catch (err) {
      setBusy(false);
      if (!onMailboxError?.(err)) setError(err);
    }
  };

  return (
    <div className="flex flex-col gap-3 rounded border border-info/40 bg-info/5 p-3" role="region" aria-label="Deep Investigate">
      <p className="text-sm text-slate-200">
        Run the full analysis on this message. PhantomX downloads it again from your mailbox; it is not stored raw.
      </p>
      <Toggle id={id} checked={consent} onChange={setConsent} label="Allow threat-intel lookups and Gemini AI analysis" description={CONSENT_COPY} />
      {error && <ErrorState error={error} title="Could not start the investigation" />}
      <div className="flex flex-wrap gap-2">
        <Button variant="primary" icon={Microscope} loading={busy} onClick={start}>Start investigation</Button>
        <Button variant="ghost" onClick={onCancel} disabled={busy}>Cancel</Button>
      </div>
    </div>
  );
}

export function TriageTable({ items, onMailboxError }) {
  const [open, setOpen] = useState(null);
  return (
    <Table>
      <thead>
        <tr>
          <Th>Sender</Th>
          <Th>Subject</Th>
          <Th>Authentication</Th>
          <Th>Local risk</Th>
          <Th>Detections</Th>
          <Th>Received</Th>
          <Th><span className="sr-only">Action</span></Th>
        </tr>
      </thead>
      <tbody>
        {items.map((m) => {
          const skipped = Boolean(m.skippedReason);
          const detections = m.localDetections ?? [];
          const isOpen = open === m.id;
          return (
            <Fragment key={m.id}>
              <tr data-testid="triage-row">
                <Td className="max-w-[14rem]">
                  {m.sender?.name && <span className="block truncate text-slate-200"><bdi>{stripBidi(m.sender.name)}</bdi></span>}
                  <Mono className="text-slate-400">{m.sender?.address ? <bdi>{stripBidi(defangText(m.sender.address))}</bdi> : '—'}</Mono>
                </Td>
                <Td className="max-w-xs"><span className="break-words">{m.subject ? <bdi>{stripBidi(m.subject)}</bdi> : '(no subject)'}</span></Td>
                <Td><AuthBadges auth={m.authSummary} /></Td>
                <Td>
                  {skipped
                    ? <span className="text-xs text-slate-500">{SKIPPED[m.skippedReason] ?? 'Skipped'}</span>
                    : <RiskBadge level={m.localRiskLevel} score={m.localRiskScore} />}
                </Td>
                <Td className="text-xs" title={detections.map((d) => d.name).join(', ') || undefined}>
                  {skipped ? '—' : detections.length}
                </Td>
                <Td className="whitespace-nowrap text-xs">{m.receivedAt ? formatDate(m.receivedAt) : '—'}</Td>
                <Td className="whitespace-nowrap text-right">
                  {skipped && !CAN_INVESTIGATE_SKIPPED.has(m.skippedReason) ? null : m.linkedInvestigationId ? (
                    <Link to={`/investigations/${m.linkedInvestigationId}`} className="text-xs text-info hover:underline">Open investigation</Link>
                  ) : (
                    <Button size="sm" icon={Microscope} aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : m.id)}>Deep Investigate</Button>
                  )}
                </Td>
              </tr>
              {isOpen && (
                <tr>
                  <td colSpan={7} className="border-b border-line/60 px-3 py-3">
                    <InvestigatePanel message={m} onCancel={() => setOpen(null)} onMailboxError={onMailboxError} />
                  </td>
                </tr>
              )}
            </Fragment>
          );
        })}
      </tbody>
    </Table>
  );
}
