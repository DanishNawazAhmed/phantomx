// Gemini (Phase 6): helpers shared by the Threat Intel, IOC Explorer, Assistant, Reports and Settings pages.
import { useId } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../../services/api.js';
import { useApi } from '../../hooks/useApi.js';
import { Badge, Button, Field, Select } from '../ui.jsx';
import { label, stripBidi } from '../../lib/format.js';

export const OBJECT_ID = /^[a-f0-9]{24}$/i;

/** Returns the id when it is a valid 24-hex ObjectId, else null. */
export const validObjectId = (v) => (typeof v === 'string' && OBJECT_ID.test(v) ? v : null);

/**
 * Display-only defang for free text that may quote a live indicator
 * (http → hxxp, dots in domains and IPv4 → [.], @ in emails → [@]).
 * The server's own defangedValue is preferred whenever it exists.
 */
export function defangText(s) {
  if (s === null || s === undefined) return s;
  return String(s)
    .replace(/\b(h)(tt)(ps?):\/\//gi, (_m, h, _t, p) => `${h}xx${p}://`)
    .replace(/\b(ftp|ws|wss):\/\//gi, (_m, p) => `${p}[:]//`)
    .replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, '$1[.]$2[.]$3[.]$4')
    .replace(/([a-z0-9._%+-])@([a-z0-9-]+\.)/gi, '$1[@]$2')
    .replace(/\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})\b/gi, (m) => m.replace(/\./g, '[.]'));
}

const SHORT = 70;
const shorten = (s, n = SHORT) => (s && s.length > n ? `${s.slice(0, n - 1)}…` : s);

/** Plain-text label for <option> (no <bdi> allowed there): bidi controls are stripped and the subject comes last (D-03). */
export function investigationLabel(inv) {
  return `${inv.incidentId ?? inv.id} · ${shorten(stripBidi(inv.subject)) || '(no subject)'}`;
}

/** Investigation picker for the Assistant and Reports pages (newest 100 investigations). */
export function InvestigationSelect({ value, onChange, label: fieldLabel = 'Investigation', hint }) {
  const id = useId();
  const { data, error, loading, reload } = useApi((signal) => api.listInvestigations({ limit: 100 }, { signal }), []);
  const items = data?.items ?? [];
  const options = items.map((inv) => ({ value: inv.id, label: investigationLabel(inv) }));
  if (value && !loading && !items.some((i) => i.id === value)) options.unshift({ value, label: `Investigation …${value.slice(-6)}` });
  const placeholder = loading && !data ? 'Loading investigations…' : items.length || value ? 'Choose an investigation' : 'No investigations yet';

  return (
    <Field
      id={id}
      label={fieldLabel}
      error={error ? `Could not load investigations: ${error.message}` : undefined}
      hint={
        hint ??
        (!loading && !error && !items.length ? (
          <>No investigations yet. <Link className="text-info hover:underline" to="/analyze">Analyze an email</Link> first.</>
        ) : undefined)
      }
    >
      <div className="flex gap-2">
        <Select
          id={id}
          value={value ?? ''}
          onChange={(e) => onChange(e.target.value || null)}
          options={options}
          placeholder={placeholder}
          disabled={loading && !data}
        />
        {error && <Button size="sm" onClick={reload}>Retry</Button>}
      </div>
    </Field>
  );
}

/** Link(s) to investigations by id, never more than `max` shown. */
export function InvestigationLinks({ ids = [], max = 3 }) {
  if (!ids.length) return <span className="text-slate-500">—</span>;
  const shown = ids.slice(0, max);
  return (
    <span className="flex flex-wrap gap-x-2 gap-y-1">
      {shown.map((id) => (
        <Link key={id} to={`/investigations/${id}`} className="font-mono text-xs text-info hover:underline" aria-label={`Open investigation ${id}`}>
          #{String(id).slice(-6)}
        </Link>
      ))}
      {ids.length > max && <span className="text-xs text-slate-500">+{ids.length - max} more</span>}
    </span>
  );
}

const TI_STATUS_TONE = { ok: 'safe', not_found: 'neutral', rate_limited: 'moderate', unavailable: 'moderate', unconfigured: 'neutral', error: 'high' };
const RATE_REASON = {
  daily_budget: 'Daily deployment budget reached',
  user_daily_budget: 'Your daily lookup budget reached'
};

/** TI record status with the reason for non-ok states. Never shows a "cached" flag. */
export function TiStatus({ status, stats }) {
  let reason = null;
  if (status === 'rate_limited') reason = RATE_REASON[stats?.reason] ?? 'Provider rate limit reached';
  else if (status === 'unavailable') reason = 'Provider did not answer; verdict unknown';
  else if (status === 'unconfigured') reason = 'No API key on the server';
  else if (status === 'error') reason = 'Lookup failed; verdict unknown';
  return (
    <span className="flex flex-col items-start gap-1">
      <Badge tone={TI_STATUS_TONE[status] ?? 'neutral'}>{label(status)}</Badge>
      {reason && <span className="text-xs text-slate-500">{reason}</span>}
    </span>
  );
}

/** Short "key: value" summary of a provider stats object (one level deep, defanged). */
export function statsSummary(stats) {
  if (!stats || typeof stats !== 'object') return '';
  const parts = [];
  const add = (k, v) => {
    if (parts.length >= 6) return;
    if (typeof v === 'number' || typeof v === 'boolean' || (typeof v === 'string' && v.length <= 80)) parts.push(`${k}: ${v}`);
  };
  for (const [k, v] of Object.entries(stats)) {
    if (k === 'reason' || k === 'cached') continue;
    if (v && typeof v === 'object' && !Array.isArray(v)) for (const [k2, v2] of Object.entries(v)) add(k2, v2);
    else add(k, v);
  }
  return defangText(parts.join(' · '));
}

/** Pretty error text for a failed mutation (429 and validation details handled). */
export function errorText(error) {
  if (!error) return '';
  if (error.status === 429) return 'Too many requests. Wait a few minutes and try again.';
  return error.message || 'Request failed';
}

/** Validation details from a 400 response, as plain strings. */
export function detailLines(error) {
  if (!error || error.status !== 400 || !Array.isArray(error.details)) return [];
  return error.details.map((d) => (d.path ? `${String(d.path).replace(/^body\./, '')}: ${d.message}` : d.message)).filter(Boolean);
}
