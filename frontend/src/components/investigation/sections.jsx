import { Fragment, useState } from 'react';
import { Link } from 'react-router-dom';
import { CheckCircle2, ExternalLink, Info, Save, XCircle } from 'lucide-react';
import { api } from '../../services/api.js';
import { Badge, Button, EmptyState, Field, Iso, Mono, Notice, Table, Td, TextArea, Th, cx } from '../ui.jsx';
import {
  FEEDBACK_LABELS, addr, authTone, defangText, feedbackTone, formatBytes, formatDate, label, severityTone, stripBidi, verdictTone
} from '../../lib/format.js';

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, moderate: 2, low: 3, info: 4 };

/* ---------------- Headers & authentication ---------------- */

function AuthRow({ name, r }) {
  return (
    <tr>
      <Td className="font-medium text-slate-200">{name}</Td>
      <Td><Badge tone={authTone(r?.result)}>{label(r?.result ?? 'unknown')}</Badge></Td>
      <Td><Mono><Iso>{r?.domain}</Iso>{r?.selector ? <> (s=<Iso>{r.selector}</Iso>)</> : ''}{r?.policy ? <> · p=<Iso>{r.policy}</Iso></> : ''}</Mono></Td>
      <Td className="max-w-md"><Mono className="text-slate-400"><Iso>{r?.evidence}</Iso></Mono></Td>
    </tr>
  );
}

function Aligned({ name, value }) {
  const Icon = value === true ? CheckCircle2 : value === false ? XCircle : Info;
  const cls = value === true ? 'text-emerald-400' : value === false ? 'text-red-400' : 'text-slate-500';
  return (
    <li className="flex items-center gap-2 text-sm">
      <Icon className={cx('h-4 w-4', cls)} aria-hidden="true" />
      <span className="text-slate-300">{name}</span>
      <span className="text-xs text-slate-500">{value === true ? 'aligned' : value === false ? 'not aligned' : 'n/a'}</span>
    </li>
  );
}

export function HeadersAuthTab({ inv }) {
  const a = inv.authResults ?? {};
  const e = inv.email ?? {};
  const hops = inv.headers?.receivedHops ?? [];
  const raw = inv.headers?.raw ?? [];
  return (
    <div className="flex flex-col gap-6">
      <Notice tone="info">{a.disclaimer || 'Header-Observed (Unverified Independently)'}: results are read from the Authentication-Results headers, not re-verified by PhantomX.</Notice>
      <section aria-labelledby="h-auth">
        <h3 id="h-auth" className="mb-2 text-sm font-semibold text-slate-200">SPF / DKIM / DMARC</h3>
        <Table>
          <thead><tr><Th>Check</Th><Th>Result</Th><Th>Domain</Th><Th>Evidence</Th></tr></thead>
          <tbody>
            <AuthRow name="SPF" r={a.spf} />
            {(a.dkim?.length ? a.dkim : [null]).map((d, i) => <AuthRow key={i} name={a.dkim?.length > 1 ? `DKIM #${i + 1}` : 'DKIM'} r={d} />)}
            <AuthRow name="DMARC" r={a.dmarc} />
          </tbody>
        </Table>
        <ul className="mt-3 flex flex-wrap gap-x-6 gap-y-1">
          <Aligned name="Return-Path ↔ From" value={a.alignment?.returnPathAligned} />
          <Aligned name="DKIM ↔ From" value={a.alignment?.dkimAligned} />
          <Aligned name="Reply-To ↔ From" value={a.alignment?.replyToAligned} />
        </ul>
      </section>

      <section aria-labelledby="h-meta">
        <h3 id="h-meta" className="mb-2 text-sm font-semibold text-slate-200">Envelope</h3>
        <dl className="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-[8rem_minmax(0,1fr)]">
          <dt className="text-slate-500">From</dt><dd className="break-words text-slate-200"><Iso>{e.from ? addr(e.from) : null}</Iso></dd>
          <dt className="text-slate-500">To</dt><dd className="break-words text-slate-200">{(e.to ?? []).length ? e.to.map((t, i) => <Fragment key={i}>{i > 0 && ', '}<Iso>{addr(t)}</Iso></Fragment>) : '—'}</dd>
          <dt className="text-slate-500">Reply-To</dt><dd className="break-words text-slate-200"><Iso>{e.replyTo?.address ? addr(e.replyTo) : null}</Iso></dd>
          <dt className="text-slate-500">Return-Path</dt><dd className="break-words text-slate-200"><Iso>{e.returnPath?.address}</Iso></dd>
          <dt className="text-slate-500">Date</dt><dd className="text-slate-200">{formatDate(e.date)}</dd>
          <dt className="text-slate-500">Message-ID</dt><dd><Mono><Iso>{e.messageId}</Iso></Mono></dd>
        </dl>
      </section>

      <section aria-labelledby="h-hops">
        <h3 id="h-hops" className="mb-2 text-sm font-semibold text-slate-200">Received hops ({hops.length})</h3>
        {hops.length ? (
          <Table>
            <thead><tr><Th>#</Th><Th>From</Th><Th>By</Th><Th>IP</Th><Th>Date</Th></tr></thead>
            <tbody>
              {hops.map((h) => (
                <tr key={h.index}>
                  <Td className="font-mono text-xs">{h.index}</Td>
                  <Td><Mono><Iso>{h.from}</Iso></Mono></Td>
                  <Td><Mono><Iso>{h.by}</Iso></Mono></Td>
                  <Td><Mono><Iso>{h.ip}</Iso></Mono></Td>
                  <Td className="whitespace-nowrap text-xs">{formatDate(h.date)}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        ) : <p className="text-sm text-slate-500">No Received headers.</p>}
      </section>

      <details className="rounded border border-line bg-panel-2">
        <summary className="cursor-pointer px-3 py-2 text-sm font-medium text-slate-200 max-lg:py-2.5">Raw headers ({raw.length})</summary>
        <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-words border-t border-line p-3 font-mono text-xs text-slate-400">
          {raw.map((h, i) => <Fragment key={i}>{i > 0 && '\n'}<bdi>{stripBidi(`${h.key}: ${h.value}`)}</bdi></Fragment>)}
        </pre>
      </details>
    </div>
  );
}

/* ---------------- Detections ---------------- */

function EvidenceView({ evidence }) {
  if (evidence === null || evidence === undefined || evidence === '') return null;
  if (typeof evidence !== 'object') return <Mono className="text-slate-400"><Iso>{defangText(evidence)}</Iso></Mono>;
  return (
    <dl className="mt-1 grid gap-x-3 gap-y-0.5 text-xs sm:grid-cols-[10rem_minmax(0,1fr)]">
      {Object.entries(evidence).map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-slate-500"><Iso>{k}</Iso></dt>
          <dd className="break-all font-mono text-slate-400"><Iso>{defangText(typeof v === 'object' ? JSON.stringify(v) : String(v))}</Iso></dd>
        </div>
      ))}
    </dl>
  );
}

export function DetectionsTab({ detections = [] }) {
  if (!detections.length) return <EmptyState icon={CheckCircle2} title="No rules triggered">None of the deterministic detection rules matched this email.</EmptyState>;
  const sorted = [...detections].sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9) || (b.weight ?? 0) - (a.weight ?? 0));
  return (
    <ul className="flex flex-col gap-3">
      {sorted.map((d, i) => (
        <li key={`${d.ruleId}-${i}`} className="rounded border border-line bg-panel-2 p-3">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={severityTone(d.severity)}>{label(d.severity)}</Badge>
            <span className="font-mono text-xs text-slate-500">{d.ruleId}</span>
            <span className="text-sm font-medium text-slate-200">{d.name}</span>
            <span className="ml-auto text-xs text-slate-500">{label(d.category)} · weight {d.weight}</span>
          </div>
          {d.description && <p className="mt-1 text-sm text-slate-400">{d.description}</p>}
          <EvidenceView evidence={d.evidence} />
        </li>
      ))}
    </ul>
  );
}

/* ---------------- IOCs ---------------- */

export function IocsTab({ inv }) {
  const iocs = inv.iocs ?? [];
  const urls = inv.email?.urls ?? [];
  const atts = inv.email?.attachments ?? [];
  return (
    <div className="flex flex-col gap-6">
      <section aria-labelledby="h-iocs">
        <div className="mb-2 flex items-center justify-between">
          <h3 id="h-iocs" className="text-sm font-semibold text-slate-200">Extracted indicators ({iocs.length})</h3>
          <Link to={`/iocs?investigationId=${inv.id}`} className="text-xs text-info hover:underline">Open in IOC Explorer</Link>
        </div>
        {iocs.length ? (
          <Table>
            <thead><tr><Th>Indicator (defanged)</Th><Th>Type</Th><Th>Source</Th><Th>Reputation</Th><Th>Confidence</Th><Th>Evidence</Th></tr></thead>
            <tbody>
              {iocs.map((i) => (
                <tr key={i.id}>
                  <Td className="max-w-xs"><Mono><Iso>{i.defangedValue}</Iso></Mono></Td>
                  <Td className="text-xs">{label(i.type)}</Td>
                  <Td className="text-xs">{label(i.sourceLocation)}</Td>
                  <Td><Badge tone={verdictTone(i.reputationStatus)}>{label(i.reputationStatus)}</Badge></Td>
                  <Td className="text-xs">{label(i.confidence)}</Td>
                  <Td className="max-w-xs text-xs text-slate-400"><Iso fallback="">{defangText(i.evidence)}</Iso></Td>
                </tr>
              ))}
            </tbody>
          </Table>
        ) : <p className="text-sm text-slate-500">No indicators extracted.</p>}
      </section>

      {urls.length > 0 && (
        <section aria-labelledby="h-urls">
          <h3 id="h-urls" className="mb-2 text-sm font-semibold text-slate-200">Links in the body ({urls.length})</h3>
          <ul className="flex flex-col gap-2">
            {urls.map((u, i) => (
              <li key={i} className="rounded border border-line bg-panel-2 px-3 py-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Mono><Iso>{defangText(u.href)}</Iso></Mono>
                  {u.mismatch && <Badge tone="high">Text/target mismatch</Badge>}
                </div>
                {u.displayText && u.displayText !== u.href && <p className="mt-0.5 text-xs text-slate-500">Shown as: <span className="font-mono"><Iso>{defangText(u.displayText)}</Iso></span></p>}
              </li>
            ))}
          </ul>
        </section>
      )}

      {atts.length > 0 && (
        <section aria-labelledby="h-atts">
          <h3 id="h-atts" className="mb-2 text-sm font-semibold text-slate-200">Attachments ({atts.length})</h3>
          <Table>
            <thead><tr><Th>Filename</Th><Th>Type</Th><Th>Size</Th><Th>SHA-256</Th></tr></thead>
            <tbody>
              {atts.map((a, i) => (
                <tr key={i}>
                  <Td><Mono><Iso fallback="(unnamed)">{a.filename}</Iso></Mono></Td>
                  <Td className="text-xs"><Iso>{a.contentType}</Iso></Td>
                  <Td className="whitespace-nowrap text-xs">{formatBytes(a.size)}</Td>
                  <Td className="max-w-xs"><Mono className="text-slate-400">{a.sha256}</Mono></Td>
                </tr>
              ))}
            </tbody>
          </Table>
          <p className="mt-2 text-xs text-slate-500">Attachments are hashed only; they are never opened or executed.</p>
        </section>
      )}
    </div>
  );
}

/* ---------------- Threat intelligence ---------------- */

function statsSummary(r) {
  const s = r.stats ?? {};
  if (r.status === 'rate_limited' && s.reason) return s.reason === 'user_daily_budget' ? 'your daily lookup limit reached' : s.reason === 'daily_budget' ? 'daily provider budget reached' : String(s.reason);
  const parts = [];
  for (const [k, v] of Object.entries(s)) {
    if (v === null || v === undefined || typeof v === 'object') continue;
    parts.push(`${k}: ${v}`);
    if (parts.length >= 5) break;
  }
  return parts.join(' · ');
}

export function ThreatIntelTab({ inv }) {
  const ti = inv.threatIntel ?? [];
  const b = inv.tiBudget ?? {};
  const noConsent = (b.skipped ?? []).some((s) => s.reason === 'no_consent') || inv.externalLookupConsent === false;
  const skipped = (b.skipped ?? []).filter((s) => s.reason !== 'no_consent');
  if (noConsent && !ti.length) {
    return <EmptyState icon={Info} title="Threat-intel lookups were skipped">This investigation was run without external-lookup consent, so no indicator was sent to VirusTotal, URLhaus or AbuseIPDB. You can look up single indicators on the Threat Intelligence page.</EmptyState>;
  }
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap gap-2 text-xs">
        <Badge tone="info">VirusTotal calls: {b.virusTotalUsed ?? 0}</Badge>
        <Badge tone="info">URLhaus calls: {b.urlhausUsed ?? 0}</Badge>
        <Badge tone="info">AbuseIPDB calls: {b.abuseIpdbUsed ?? 0}</Badge>
      </div>
      {ti.length ? (
        <Table>
          <thead><tr><Th>Provider</Th><Th>Indicator</Th><Th>Type</Th><Th>Status</Th><Th>Verdict</Th><Th>Details</Th><Th>Checked</Th></tr></thead>
          <tbody>
            {ti.map((r, i) => (
              <tr key={i}>
                <Td className="text-xs">{label(r.provider)}</Td>
                <Td className="max-w-xs"><Mono><Iso>{defangText(r.indicator)}</Iso></Mono></Td>
                <Td className="text-xs">{label(r.indicatorType)}</Td>
                <Td><Badge tone={r.status === 'ok' ? 'safe' : r.status === 'not_found' ? 'neutral' : 'moderate'}>{label(r.status)}</Badge></Td>
                <Td><Badge tone={verdictTone(r.verdict)}>{label(r.verdict)}</Badge></Td>
                <Td className="max-w-xs text-xs text-slate-400">{statsSummary(r) || '—'}</Td>
                <Td className="whitespace-nowrap text-xs">{formatDate(r.checkedAt)}</Td>
              </tr>
            ))}
          </tbody>
        </Table>
      ) : <p className="text-sm text-slate-500">No provider results.</p>}
      {skipped.length > 0 && (
        <details className="rounded border border-line bg-panel-2">
          <summary className="cursor-pointer px-3 py-2 text-sm text-slate-300 max-lg:py-2.5">Not looked up ({skipped.length})</summary>
          <ul className="border-t border-line p-3 text-xs">
            {skipped.map((s, i) => <li key={i} className="py-0.5"><Mono><Iso>{defangText(s.indicator)}</Iso></Mono> <span className="text-slate-500">· {label(s.reason)}</span></li>)}
          </ul>
        </details>
      )}
      <p className="text-xs text-slate-500">Errors, timeouts and rate limits are always shown as unknown, never clean.</p>
    </div>
  );
}

/* ---------------- MITRE ATT&CK ---------------- */

export function mitreUrl(id) {
  const m = /^T(\d{4})(?:\.(\d{3}))?$/.exec(String(id ?? ''));
  return m ? `https://attack.mitre.org/techniques/T${m[1]}/${m[2] ? `${m[2]}/` : ''}` : null;
}

export function MitreTab({ mappings = [] }) {
  if (!mappings.length) return <EmptyState title="No ATT&CK techniques mapped">No technique had enough supporting evidence.</EmptyState>;
  const confTone = { high: 'high', medium: 'moderate', low: 'info' };
  return (
    <div className="grid gap-3 md:grid-cols-2">
      {mappings.map((m) => {
        const url = mitreUrl(m.techniqueId);
        return (
          <article key={m.techniqueId} className="rounded border border-line bg-panel-2 p-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-sm text-info">{m.techniqueId}</span>
              <span className="text-sm font-medium text-slate-200">{m.name}</span>
              <Badge tone={confTone[m.confidence] ?? 'neutral'} className="ml-auto">{label(m.confidence)} confidence</Badge>
            </div>
            <p className="mt-0.5 text-xs text-slate-500">Tactic: {m.tactic}</p>
            {m.explanation && <p className="mt-2 text-sm text-slate-400"><Iso>{m.explanation}</Iso></p>}
            {m.supportingEvidence?.length > 0 && (
              <ul className="mt-2 list-disc pl-5 text-xs text-slate-400">
                {m.supportingEvidence.map((s, i) => <li key={i} className="break-words"><Iso>{defangText(s)}</Iso></li>)}
              </ul>
            )}
            {url && (
              <a href={url} target="_blank" rel="noopener noreferrer" className="mt-2 inline-flex items-center gap-1 text-xs text-info hover:underline">
                MITRE ATT&CK reference <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </a>
            )}
          </article>
        );
      })}
    </div>
  );
}

/* ---------------- AI summary ---------------- */

const AI_STATUS_COPY = {
  skipped_no_consent: 'AI analysis was skipped because the investigation was run without external-lookup consent. The risk score comes from deterministic forensics only.',
  unconfigured: 'Gemini is not configured on this server (no API key). The risk score comes from deterministic forensics only.',
  unavailable: 'Gemini was unavailable for this investigation. The risk score comes from deterministic forensics only.'
};

function List({ title, items }) {
  if (!items?.length) return null;
  return (
    <div>
      <h4 className="mb-1 text-xs font-semibold uppercase tracking-wider text-slate-500">{title}</h4>
      <ul className="list-disc pl-5 text-sm text-slate-300">{items.map((x, i) => <li key={i} className="break-words"><Iso>{defangText(x)}</Iso></li>)}</ul>
    </div>
  );
}

export function AiSummaryTab({ ai }) {
  if (!ai || ai.status !== 'completed' || !ai.result) {
    return (
      <EmptyState icon={Info} title={`AI analysis: ${label(ai?.status ?? 'unavailable')}`}>
        {AI_STATUS_COPY[ai?.status] ?? AI_STATUS_COPY.unavailable}
        {ai?.reason ? ` Reason: ${label(ai.reason)}.` : ''}
      </EmptyState>
    );
  }
  const r = ai.result;
  return (
    <div className="flex flex-col gap-4">
      <Notice tone="info">AI interpretation by {ai.model || 'Gemini'}: a hypothesis to guide the analyst, not evidence. It cannot change the deterministic score beyond its ±10 modifier ({ai.confidenceModifier > 0 ? '+' : ''}{ai.confidenceModifier ?? 0} applied).</Notice>
      {r.summary && <p className="whitespace-pre-wrap text-sm text-slate-200"><Iso>{defangText(r.summary)}</Iso></p>}
      <dl className="grid gap-3 text-sm sm:grid-cols-2">
        {r.impersonationAssessment && <div><dt className="text-xs uppercase tracking-wider text-slate-500">Impersonation</dt><dd className="text-slate-300"><Iso>{defangText(r.impersonationAssessment)}</Iso></dd></div>}
        {r.likelyObjective && <div><dt className="text-xs uppercase tracking-wider text-slate-500">Likely objective</dt><dd className="text-slate-300"><Iso>{defangText(r.likelyObjective)}</Iso></dd></div>}
      </dl>
      <div className="grid gap-4 md:grid-cols-2">
        <List title="Phishing indicators" items={r.phishingIndicators} />
        <List title="Social-engineering techniques" items={r.socialEngineeringTechniques} />
        <List title="BEC indicators" items={r.becIndicators} />
        <List title="Evidence vs hypothesis" items={r.evidenceVsHypothesisNotes} />
        <List title="Recommended investigation steps" items={r.recommendedInvestigationSteps} />
        <List title="Recommended containment" items={r.recommendedContainmentActions} />
      </div>
      {r.mitreMappings?.length > 0 && (
        <div>
          <h4 className="mb-1 text-xs font-semibold uppercase tracking-wider text-slate-500">AI-suggested techniques (allow-listed)</h4>
          <ul className="text-sm text-slate-300">{r.mitreMappings.map((m, i) => <li key={i}><span className="font-mono text-info">{m.techniqueId}</span> · <Iso fallback="">{m.rationale}</Iso></li>)}</ul>
        </div>
      )}
      {ai.unverifiedIocsDropped?.length > 0 && (
        <Notice tone="moderate">Dropped {ai.unverifiedIocsDropped.length} indicator(s) the AI mentioned that were not found in the email: <Iso>{ai.unverifiedIocsDropped.map(defangText).join(', ')}</Iso></Notice>
      )}
    </div>
  );
}

/* ---------------- Analyst feedback ---------------- */

const FEEDBACK_HELP = {
  confirmed_phishing: 'Malicious or phishing: confirmed by the analyst.',
  false_positive: 'PhantomX flagged it, but it is not malicious.',
  legitimate: 'Benign email.',
  needs_investigation: 'Undecided; escalate or revisit.'
};

export function FeedbackTab({ inv, onSaved }) {
  const [labelValue, setLabel] = useState(inv.feedback?.label ?? '');
  const [notes, setNotes] = useState(inv.feedback?.notes ?? '');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);
  const [saved, setSaved] = useState(false);

  const save = async (e) => {
    e.preventDefault();
    if (!labelValue) { setError({ message: 'Choose a verdict.' }); return; }
    setSaving(true); setError(null); setSaved(false);
    try {
      const body = { label: labelValue, ...(notes.trim() ? { notes: notes.trim() } : {}) };
      const { feedback } = await api.setFeedback(inv.id, body);
      onSaved(feedback);
      setSaved(true);
    } catch (err) { setError(err); }
    finally { setSaving(false); }
  };

  return (
    <form onSubmit={save} className="flex max-w-2xl flex-col gap-4">
      {inv.feedback?.labeledAt && (
        <p className="text-sm text-slate-400">Current verdict: <Badge tone={feedbackTone(inv.feedback.label)}>{label(inv.feedback.label)}</Badge> <span className="text-xs">· {formatDate(inv.feedback.labeledAt)}</span></p>
      )}
      <fieldset>
        <legend className="mb-2 text-xs font-medium text-slate-300">Analyst verdict</legend>
        <div className="grid gap-2 sm:grid-cols-2">
          {FEEDBACK_LABELS.map((l) => (
            <label key={l} className={cx('flex cursor-pointer items-start gap-2 rounded border p-3 text-sm', labelValue === l ? 'border-info bg-info/10' : 'border-line bg-panel-2 hover:border-slate-500')}>
              <input type="radio" name="verdict" value={l} checked={labelValue === l} onChange={() => { setLabel(l); setSaved(false); }} className="mt-0.5 accent-blue-500" />
              <span><span className="block font-medium text-slate-200">{label(l)}</span><span className="block text-xs text-slate-500">{FEEDBACK_HELP[l]}</span></span>
            </label>
          ))}
        </div>
      </fieldset>
      <Field label="Notes (optional)" id="fb-notes" hint={`${notes.length} / 4000`}>
        <TextArea id="fb-notes" rows={4} maxLength={4000} value={notes} onChange={(e) => { setNotes(e.target.value); setSaved(false); }} className="font-sans" />
      </Field>
      {error && <Notice tone="high" role="alert">{error.message}</Notice>}
      {saved && <Notice tone="safe" role="status">Verdict saved. Dashboard metrics now include it.</Notice>}
      <div><Button type="submit" variant="primary" icon={Save} loading={saving}>Save verdict</Button></div>
    </form>
  );
}
