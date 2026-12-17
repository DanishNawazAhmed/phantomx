// Gemini (Phase 6): read-only preview of an incident report body (backend services/reports/buildReport.js).
// All text is rendered as plain text. IOCs and URLs arrive defanged from the server.
// Report strings can carry email-controlled text, so free-text values are bidi-isolated with <Iso> (D-03).
import { Link } from 'react-router-dom';
import { Badge, Iso, RiskBadge, Table, Th, Td, Mono } from '../ui.jsx';
import { label, authTone, severityTone, verdictTone, feedbackTone, formatDate, formatBytes } from '../../lib/format.js';
import { TiStatus } from './shared.jsx';

function Section({ title, children, note }) {
  return (
    <section className="flex flex-col gap-2">
      <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
      {note && <p className="text-xs text-slate-500">{note}</p>}
      {children}
    </section>
  );
}

function Lines({ items, empty = 'None.' }) {
  if (!items?.length) return <p className="text-sm text-slate-500">{empty}</p>;
  return (
    <ul className="flex list-disc flex-col gap-1 pl-5 text-sm text-slate-300">
      {items.map((s, i) => <li key={i} className="whitespace-pre-wrap break-words"><Iso fallback="">{s}</Iso></li>)}
    </ul>
  );
}

function KV({ rows }) {
  return (
    <dl className="grid gap-x-4 gap-y-2 text-sm sm:grid-cols-[10rem_minmax(0,1fr)]">
      {rows.filter(([, v]) => v !== undefined).map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-xs text-slate-500 sm:pt-0.5">{k}</dt>
          <dd className="break-words text-slate-300">{v === null || v === '' ? '—' : typeof v === 'string' ? <Iso>{v}</Iso> : v}</dd>
        </div>
      ))}
    </dl>
  );
}

const EVIDENCE_GROUPS = [
  { key: 'confirmedEvidence', title: 'Confirmed evidence', tone: 'border-safe/40', note: 'Facts observed in the email, rules and threat intelligence.' },
  { key: 'suspectedActivity', title: 'Suspected activity', tone: 'border-moderate/40', note: 'Scored assessments, MITRE mappings and AI hypotheses. Not verified.' },
  { key: 'unavailableData', title: 'Unavailable data', tone: 'border-line', note: 'What could not be checked. Missing data is not evidence of safety.' }
];

export function ReportPreview({ report: dto }) {
  const r = dto?.report ?? {};
  const meta = r.emailMetadata ?? {};
  const cls = r.classification ?? {};
  const ti = r.threatIntelSummary ?? {};
  const auth = r.authenticationTable ?? {};

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center gap-3">
        <span className="font-mono text-sm text-slate-200">{r.incidentId ?? dto?.incidentId}</span>
        <RiskBadge level={r.riskLevel ?? dto?.riskLevel} score={r.riskScore} />
        <span className="text-xs text-slate-500">Generated {formatDate(r.generatedAt ?? dto?.generatedAt)}</span>
        {dto?.investigationId && (
          <Link to={`/investigations/${dto.investigationId}`} className="text-xs text-info hover:underline max-lg:inline-flex max-lg:min-h-10 max-lg:items-center">Open investigation</Link>
        )}
      </div>

      <Section title="Classification">
        <KV rows={[
          ['Verdict', cls.verdict],
          ['Risk', `${label(cls.riskLevel ?? r.riskLevel)} (${cls.riskScore ?? r.riskScore ?? 0}/100)`],
          ['Analyst label', cls.analystLabel ? <Badge tone={feedbackTone(cls.analystLabel)}>{cls.analystLabelText ?? label(cls.analystLabel)}</Badge> : 'Not labelled'],
          ['Analyst notes', cls.analystNotes ? <span className="whitespace-pre-wrap"><Iso>{cls.analystNotes}</Iso></span> : undefined]
        ]} />
      </Section>

      <Section title="Email metadata">
        <KV rows={[
          ['Subject', meta.subject],
          ['From', meta.from],
          ['From domain', meta.fromDomain],
          ['To', meta.to?.length ? meta.to.join(', ') : null],
          ['Reply-To', meta.replyTo],
          ['Return-Path', meta.returnPath],
          ['Date', meta.date ? formatDate(meta.date) : null],
          ['Message-ID', meta.messageId ? <Mono><Iso>{meta.messageId}</Iso></Mono> : null],
          ['Size', Number.isFinite(meta.sizeBytes) ? formatBytes(meta.sizeBytes) : null],
          ['URLs found', meta.urlCount ?? 0],
          ['Source', label(meta.source)]
        ]} />
        {meta.attachments?.length > 0 && (
          <Table>
            <thead><tr><Th>Attachment</Th><Th>Type</Th><Th>Size</Th><Th>SHA-256</Th></tr></thead>
            <tbody>
              {meta.attachments.map((a, i) => (
                <tr key={i}>
                  <Td><Mono><Iso fallback="(unnamed)">{a.filename}</Iso></Mono></Td>
                  <Td className="text-xs"><Iso>{a.contentType}</Iso></Td>
                  <Td className="whitespace-nowrap text-xs">{Number.isFinite(a.size) ? formatBytes(a.size) : '—'}</Td>
                  <Td><Mono>{a.sha256 ?? '—'}</Mono></Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
        {meta.textBodyExcerpt && (
          <div>
            <p className="mb-1 text-xs text-slate-500">Body excerpt (plain text, defanged)</p>
            <p className="whitespace-pre-wrap break-words rounded border border-line bg-canvas p-3 font-mono text-xs text-slate-300"><Iso>{meta.textBodyExcerpt}</Iso></p>
          </div>
        )}
      </Section>

      <Section title="Score breakdown">
        {r.scoreBreakdown?.length ? (
          <Table>
            <thead><tr><Th>Factor</Th><Th>Category</Th><Th>Source</Th><Th>Points</Th><Th>Justification</Th></tr></thead>
            <tbody>
              {r.scoreBreakdown.map((s, i) => (
                <tr key={`${s.factorId}-${i}`}>
                  <Td><span className="block text-slate-200">{s.label}</span><Mono className="text-slate-500">{s.factorId}</Mono></Td>
                  <Td className="text-xs">{label(s.category)}</Td>
                  <Td className="text-xs">{label(s.source)}</Td>
                  <Td className="whitespace-nowrap font-mono text-xs">
                    {s.pointsApplied}{s.capApplied ? ` (of ${s.pointsRaw}, capped)` : ''}
                  </Td>
                  <Td className="text-xs text-slate-400"><Iso fallback="">{s.justification}</Iso></Td>
                </tr>
              ))}
            </tbody>
          </Table>
        ) : <p className="text-sm text-slate-500">No scoring factors.</p>}
      </Section>

      <Section title="Email authentication" note={auth.disclaimer}>
        {auth.rows?.length ? (
          <Table>
            <thead><tr><Th>Check</Th><Th>Result</Th><Th>Domain</Th><Th>Evidence</Th></tr></thead>
            <tbody>
              {auth.rows.map((row, i) => (
                <tr key={`${row.check}-${i}`}>
                  <Td className="whitespace-nowrap">{row.check}</Td>
                  <Td><Badge tone={authTone(row.result)}>{label(row.result)}</Badge>{row.policy && <span className="ml-2 text-xs text-slate-500">p=<Iso>{row.policy}</Iso></span>}</Td>
                  <Td>{row.domain ? <Mono><Iso>{row.domain}</Iso></Mono> : '—'}</Td>
                  <Td className="text-xs text-slate-400"><Iso fallback="">{row.evidence}</Iso></Td>
                </tr>
              ))}
            </tbody>
          </Table>
        ) : <p className="text-sm text-slate-500">No authentication data.</p>}
      </Section>

      <Section title="Detection findings">
        {r.detectionFindings?.length ? (
          <Table>
            <thead><tr><Th>Rule</Th><Th>Severity</Th><Th>Weight</Th><Th>Description</Th><Th>Evidence</Th></tr></thead>
            <tbody>
              {r.detectionFindings.map((d, i) => (
                <tr key={`${d.ruleId}-${i}`}>
                  <Td><span className="block text-slate-200">{d.name}</span><Mono className="text-slate-500">{d.ruleId}</Mono></Td>
                  <Td><Badge tone={severityTone(d.severity)}>{label(d.severity)}</Badge></Td>
                  <Td className="font-mono text-xs">{d.weight ?? '—'}</Td>
                  <Td className="text-xs">{d.description}</Td>
                  <Td className="text-xs text-slate-400"><span className="break-words"><Iso>{d.evidence}</Iso></span></Td>
                </tr>
              ))}
            </tbody>
          </Table>
        ) : <p className="text-sm text-slate-500">No rules matched.</p>}
      </Section>

      <Section title="Indicators of compromise" note="All values are defanged.">
        {r.iocs?.length ? (
          <Table>
            <thead><tr><Th>Value</Th><Th>Type</Th><Th>Found in</Th><Th>Reputation</Th><Th>Confidence</Th></tr></thead>
            <tbody>
              {r.iocs.map((i, n) => (
                <tr key={`${i.type}-${n}`}>
                  <Td className="max-w-xs"><Mono><Iso>{i.value}</Iso></Mono></Td>
                  <Td className="text-xs">{label(i.type)}</Td>
                  <Td className="text-xs">{label(i.sourceLocation)}</Td>
                  <Td><Badge tone={verdictTone(i.reputationStatus)}>{label(i.reputationStatus)}</Badge></Td>
                  <Td className="text-xs">{label(i.confidence)}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        ) : <p className="text-sm text-slate-500">No IOCs extracted.</p>}
      </Section>

      <Section title="Threat intelligence summary">
        {!ti.externalLookupConsent ? (
          <p className="text-sm text-slate-400">Not performed: the investigation was created without consent for external lookups.</p>
        ) : (
          <>
            <div className="flex flex-wrap gap-2">
              {['malicious', 'suspicious', 'clean', 'unknown'].map((v) => (
                <Badge key={v} tone={verdictTone(v)}>{label(v)}: {ti.verdictCounts?.[v] ?? 0}</Badge>
              ))}
            </div>
            <p className="text-xs text-slate-500">
              Lookups used: VirusTotal {ti.budget?.virusTotalUsed ?? 0}, URLhaus {ti.budget?.urlhausUsed ?? 0}, AbuseIPDB {ti.budget?.abuseIpdbUsed ?? 0}
              {ti.budget?.skipped?.length ? ` · ${ti.budget.skipped.length} indicator(s) skipped` : ''}
            </p>
            {ti.records?.length > 0 && (
              <Table>
                <thead><tr><Th>Indicator</Th><Th>Provider</Th><Th>Status</Th><Th>Verdict</Th></tr></thead>
                <tbody>
                  {ti.records.map((t, i) => (
                    <tr key={`${t.provider}-${i}`}>
                      <Td className="max-w-xs"><Mono><Iso>{t.indicator}</Iso></Mono><span className="block text-xs text-slate-500">{label(t.indicatorType)}</span></Td>
                      <Td className="text-xs">{label(t.provider)}</Td>
                      <Td><TiStatus status={t.status} stats={t.stats} /></Td>
                      <Td><Badge tone={verdictTone(t.verdict)}>{label(t.verdict)}</Badge></Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </>
        )}
      </Section>

      <Section title="MITRE ATT&CK mappings">
        {r.mitreMappings?.length ? (
          <ul className="flex flex-col gap-3">
            {r.mitreMappings.map((m, i) => (
              <li key={`${m.techniqueId}-${i}`} className="rounded border border-line bg-panel-2 p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Mono className="text-slate-200">{m.techniqueId}</Mono>
                  <span className="text-sm text-slate-200">{m.name}</span>
                  {m.tactic && <Badge>{m.tactic}</Badge>}
                  {m.confidence && <Badge tone="info">{label(m.confidence)} confidence</Badge>}
                </div>
                {m.explanation && <p className="mt-2 text-sm text-slate-400"><Iso>{m.explanation}</Iso></p>}
                {m.supportingEvidence?.length > 0 && <div className="mt-2"><Lines items={m.supportingEvidence} /></div>}
              </li>
            ))}
          </ul>
        ) : <p className="text-sm text-slate-500">No techniques mapped.</p>}
      </Section>

      {r.aiSummary && (
        <Section title="AI summary" note={r.aiSummary.label}>
          {r.aiSummary.summary && <p className="whitespace-pre-wrap break-words text-sm text-slate-300"><Iso>{r.aiSummary.summary}</Iso></p>}
          {r.aiSummary.recommendedInvestigationSteps?.length > 0 && (
            <><p className="text-xs text-slate-500">Suggested investigation steps (AI)</p><Lines items={r.aiSummary.recommendedInvestigationSteps} /></>
          )}
          {r.aiSummary.recommendedContainmentActions?.length > 0 && (
            <><p className="text-xs text-slate-500">Suggested containment (AI)</p><Lines items={r.aiSummary.recommendedContainmentActions} /></>
          )}
        </Section>
      )}

      <Section title="Business impact">
        <p className="whitespace-pre-wrap break-words text-sm text-slate-300"><Iso>{r.businessImpact}</Iso></p>
      </Section>

      <div className="grid gap-6 md:grid-cols-2">
        <Section title="Containment steps"><Lines items={r.containmentSteps} /></Section>
        <Section title="Remediation steps"><Lines items={r.remediationSteps} /></Section>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        {EVIDENCE_GROUPS.map((g) => (
          <div key={g.key} className={`rounded border ${g.tone} bg-panel-2/50 p-3`}>
            <Section title={g.title} note={g.note}><Lines items={r[g.key]} /></Section>
          </div>
        ))}
      </div>

      {(r.disclaimers?.length > 0 || r.notice) && (
        <Section title="Disclaimers">
          <Lines items={r.disclaimers?.length ? r.disclaimers : [r.notice]} />
        </Section>
      )}
    </div>
  );
}
