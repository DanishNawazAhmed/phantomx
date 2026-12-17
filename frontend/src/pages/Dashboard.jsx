import { useState } from 'react';
import { Link } from 'react-router-dom';
import { Activity, FileSearch, Gauge, ShieldAlert, Target, HelpCircle } from 'lucide-react';
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from '../services/api.js';
import { useApi } from '../hooks/useApi.js';
import { AsyncView, Badge, Button, ButtonLink, Card, EmptyState, Iso, Mono, PageHeader, RiskBadge, Select, Table, Td, Th } from '../components/ui.jsx';
import { formatDate, formatPercent, label, stripBidi, verdictTone } from '../lib/format.js';

const RISK_COLORS = { low: '#10b981', moderate: '#f59e0b', high: '#ef4444', critical: '#dc2626' };
const TOOLTIP_STYLE = { background: '#111827', border: '1px solid #1f2937', borderRadius: 6, color: '#e2e8f0', fontSize: 12 };

function Kpi({ icon: Icon, label: name, value, hint, tone = 'text-white' }) {
  return (
    <div className="rounded-lg border border-line bg-panel p-4">
      <div className="flex items-center justify-between">
        <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{name}</p>
        <Icon className="h-4 w-4 text-slate-500" aria-hidden="true" />
      </div>
      <p className={`mt-2 text-2xl font-semibold ${tone}`}>{value}</p>
      {hint && <p className="mt-1 text-xs text-slate-500">{hint}</p>}
    </div>
  );
}

export default function Dashboard() {
  const [days, setDays] = useState(30);
  const state = useApi((signal) => api.dashboard({ days }, { signal }), [days]);

  return (
    <>
      <PageHeader
        title="SOC Dashboard"
        description="Your analysed emails, analyst verdicts and recent indicators."
        actions={
          <>
            <label htmlFor="days" className="sr-only">Time window</label>
            <Select id="days" value={String(days)} onChange={(e) => setDays(Number(e.target.value))} className="w-36"
              options={[{ value: '7', label: 'Last 7 days' }, { value: '30', label: 'Last 30 days' }, { value: '90', label: 'Last 90 days' }]} />
            <ButtonLink to="/analyze" variant="primary" icon={FileSearch}>Analyse email</ButtonLink>
          </>
        }
      />
      <AsyncView
        {...state}
        onRetry={state.reload}
        isEmpty={(d) => !d.totals?.analyzed && !d.recentInvestigations?.length}
        empty={
          <Card>
            <EmptyState icon={FileSearch} title="No investigations yet" action={<ButtonLink to="/analyze" variant="primary">Analyse your first email</ButtonLink>}>
              Upload an .eml file or paste a raw email to start. Metrics appear here after your first analysis.
            </EmptyState>
          </Card>
        }
      >
        {(d) => <DashboardBody d={d} />}
      </AsyncView>
    </>
  );
}

function DashboardBody({ d }) {
  const t = d.totals ?? {};
  const daily = (d.dailyCounts ?? []).map((x) => ({ ...x, label: x.date.slice(5) }));
  return (
    <div className="flex flex-col gap-6">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Kpi icon={Activity} label="Analysed" value={t.analyzed ?? 0} hint={`in the last ${d.days ?? 30} days`} />
        <Kpi icon={ShieldAlert} label="Confirmed phishing" value={t.confirmedPhishing ?? 0} tone="text-red-300" hint="analyst-labelled" />
        <Kpi icon={HelpCircle} label="Needs review" value={t.needsInvestigation ?? 0} tone="text-blue-300" />
        <Kpi icon={Gauge} label="Avg risk score" value={d.averageRiskScore ?? '—'} hint="0–100, deterministic" />
        <Kpi icon={Target} label="Precision" value={formatPercent(d.precision)} hint={d.precision === null ? 'needs labelled High/Critical' : 'confirmed ÷ labelled High/Critical'} />
        <Kpi icon={Target} label="Detection rate" value={formatPercent(d.detectionRate)} hint={d.detectionRate === null ? 'needs confirmed phishing labels' : 'phishing scored High/Critical'} />
      </div>

      <div className="grid gap-6 lg:grid-cols-5">
        <Card title="Threat distribution" className="lg:col-span-2">
          <div className="h-56" aria-label="Risk level distribution chart" role="img">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={d.riskDistribution ?? []} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                <CartesianGrid stroke="#1f2937" vertical={false} />
                <XAxis dataKey="riskLevel" tickFormatter={label} stroke="#64748b" fontSize={12} />
                <YAxis allowDecimals={false} stroke="#64748b" fontSize={12} />
                <Tooltip contentStyle={TOOLTIP_STYLE} cursor={{ fill: '#161e2e' }} labelFormatter={label} />
                <Bar dataKey="count" name="Investigations" radius={[3, 3, 0, 0]}>
                  {(d.riskDistribution ?? []).map((r) => <Cell key={r.riskLevel} fill={RISK_COLORS[r.riskLevel] ?? '#3b82f6'} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          <ul className="mt-3 flex flex-wrap gap-2 text-xs">
            {(d.riskDistribution ?? []).map((r) => (
              <li key={r.riskLevel}><RiskBadge level={r.riskLevel} /> <span className="ml-1 text-slate-400">{r.count}</span></li>
            ))}
          </ul>
        </Card>

        <Card title="Investigations per day" className="lg:col-span-3">
          <div className="h-56" aria-label="Investigations per day chart" role="img">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={daily} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="phxDaily" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#3b82f6" stopOpacity={0.35} />
                    <stop offset="100%" stopColor="#3b82f6" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#1f2937" vertical={false} />
                <XAxis dataKey="label" stroke="#64748b" fontSize={11} minTickGap={16} />
                <YAxis allowDecimals={false} stroke="#64748b" fontSize={12} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Area type="monotone" dataKey="count" name="Investigations" stroke="#3b82f6" fill="url(#phxDaily)" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Card>
      </div>

      <div className="grid gap-6 xl:grid-cols-5">
        <Card title="Recent investigations" className="xl:col-span-3" actions={<Link to="/investigations" className="text-xs text-info hover:underline max-lg:inline-flex max-lg:min-h-10 max-lg:items-center">View all</Link>}>
          {d.recentInvestigations?.length ? (
            <Table>
              <thead><tr><Th>Incident</Th><Th>Subject</Th><Th>Risk</Th><Th>Verdict</Th><Th>Date</Th></tr></thead>
              <tbody>
                {d.recentInvestigations.map((i) => (
                  <tr key={i.id} className="hover:bg-panel-2/60">
                    <Td><Link to={`/investigations/${i.id}`} className="font-mono text-xs text-info hover:underline">{i.incidentId}</Link></Td>
                    <Td className="max-w-xs truncate" title={stripBidi(i.subject) || undefined}><Iso fallback="(no subject)">{i.subject}</Iso></Td>
                    <Td><RiskBadge level={i.riskLevel} score={i.riskScore} /></Td>
                    <Td>{i.feedbackLabel ? <Badge>{label(i.feedbackLabel)}</Badge> : <span className="text-xs text-slate-500">Unlabelled</span>}</Td>
                    <Td className="whitespace-nowrap text-xs text-slate-400">{formatDate(i.createdAt)}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          ) : <EmptyState title="No investigations" />}
        </Card>

        <Card title="Recent IOC discoveries" className="xl:col-span-2" actions={<Link to="/iocs" className="text-xs text-info hover:underline max-lg:inline-flex max-lg:min-h-10 max-lg:items-center">IOC Explorer</Link>}>
          {d.recentIocs?.length ? (
            <ul className="flex flex-col divide-y divide-line/60">
              {d.recentIocs.map((ioc) => (
                <li key={ioc.id} className="flex items-start justify-between gap-3 py-2">
                  <div className="min-w-0">
                    <Mono><Iso>{ioc.defangedValue}</Iso></Mono>
                    <p className="mt-0.5 text-xs text-slate-500">{label(ioc.type)} · {label(ioc.sourceLocation)}</p>
                  </div>
                  <Badge tone={verdictTone(ioc.reputationStatus)}>{label(ioc.reputationStatus)}</Badge>
                </li>
              ))}
            </ul>
          ) : <EmptyState title="No IOCs yet" />}
        </Card>
      </div>
    </div>
  );
}
