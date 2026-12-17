// Page 5: Threat Intelligence (Gemini, Phase 6). Contract: architecture-and-contracts.md §4.4.
// Indicators are shown defanged. checkedAt is not shown: on cache hits it is another user's lookup time.
import { useId, useState } from 'react';
import { Radar, Search, ShieldQuestion } from 'lucide-react';
import { api } from '../services/api.js';
import { useApi } from '../hooks/useApi.js';
import {
  PageHeader, Card, Button, Badge, AsyncView, EmptyState, ErrorState, Notice, Pagination,
  Field, Input, Iso, Select, Table, Th, Td, Mono
} from '../components/ui.jsx';
import { TI_PROVIDERS, TI_VERDICTS, label, verdictTone } from '../lib/format.js';
import { InvestigationLinks, TiStatus, statsSummary, detailLines, defangText } from '../components/gemini/shared.jsx';

const TI_TYPES = ['url', 'domain', 'ipv4', 'sha256'];
const PAGE_SIZE = 20;

function ProviderStatus() {
  const { data, error, loading, reload } = useApi((signal) => api.threatIntelStatus({ signal }), []);
  return (
    <Card title="Provider status">
      <AsyncView loading={loading} error={error} data={data} onRetry={reload} isEmpty={(d) => !d.providers?.length}
        empty={<EmptyState title="No providers reported" />}>
        {(d) => (
          <div className="flex flex-col gap-4">
            <ul className="grid gap-3 sm:grid-cols-3">
              {d.providers.map((p) => (
                <li key={p.provider} className="flex flex-col gap-2 rounded border border-line bg-panel-2 px-3 py-3">
                  <span className="text-sm font-medium text-slate-200">{label(p.provider)}</span>
                  <span className="flex flex-wrap gap-1.5">
                    <Badge tone={p.configured ? 'safe' : 'neutral'} dot>{p.configured ? 'Configured' : 'Not configured'}</Badge>
                    {p.recentRateLimited && <Badge tone="moderate">Recently rate limited</Badge>}
                  </span>
                </li>
              ))}
            </ul>
            <dl className="grid gap-2 text-xs text-slate-400 sm:grid-cols-4">
              <div><dt>VirusTotal / investigation</dt><dd className="font-mono text-slate-200">{d.budgets?.virusTotalPerInvestigation ?? '—'}</dd></div>
              <div><dt>URLhaus / investigation</dt><dd className="font-mono text-slate-200">{d.budgets?.urlhausPerInvestigation ?? '—'}</dd></div>
              <div><dt>AbuseIPDB / investigation</dt><dd className="font-mono text-slate-200">{d.budgets?.abuseIpdbPerInvestigation ?? '—'}</dd></div>
              <div><dt>Result cache</dt><dd className="font-mono text-slate-200">{d.cacheTtlHours ?? '—'} h</dd></div>
            </dl>
            <p className="text-xs text-slate-500">
              Provider data can be up to {d.cacheTtlHours ?? 6} hours old. Errors and timeouts are always shown as unknown, never as clean.
            </p>
          </div>
        )}
      </AsyncView>
    </Card>
  );
}

function ResultsTable({ rows, showInvestigations = false }) {
  return (
    <Table>
      <thead>
        <tr>
          <Th>Indicator</Th>
          <Th>Provider</Th>
          <Th>Status</Th>
          <Th>Verdict</Th>
          <Th>Details</Th>
          {showInvestigations && <Th>Investigations</Th>}
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={`${r.provider}:${r.indicatorType}:${r.indicator}`}>
            <Td>
              <Mono><Iso>{defangText(r.indicator)}</Iso></Mono>
              <span className="mt-0.5 block text-xs text-slate-500">{label(r.indicatorType)}</span>
            </Td>
            <Td>{label(r.provider)}</Td>
            <Td><TiStatus status={r.status} stats={r.stats} /></Td>
            <Td><Badge tone={verdictTone(r.verdict)}>{label(r.verdict)}</Badge></Td>
            <Td><span className="text-xs text-slate-400"><Iso>{statsSummary(r.stats)}</Iso></span></Td>
            {showInvestigations && <Td><InvestigationLinks ids={r.investigationIds} /></Td>}
          </tr>
        ))}
      </tbody>
    </Table>
  );
}

function LookupCard() {
  const typeId = useId();
  const valueId = useId();
  const [indicatorType, setIndicatorType] = useState('domain');
  const [indicator, setIndicator] = useState('');
  const [providers, setProviders] = useState([]);
  const [state, setState] = useState({ loading: false, error: null, fieldError: null, results: null });

  const toggleProvider = (p, on) => setProviders((cur) => (on ? [...cur, p] : cur.filter((x) => x !== p)));

  const submit = async (e) => {
    e.preventDefault();
    const value = indicator.trim();
    if (!value) {
      setState({ loading: false, error: null, fieldError: 'Enter an indicator to look up', results: null });
      return;
    }
    setState({ loading: true, error: null, fieldError: null, results: null });
    try {
      const { results } = await api.lookupIndicator({ indicator: value, indicatorType, ...(providers.length ? { providers } : {}) });
      setState({ loading: false, error: null, fieldError: null, results: results ?? [] });
    } catch (error) {
      setState({ loading: false, error, fieldError: null, results: null });
    }
  };

  const details = state.error?.message === 'Request validation failed' ? detailLines(state.error) : [];

  return (
    <Card title="Manual lookup">
      <form onSubmit={submit} className="flex flex-col gap-4" noValidate>
        <div className="grid gap-3 sm:grid-cols-[10rem_minmax(0,1fr)_auto] sm:items-end">
          <Field id={typeId} label="Indicator type">
            <Select id={typeId} value={indicatorType} onChange={(e) => setIndicatorType(e.target.value)} options={TI_TYPES} />
          </Field>
          <Field id={valueId} label="Indicator" error={state.fieldError ?? undefined}>
            <Input
              id={valueId}
              value={indicator}
              onChange={(e) => setIndicator(e.target.value)}
              placeholder={{ url: 'https://login.example-bank.test/verify', domain: 'example-bank.test', ipv4: '203.0.113.10', sha256: '64 hex characters' }[indicatorType]}
              maxLength={2048}
              autoComplete="off"
              spellCheck={false}
            />
          </Field>
          <Button type="submit" variant="primary" icon={Search} loading={state.loading}>Look up</Button>
        </div>
        <fieldset className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <legend className="mb-1 text-xs font-medium text-slate-300">Providers (none selected = all that support the type)</legend>
          {TI_PROVIDERS.map((p) => (
            <label key={p} className="flex items-center gap-2 text-sm text-slate-300 max-lg:min-h-10">
              <input type="checkbox" className="accent-blue-500 max-lg:h-5 max-lg:w-5" checked={providers.includes(p)} onChange={(e) => toggleProvider(p, e.target.checked)} />
              {label(p)}
            </label>
          ))}
        </fieldset>
        <p className="text-xs text-slate-500">
          Only the indicator is sent to the providers, never the email. Private IPs and documentation addresses are refused. Manual lookups count against your daily budget.
        </p>
      </form>

      <div className="mt-4" aria-live="polite">
        {state.error && (
          <div className="flex flex-col gap-2">
            <ErrorState error={state.error} title="Lookup failed" />
            {details.length > 0 && (
              <ul className="list-disc pl-5 text-xs text-red-300">{details.map((d) => <li key={d}>{d}</li>)}</ul>
            )}
          </div>
        )}
        {state.results && (state.results.length
          ? <ResultsTable rows={state.results} />
          : <EmptyState icon={ShieldQuestion} title="No results">No provider returned data for this indicator.</EmptyState>)}
      </div>
    </Card>
  );
}

function RecordsCard() {
  const providerId = useId();
  const verdictId = useId();
  const typeId = useId();
  const qId = useId();
  const [filters, setFilters] = useState({ provider: '', verdict: '', indicatorType: '', q: '' });
  const [qDraft, setQDraft] = useState('');
  const [page, setPage] = useState(1);

  const setFilter = (k, v) => { setFilters((f) => ({ ...f, [k]: v })); setPage(1); };
  const { data, error, loading, reload } = useApi(
    (signal) => api.listThreatIntel({ page, limit: PAGE_SIZE, ...filters }, { signal }),
    [page, filters.provider, filters.verdict, filters.indicatorType, filters.q]
  );
  const filtered = Object.values(filters).some(Boolean);

  return (
    <Card title="Threat intelligence records">
      <form
        className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-[repeat(3,minmax(0,10rem))_minmax(0,1fr)_auto] lg:items-end"
        onSubmit={(e) => { e.preventDefault(); setFilter('q', qDraft.trim()); }}
      >
        <Field id={providerId} label="Provider">
          <Select id={providerId} value={filters.provider} onChange={(e) => setFilter('provider', e.target.value)} options={TI_PROVIDERS} placeholder="All providers" />
        </Field>
        <Field id={verdictId} label="Verdict">
          <Select id={verdictId} value={filters.verdict} onChange={(e) => setFilter('verdict', e.target.value)} options={TI_VERDICTS} placeholder="All verdicts" />
        </Field>
        <Field id={typeId} label="Indicator type">
          <Select id={typeId} value={filters.indicatorType} onChange={(e) => setFilter('indicatorType', e.target.value)} options={TI_TYPES} placeholder="All types" />
        </Field>
        <Field id={qId} label="Search indicator">
          <Input id={qId} type="search" value={qDraft} onChange={(e) => setQDraft(e.target.value)} placeholder="Part of a URL, domain, IP or hash" maxLength={200} />
        </Field>
        <Button type="submit" icon={Search}>Search</Button>
      </form>

      <AsyncView
        loading={loading}
        error={error}
        data={data}
        onRetry={reload}
        isEmpty={(d) => !d.items?.length}
        empty={
          <EmptyState icon={Radar} title={filtered ? 'No records match these filters' : 'No threat intelligence yet'}>
            {filtered ? 'Change or clear the filters.' : 'Records appear after you run an investigation with external lookups allowed.'}
          </EmptyState>
        }
      >
        {(d) => (
          <>
            {loading && <p role="status" className="mb-2 text-xs text-slate-500">Refreshing…</p>}
            <ResultsTable rows={d.items} showInvestigations />
            <Pagination page={d.page} limit={d.limit} total={d.total} onPage={setPage} />
          </>
        )}
      </AsyncView>
    </Card>
  );
}

export default function ThreatIntel() {
  return (
    <>
      <PageHeader
        title="Threat Intelligence"
        description="Reputation checks from VirusTotal, URLhaus and AbuseIPDB for indicators in your investigations."
      />
      <div className="flex flex-col gap-6">
        <ProviderStatus />
        <LookupCard />
        <RecordsCard />
        <Notice tone="neutral">Reputation results are third-party opinions. An unknown or unavailable result is not the same as clean.</Notice>
      </div>
    </>
  );
}
