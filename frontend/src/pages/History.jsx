import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { ExternalLink, FileSearch, Search, Trash2 } from 'lucide-react';
import { api } from '../services/api.js';
import { useApi } from '../hooks/useApi.js';
import {
  AsyncView, Badge, Button, ButtonLink, Card, ConfirmButton, EmptyState, ErrorState, Input, Iso, PageHeader, Pagination, RiskBadge, Select, Table, Td, Th
} from '../components/ui.jsx';
import { FEEDBACK_LABELS, RISK_LEVELS, feedbackTone, formatDate, label, stripBidi } from '../lib/format.js';

const LIMIT = 20;
const SORT_OPTIONS = [
  { value: '-createdAt', label: 'Newest first' },
  { value: 'createdAt', label: 'Oldest first' },
  { value: '-riskScore', label: 'Highest risk' },
  { value: 'riskScore', label: 'Lowest risk' }
];

export default function History() {
  const [params, setParams] = useSearchParams();
  const page = Math.max(1, Number(params.get('page')) || 1);
  const filters = {
    riskLevel: params.get('riskLevel') ?? '',
    feedbackLabel: params.get('feedbackLabel') ?? '',
    status: params.get('status') ?? '',
    q: params.get('q') ?? '',
    sort: params.get('sort') ?? '-createdAt'
  };
  const [qInput, setQInput] = useState(filters.q);
  const [deleteError, setDeleteError] = useState(null);
  const [deleting, setDeleting] = useState(null);

  const update = (patch, resetPage = true) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) { if (v) next.set(k, v); else next.delete(k); }
    if (resetPage) next.delete('page');
    setParams(next, { replace: true });
  };

  // Debounce the free-text search.
  useEffect(() => {
    const t = setTimeout(() => { if (qInput.trim() !== filters.q) update({ q: qInput.trim() }); }, 350);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [qInput]);

  const key = JSON.stringify({ page, ...filters });
  const state = useApi((signal) => api.listInvestigations({ page, limit: LIMIT, ...filters }, { signal }), [key]);

  const remove = async (id) => {
    setDeleting(id);
    setDeleteError(null);
    try {
      await api.deleteInvestigation(id);
      if (state.data?.items?.length === 1 && page > 1) update({ page: String(page - 1) }, false);
      else state.reload();
    } catch (err) { setDeleteError(err); }
    finally { setDeleting(null); }
  };

  const anyFilter = filters.riskLevel || filters.feedbackLabel || filters.status || filters.q;

  return (
    <>
      <PageHeader title="Investigation History" description="Every email you analysed. Only you can see your investigations."
        actions={<ButtonLink to="/analyze" variant="primary" icon={FileSearch}>New analysis</ButtonLink>} />
      <Card>
        <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <div className="relative lg:col-span-2">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" aria-hidden="true" />
            <label htmlFor="q" className="sr-only">Search subject or sender</label>
            <Input id="q" className="pl-9" placeholder="Search subject or sender" value={qInput} maxLength={200} onChange={(e) => setQInput(e.target.value)} />
          </div>
          <div>
            <label htmlFor="riskLevel" className="sr-only">Risk level</label>
            <Select id="riskLevel" value={filters.riskLevel} onChange={(e) => update({ riskLevel: e.target.value })} placeholder="All risk levels" options={RISK_LEVELS} />
          </div>
          <div>
            <label htmlFor="feedbackLabel" className="sr-only">Analyst verdict</label>
            <Select id="feedbackLabel" value={filters.feedbackLabel} onChange={(e) => update({ feedbackLabel: e.target.value })} placeholder="All verdicts"
              options={[...FEEDBACK_LABELS, { value: 'unlabeled', label: 'Unlabelled' }]} />
          </div>
          <div>
            <label htmlFor="sort" className="sr-only">Sort</label>
            <Select id="sort" value={filters.sort} onChange={(e) => update({ sort: e.target.value === '-createdAt' ? '' : e.target.value })} options={SORT_OPTIONS} />
          </div>
        </div>
        {deleteError && <div className="mb-3"><ErrorState error={deleteError} title="Delete failed" /></div>}
        <AsyncView
          {...state}
          onRetry={state.reload}
          isEmpty={(d) => !d.items?.length}
          empty={anyFilter
            ? <EmptyState title="No matches" action={<Button size="sm" onClick={() => { setQInput(''); setParams({}, { replace: true }); }}>Clear filters</Button>}>No investigation matches these filters.</EmptyState>
            : <EmptyState icon={FileSearch} title="No investigations yet" action={<ButtonLink to="/analyze" variant="primary" size="sm">Analyse an email</ButtonLink>} />}
        >
          {(d) => (
            <>
              <Table>
                <thead>
                  <tr><Th>Incident</Th><Th>Subject / sender</Th><Th>Risk</Th><Th>Verdict</Th><Th>IOCs</Th><Th>Status</Th><Th>Created</Th><Th className="text-right">Actions</Th></tr>
                </thead>
                <tbody>
                  {d.items.map((i) => (
                    <tr key={i.id} className="hover:bg-panel-2/60">
                      <Td><Link to={`/investigations/${i.id}`} className="whitespace-nowrap font-mono text-xs text-info hover:underline max-lg:inline-flex max-lg:min-h-10 max-lg:items-center">{i.incidentId}</Link></Td>
                      <Td className="max-w-xs">
                        <p className="truncate text-slate-200" title={stripBidi(i.subject) || undefined}><Iso fallback="(no subject)">{i.subject}</Iso></p>
                        <p className="truncate font-mono text-xs text-slate-500"><Iso>{i.fromAddress}</Iso></p>
                      </Td>
                      <Td>{i.riskLevel ? <RiskBadge level={i.riskLevel} score={i.riskScore} /> : '—'}</Td>
                      <Td>{i.feedbackLabel ? <Badge tone={feedbackTone(i.feedbackLabel)}>{label(i.feedbackLabel)}</Badge> : <span className="text-xs text-slate-500">Unlabelled</span>}</Td>
                      <Td className="font-mono text-xs">{i.iocCount ?? 0}</Td>
                      <Td><Badge tone={i.status === 'completed' ? 'safe' : i.status === 'failed' ? 'high' : 'moderate'}>{label(i.status)}</Badge></Td>
                      <Td className="whitespace-nowrap text-xs text-slate-400">{formatDate(i.createdAt)}</Td>
                      <Td className="text-right">
                        <div className="inline-flex items-center gap-1">
                          <ButtonLink to={`/investigations/${i.id}`} aria-label={`Open ${i.incidentId}`} size="sm" variant="ghost" icon={ExternalLink}>Open</ButtonLink>
                          <ConfirmButton icon={Trash2} confirmLabel="Delete" loading={deleting === i.id} onConfirm={() => remove(i.id)}>Delete</ConfirmButton>
                        </div>
                      </Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
              <Pagination page={d.page} limit={d.limit} total={d.total} onPage={(p) => update({ page: String(p) }, false)} />
            </>
          )}
        </AsyncView>
      </Card>
    </>
  );
}
