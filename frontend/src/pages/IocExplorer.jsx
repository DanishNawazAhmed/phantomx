// Page 6: IOC Explorer (Gemini, Phase 6). Contract: architecture-and-contracts.md §4.3.
// IOC values are plain text only: never rendered as links.
import { useId, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Download, Fingerprint, Search } from 'lucide-react';
import { api, saveBlob } from '../services/api.js';
import { useApi } from '../hooks/useApi.js';
import {
  PageHeader, Card, Button, Badge, AsyncView, EmptyState, ErrorState, Notice, Pagination,
  Field, Input, Iso, Select, Toggle, Table, Th, Td, Mono
} from '../components/ui.jsx';
import { IOC_TYPES, REPUTATION, label, verdictTone } from '../lib/format.js';
import { defangText, validObjectId } from '../components/gemini/shared.jsx';

const PAGE_SIZE = 25;
const CONFIDENCE_TONE = { high: 'info', medium: 'neutral', low: 'neutral' };

const activeFilters = (f) => Object.fromEntries(Object.entries(f).filter(([, v]) => v));

export function displayValue(ioc, defanged) {
  if (!defanged) return ioc.value;
  return ioc.defangedValue || defangText(ioc.value);
}

export default function IocExplorer() {
  const typeId = useId();
  const repId = useId();
  const qId = useId();
  const invId = useId();
  const defangId = useId();
  const [params] = useSearchParams();
  const initialInv = validObjectId(params.get('investigationId')) ?? '';

  const [filters, setFilters] = useState({ type: '', reputationStatus: '', q: '', investigationId: initialInv });
  const [draft, setDraft] = useState({ q: '', investigationId: initialInv });
  const [draftError, setDraftError] = useState(null);
  const [page, setPage] = useState(1);
  const [defanged, setDefanged] = useState(true);
  const [exp, setExp] = useState({ busy: null, error: null, truncated: false, file: null });

  const setFilter = (k, v) => { setFilters((f) => ({ ...f, [k]: v })); setPage(1); };

  const applyText = (e) => {
    e.preventDefault();
    const inv = draft.investigationId.trim();
    if (inv && !validObjectId(inv)) {
      setDraftError('An investigation id is 24 hexadecimal characters');
      return;
    }
    setDraftError(null);
    setFilters((f) => ({ ...f, q: draft.q.trim(), investigationId: inv }));
    setPage(1);
  };

  const { data, error, loading, reload } = useApi(
    (signal) => api.listIocs({ page, limit: PAGE_SIZE, ...activeFilters(filters) }, { signal }),
    [page, filters.type, filters.reputationStatus, filters.q, filters.investigationId]
  );

  const doExport = async (format) => {
    setExp({ busy: format, error: null, truncated: false, file: null });
    try {
      const { blob, filename, truncated } = await api.exportIocs({ format, defanged, ...activeFilters(filters) });
      saveBlob(blob, filename);
      setExp({ busy: null, error: null, truncated: Boolean(truncated), file: filename });
    } catch (err) {
      setExp({ busy: null, error: err, truncated: false, file: null });
    }
  };

  const filtered = Object.values(filters).some(Boolean);

  return (
    <>
      <PageHeader
        title="IOC Explorer"
        description="Indicators of compromise extracted from all your investigations."
        actions={
          <>
            <Button icon={Download} loading={exp.busy === 'csv'} disabled={Boolean(exp.busy)} onClick={() => doExport('csv')}>Export CSV</Button>
            <Button icon={Download} loading={exp.busy === 'json'} disabled={Boolean(exp.busy)} onClick={() => doExport('json')}>Export JSON</Button>
          </>
        }
      />

      <div className="flex flex-col gap-6">
        <div aria-live="polite" className="flex flex-col gap-2 empty:hidden">
          {exp.error && <ErrorState error={exp.error} title="Export failed" />}
          {exp.file && !exp.truncated && <Notice tone="safe">Exported {exp.file} ({defanged ? 'defanged' : 'raw'} values).</Notice>}
          {exp.truncated && (
            <Notice tone="moderate">Export truncated: only the first 5,000 matching IOCs were exported. Narrow the filters to export the rest.</Notice>
          )}
        </div>

        <Card title="Filters">
          <div className="flex flex-col gap-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <Field id={typeId} label="Type">
                <Select id={typeId} value={filters.type} onChange={(e) => setFilter('type', e.target.value)} options={IOC_TYPES} placeholder="All types" />
              </Field>
              <Field id={repId} label="Reputation">
                <Select id={repId} value={filters.reputationStatus} onChange={(e) => setFilter('reputationStatus', e.target.value)} options={REPUTATION} placeholder="All reputations" />
              </Field>
            </div>
            <form className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto] sm:items-end" onSubmit={applyText}>
              <Field id={qId} label="Search value or evidence">
                <Input id={qId} type="search" value={draft.q} maxLength={200} placeholder="e.g. example-bank"
                  onChange={(e) => setDraft((d) => ({ ...d, q: e.target.value }))} />
              </Field>
              <Field id={invId} label="Investigation id" error={draftError ?? undefined}>
                <Input id={invId} value={draft.investigationId} maxLength={24} placeholder="24-character id" spellCheck={false}
                  onChange={(e) => setDraft((d) => ({ ...d, investigationId: e.target.value }))} />
              </Field>
              <Button type="submit" icon={Search}>Apply</Button>
            </form>
            <Toggle
              id={defangId}
              checked={defanged}
              onChange={setDefanged}
              label="Defang values"
              description="Shows hxxp:// and [.] so indicators cannot be opened by accident. Also applies to exports."
            />
            {!defanged && <Notice tone="moderate">Raw values are shown. Do not open, visit or paste them into a browser.</Notice>}
          </div>
        </Card>

        <Card title="Indicators">
          <AsyncView
            loading={loading}
            error={error}
            data={data}
            onRetry={reload}
            isEmpty={(d) => !d.items?.length}
            empty={
              <EmptyState icon={Fingerprint} title={filtered ? 'No IOCs match these filters' : 'No IOCs yet'}>
                {filtered ? 'Change or clear the filters.' : 'IOCs are extracted automatically when you analyze an email.'}
              </EmptyState>
            }
          >
            {(d) => (
              <>
                {loading && <p role="status" className="mb-2 text-xs text-slate-500">Refreshing…</p>}
                <Table>
                  <thead>
                    <tr>
                      <Th>Value</Th>
                      <Th>Type</Th>
                      <Th>Reputation</Th>
                      <Th>Confidence</Th>
                      <Th>Found in</Th>
                      <Th>Evidence</Th>
                      <Th>Investigation</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((ioc) => (
                      <tr key={ioc.id}>
                        <Td className="max-w-xs"><Mono><Iso>{displayValue(ioc, defanged)}</Iso></Mono></Td>
                        <Td className="whitespace-nowrap">{label(ioc.type)}</Td>
                        <Td><Badge tone={verdictTone(ioc.reputationStatus)}>{label(ioc.reputationStatus)}</Badge></Td>
                        <Td>{ioc.confidence ? <Badge tone={CONFIDENCE_TONE[ioc.confidence] ?? 'neutral'}>{label(ioc.confidence)}</Badge> : '—'}</Td>
                        <Td className="whitespace-nowrap text-xs">{label(ioc.sourceLocation)}</Td>
                        <Td className="max-w-xs text-xs text-slate-400">
                          <span className="break-words"><Iso>{ioc.evidence ? (defanged ? defangText(ioc.evidence) : ioc.evidence) : null}</Iso></span>
                        </Td>
                        <Td>
                          <Link to={`/investigations/${ioc.investigationId}`} className="whitespace-nowrap text-xs text-info hover:underline max-lg:inline-flex max-lg:min-h-10 max-lg:items-center"
                            aria-label={`Open investigation ${ioc.investigationId}`}>
                            Open #{String(ioc.investigationId).slice(-6)}
                          </Link>
                        </Td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
                <Pagination page={d.page} limit={d.limit} total={d.total} onPage={setPage} />
              </>
            )}
          </AsyncView>
        </Card>
      </div>
    </>
  );
}
