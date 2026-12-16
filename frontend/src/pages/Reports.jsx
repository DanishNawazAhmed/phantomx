// Page 9: Incident Reports (Gemini, Phase 6). Contract: architecture-and-contracts.md §4.6.
import { useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Eye, FileDown, FileJson, FileText, RefreshCw } from 'lucide-react';
import { api, saveBlob } from '../services/api.js';
import { useApi } from '../hooks/useApi.js';
import {
  PageHeader, Card, Button, RiskBadge, AsyncView, EmptyState, ErrorState, Notice, Pagination, Table, Th, Td, Mono
} from '../components/ui.jsx';
import { formatDate } from '../lib/format.js';
import { InvestigationSelect, validObjectId } from '../components/gemini/shared.jsx';
import { ReportPreview } from '../components/gemini/ReportPreview.jsx';

const PAGE_SIZE = 20;

function useDownloads() {
  const [state, setState] = useState({ busy: null, error: null });
  const download = async (kind, id) => {
    setState({ busy: `${kind}:${id}`, error: null });
    try {
      const { blob, filename } = kind === 'pdf' ? await api.downloadReportPdf(id) : await api.downloadReportJson(id);
      saveBlob(blob, filename);
      setState({ busy: null, error: null });
    } catch (error) {
      setState({ busy: null, error });
    }
  };
  return { ...state, download };
}

function DownloadButtons({ id, downloads }) {
  return (
    <>
      <Button size="sm" icon={FileDown} loading={downloads.busy === `pdf:${id}`} disabled={Boolean(downloads.busy)}
        onClick={() => downloads.download('pdf', id)} aria-label="Download PDF">PDF</Button>
      <Button size="sm" icon={FileJson} loading={downloads.busy === `json:${id}`} disabled={Boolean(downloads.busy)}
        onClick={() => downloads.download('json', id)} aria-label="Download JSON">JSON</Button>
    </>
  );
}

function Viewer({ id, initial, downloads, onClose }) {
  const { data, error, loading, reload } = useApi(
    (signal) => (initial?.id === id ? Promise.resolve({ report: initial }) : api.getReport(id, { signal })),
    [id]
  );
  return (
    <Card
      title="Report preview"
      actions={
        <>
          <DownloadButtons id={id} downloads={downloads} />
          <Button size="sm" variant="ghost" onClick={onClose}>Close</Button>
        </>
      }
    >
      <AsyncView loading={loading} error={error} data={data} onRetry={reload}>
        {(d) => <ReportPreview report={d.report} />}
      </AsyncView>
    </Card>
  );
}

export default function Reports() {
  const [params, setParams] = useSearchParams();
  const [investigationId, setInvestigationId] = useState(validObjectId(params.get('investigationId')));
  const [page, setPage] = useState(1);
  const [gen, setGen] = useState({ busy: false, error: null, done: null });
  const [selected, setSelected] = useState(null);
  const [created, setCreated] = useState(null);
  const downloads = useDownloads();

  const list = useApi((signal) => api.listReports({ page, limit: PAGE_SIZE }, { signal }), [page]);

  const chooseInvestigation = (id) => {
    setInvestigationId(id);
    setGen({ busy: false, error: null, done: null });
    setParams(id ? { investigationId: id } : {}, { replace: true });
  };

  const generate = async () => {
    if (!investigationId) return;
    setGen({ busy: true, error: null, done: null });
    try {
      const { report } = await api.createReport(investigationId);
      setCreated(report);
      setSelected(report.id);
      setGen({ busy: false, error: null, done: report.incidentId });
      list.reload();
    } catch (error) {
      setGen({ busy: false, error, done: null });
    }
  };

  return (
    <>
      <PageHeader title="Incident Reports" description="Evidence-based SOC reports with PDF and JSON export." />
      <div className="flex flex-col gap-6">
        <Card title="Generate a report">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
            <div className="flex-1"><InvestigationSelect value={investigationId} onChange={chooseInvestigation} /></div>
            <Button variant="primary" icon={gen.done ? RefreshCw : FileText} loading={gen.busy} disabled={!investigationId} onClick={generate}>
              Generate report
            </Button>
          </div>
          <p className="mt-2 text-xs text-slate-500">If a report already exists for the investigation, it is regenerated from the current evidence and replaces the old one.</p>
          <div aria-live="polite" className="mt-3 empty:hidden">
            {gen.error && <ErrorState error={gen.error} title="Could not generate the report" />}
            {gen.done && <Notice tone="safe">Report {gen.done} is ready. The preview is below.</Notice>}
          </div>
        </Card>

        {downloads.error && <ErrorState error={downloads.error} title="Download failed" />}

        {selected && (
          <Viewer key={selected} id={selected} initial={created} downloads={downloads} onClose={() => setSelected(null)} />
        )}

        <Card title="Reports">
          <AsyncView
            loading={list.loading}
            error={list.error}
            data={list.data}
            onRetry={list.reload}
            isEmpty={(d) => !d.items?.length}
            empty={<EmptyState icon={FileText} title="No reports yet">Choose an investigation above and generate its first report.</EmptyState>}
          >
            {(d) => (
              <>
                <Table>
                  <thead><tr><Th>Incident</Th><Th>Risk</Th><Th>Generated</Th><Th><span className="sr-only">Actions</span></Th></tr></thead>
                  <tbody>
                    {d.items.map((r) => (
                      <tr key={r.id} className={selected === r.id ? 'bg-panel-2' : undefined}>
                        <Td><Mono className="text-slate-200">{r.incidentId}</Mono></Td>
                        <Td>{r.riskLevel ? <RiskBadge level={r.riskLevel} /> : '—'}</Td>
                        <Td className="whitespace-nowrap text-xs">{formatDate(r.generatedAt)}</Td>
                        <Td>
                          <span className="flex flex-wrap justify-end gap-1.5">
                            <Button size="sm" icon={Eye} onClick={() => setSelected(r.id)} aria-label={`View report ${r.incidentId}`}>View</Button>
                            <DownloadButtons id={r.id} downloads={downloads} />
                          </span>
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
