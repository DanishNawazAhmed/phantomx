import { useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { ArrowLeft, Bot, FileText, Trash2 } from 'lucide-react';
import { api } from '../services/api.js';
import { useApi } from '../hooks/useApi.js';
import {
  AsyncView, Badge, ButtonLink, Card, ConfirmButton, EmptyState, ErrorState, Iso, Notice, PageHeader, RiskBadge, TabPanel, Tabs
} from '../components/ui.jsx';
import RiskGauge from '../components/investigation/RiskGauge.jsx';
import ScoreBreakdown from '../components/investigation/ScoreBreakdown.jsx';
import SafeHtmlPreview from '../components/SafeHtmlPreview.jsx';
import {
  AiSummaryTab, DetectionsTab, FeedbackTab, HeadersAuthTab, IocsTab, MitreTab, ThreatIntelTab
} from '../components/investigation/sections.jsx';
import { addr, feedbackTone, formatDate, label } from '../lib/format.js';

export default function InvestigationDetail() {
  const { id } = useParams();
  const state = useApi((signal) => api.getInvestigation(id, { signal }), [id]);

  if (state.error?.status === 404 || state.error?.status === 400) {
    return (
      <Card>
        <EmptyState title="Investigation not found" action={<ButtonLink to="/investigations" icon={ArrowLeft}>Back to history</ButtonLink>}>
          It may have been deleted, or it belongs to another account.
        </EmptyState>
      </Card>
    );
  }

  return (
    <AsyncView {...state} onRetry={state.reload}>
      {({ investigation }) => (
        <InvestigationView
          inv={investigation}
          onFeedback={(feedback) => state.setData((d) => ({ investigation: { ...d.investigation, feedback } }))}
        />
      )}
    </AsyncView>
  );
}

function InvestigationView({ inv, onFeedback }) {
  const navigate = useNavigate();
  const [tab, setTab] = useState('headers');
  const [deleteError, setDeleteError] = useState(null);
  const [deleting, setDeleting] = useState(false);
  const e = inv.email ?? {};

  const remove = async () => {
    setDeleting(true);
    setDeleteError(null);
    try { await api.deleteInvestigation(inv.id); navigate('/investigations', { replace: true }); }
    catch (err) { setDeleteError(err); setDeleting(false); }
  };

  const tabs = [
    { id: 'headers', label: 'Headers & Auth' },
    { id: 'detections', label: 'Detections', count: inv.detections?.length ?? 0 },
    { id: 'preview', label: 'Safe Preview' },
    { id: 'iocs', label: 'IOCs', count: inv.iocs?.length ?? 0 },
    { id: 'ti', label: 'Threat Intel', count: inv.threatIntel?.length ?? 0 },
    { id: 'mitre', label: 'MITRE ATT&CK', count: inv.mitreMappings?.length ?? 0 },
    { id: 'ai', label: 'AI Summary' },
    { id: 'feedback', label: 'Analyst Feedback' }
  ];

  return (
    <>
      <PageHeader
        title={<Iso fallback="(no subject)">{e.subject}</Iso>}
        description={<span className="font-mono">{inv.incidentId}</span>}
        actions={
          <>
            <ButtonLink to="/investigations" variant="ghost" icon={ArrowLeft}>History</ButtonLink>
            <ButtonLink to={`/assistant?investigationId=${inv.id}`} icon={Bot}>Ask assistant</ButtonLink>
            <ButtonLink to={`/reports?investigationId=${inv.id}`} icon={FileText}>Incident report</ButtonLink>
            <ConfirmButton size="md" icon={Trash2} confirmLabel="Delete permanently" loading={deleting} onConfirm={remove}>Delete</ConfirmButton>
          </>
        }
      />
      {deleteError && <div className="mb-4"><ErrorState error={deleteError} title="Delete failed" /></div>}
      {inv.status === 'partial' && (
        <Notice tone="moderate" className="mb-4">Partial result: some threat-intel or AI sources were unavailable. Unavailable sources count as unknown, never as clean.</Notice>
      )}
      {inv.status === 'failed' && <Notice tone="high" className="mb-4">This analysis failed before completion. Results may be incomplete.</Notice>}
      {inv.parseWarnings?.length > 0 && <Notice tone="moderate" className="mb-4">Parser warnings: {inv.parseWarnings.join(' · ')}</Notice>}

      <div className="mb-6 grid gap-6 lg:grid-cols-3">
        <Card title="Risk">
          <RiskGauge score={inv.riskScore} level={inv.riskLevel} />
          <dl className="mt-4 grid grid-cols-[7rem_minmax(0,1fr)] gap-y-1.5 text-sm">
            <dt className="text-slate-500">From</dt><dd className="break-words text-slate-200"><Iso>{e.from ? addr(e.from) : null}</Iso></dd>
            <dt className="text-slate-500">Received</dt><dd className="text-slate-200">{formatDate(e.date)}</dd>
            <dt className="text-slate-500">Analysed</dt><dd className="text-slate-200">{formatDate(inv.createdAt)}</dd>
            <dt className="text-slate-500">Source</dt><dd className="text-slate-200">{label(inv.source)}</dd>
            <dt className="text-slate-500">Lookups</dt>
            <dd>{inv.externalLookupConsent ? <Badge tone="info">Consent given</Badge> : <Badge>Local only</Badge>}</dd>
            <dt className="text-slate-500">Verdict</dt>
            <dd>{inv.feedback?.label ? <Badge tone={feedbackTone(inv.feedback.label)}>{label(inv.feedback.label)}</Badge> : <span className="text-xs text-slate-500">Unlabelled</span>}</dd>
          </dl>
        </Card>
        <Card title="Score breakdown" className="lg:col-span-2" actions={<RiskBadge level={inv.riskLevel} score={inv.riskScore} />}>
          <ScoreBreakdown items={inv.scoreBreakdown ?? []} />
        </Card>
      </div>

      <Card bodyClassName="pt-2">
        <Tabs tabs={tabs} active={tab} onChange={setTab} />
        <TabPanel id="headers" active={tab}><HeadersAuthTab inv={inv} /></TabPanel>
        <TabPanel id="detections" active={tab}><DetectionsTab detections={inv.detections} /></TabPanel>
        <TabPanel id="preview" active={tab}><SafeHtmlPreview textBody={e.textBody} htmlBody={e.htmlBody} /></TabPanel>
        <TabPanel id="iocs" active={tab}><IocsTab inv={inv} /></TabPanel>
        <TabPanel id="ti" active={tab}><ThreatIntelTab inv={inv} /></TabPanel>
        <TabPanel id="mitre" active={tab}><MitreTab mappings={inv.mitreMappings} /></TabPanel>
        <TabPanel id="ai" active={tab}><AiSummaryTab ai={inv.aiAnalysis} /></TabPanel>
        <TabPanel id="feedback" active={tab}><FeedbackTab inv={inv} onSaved={onFeedback} /></TabPanel>
      </Card>
    </>
  );
}
