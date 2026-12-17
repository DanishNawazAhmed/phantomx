import { Fragment, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Eye, FileUp, Paperclip, Play, ShieldAlert, X } from 'lucide-react';
import { api } from '../services/api.js';
import { useAuth } from '../auth/AuthContext.jsx';
import { Badge, Button, Card, ErrorState, Field, Iso, Notice, PageHeader, Tabs, TextArea, Toggle, cx } from '../components/ui.jsx';
import { addr, formatBytes, formatDate } from '../lib/format.js';

// Server is authoritative (MAX_EML_BYTES: 4 MB on Vercel, 5 MB locally); this only avoids pointless uploads.
export const CLIENT_MAX_BYTES = 5 * 1024 * 1024;

export const CONSENT_COPY =
  'Send indicators to VirusTotal, URLhaus and AbuseIPDB and the email content to Google Gemini for AI analysis. ' +
  'On the Gemini free tier, Google may use submitted content to improve its products and human reviewers may read it. ' +
  'Leave this off for private or sensitive emails: PhantomX then runs only its local forensics and rules.';

export default function Analyze() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [mode, setMode] = useState('upload');
  const [file, setFile] = useState(null);
  const [raw, setRaw] = useState('');
  const [inputError, setInputError] = useState(null);
  const [dragging, setDragging] = useState(false);
  const [preview, setPreview] = useState(null);
  const [previewError, setPreviewError] = useState(null);
  const [previewing, setPreviewing] = useState(false);
  const [consent, setConsent] = useState(Boolean(user?.settings?.externalLookupDefault));
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState(null);
  const fileInput = useRef(null);

  const input = mode === 'upload' ? file : raw;
  const hasInput = mode === 'upload' ? Boolean(file) : raw.trim().length > 0;

  const reset = () => { setPreview(null); setPreviewError(null); setRunError(null); };

  const pickFile = (f) => {
    reset();
    setInputError(null);
    if (!f) { setFile(null); return; }
    if (!/\.eml$/i.test(f.name) && f.type !== 'message/rfc822') { setFile(null); setInputError('Choose an .eml file (RFC 822 email).'); return; }
    if (f.size === 0) { setFile(null); setInputError('That file is empty.'); return; }
    if (f.size > CLIENT_MAX_BYTES) { setFile(null); setInputError(`File is ${formatBytes(f.size)}; the limit is ${formatBytes(CLIENT_MAX_BYTES)}.`); return; }
    setFile(f);
  };

  const onDrop = (e) => {
    e.preventDefault();
    setDragging(false);
    pickFile(e.dataTransfer.files?.[0] ?? null);
  };

  const runPreview = async () => {
    if (!hasInput) return;
    setPreviewing(true);
    reset();
    try { setPreview(await api.previewEmail(input)); }
    catch (err) { setPreviewError(err); }
    finally { setPreviewing(false); }
  };

  const runAnalysis = async () => {
    if (!hasInput) return;
    setRunning(true);
    setRunError(null);
    try {
      const { investigation } = await api.createInvestigation(input, consent);
      navigate(`/investigations/${investigation.id}`);
    } catch (err) {
      setRunError(err);
      setRunning(false);
    }
  };

  return (
    <>
      <PageHeader title="Email Analysis" description="Upload an .eml file or paste the raw message (headers + body). Preview is local-only; nothing is saved until you run the analysis." />
      <div className="grid gap-6 lg:grid-cols-5">
        <div className="flex min-w-0 flex-col gap-6 lg:col-span-3">
          <Card>
            <Tabs
              tabs={[{ id: 'upload', label: 'Upload .eml' }, { id: 'paste', label: 'Paste raw email' }]}
              active={mode}
              onChange={(m) => { setMode(m); reset(); setInputError(null); }}
            />
            <div className="pt-4" role="tabpanel" id={`panel-${mode}`} aria-labelledby={`tab-${mode}`}>
              {mode === 'upload' ? (
                <div
                  onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
                  onDragLeave={() => setDragging(false)}
                  onDrop={onDrop}
                  className={cx('flex flex-col items-center justify-center gap-3 rounded-lg border-2 border-dashed px-4 py-10 text-center transition-colors',
                    dragging ? 'border-info bg-info/5' : 'border-line')}
                  data-testid="dropzone"
                >
                  <FileUp className="h-8 w-8 text-slate-500" aria-hidden="true" />
                  {file ? (
                    <div className="flex items-center gap-2 text-sm text-slate-200">
                      <Paperclip className="h-4 w-4" aria-hidden="true" />
                      <span className="break-all font-mono"><Iso>{file.name}</Iso></span>
                      <span className="text-slate-500">({formatBytes(file.size)})</span>
                      <button type="button" aria-label="Remove file" onClick={() => pickFile(null)} className="rounded p-0.5 text-slate-400 hover:text-white"><X className="h-4 w-4" /></button>
                    </div>
                  ) : (
                    <p className="text-sm text-slate-400">Drag and drop an .eml file here, or</p>
                  )}
                  <input ref={fileInput} id="eml-file" type="file" accept=".eml,message/rfc822" className="sr-only" onChange={(e) => { pickFile(e.target.files?.[0] ?? null); e.target.value = ''; }} />
                  <Button size="sm" onClick={() => fileInput.current?.click()}>{file ? 'Choose another file' : 'Browse files'}</Button>
                  <label htmlFor="eml-file" className="sr-only">Email file</label>
                </div>
              ) : (
                <Field label="Raw email source" id="raw-email" hint="Include the full headers; without them authentication checks show as unknown.">
                  <TextArea id="raw-email" rows={12} value={raw} onChange={(e) => { setRaw(e.target.value); reset(); }} placeholder={'Return-Path: <…>\nReceived: …\nFrom: …\nSubject: …\n\nBody…'} spellCheck={false} />
                </Field>
              )}
              {inputError && <p role="alert" className="mt-2 text-sm text-red-300">{inputError}</p>}
            </div>
          </Card>

          <Card title="External lookups">
            <Toggle id="consent" checked={consent} onChange={setConsent} label="Allow threat-intel lookups and Gemini AI analysis" description={CONSENT_COPY} />
            {!consent && <p className="mt-3 text-xs text-slate-500">Off: no external calls. Threat-intel and AI sections will show as skipped.</p>}
          </Card>

          <div className="flex flex-wrap gap-2">
            <Button icon={Eye} onClick={runPreview} loading={previewing} disabled={!hasInput || running}>Safe preview</Button>
            <Button variant="primary" icon={Play} onClick={runAnalysis} loading={running} disabled={!hasInput || previewing}>Run full analysis</Button>
          </div>
          {running && (
            <Notice tone="info" role="status">
              Analysing: parsing, header forensics, rules, IOC extraction{consent ? ', threat-intel lookups and Gemini' : ''}. This can take up to a minute.
            </Notice>
          )}
          {runError && <ErrorState error={runError} title="Analysis failed" />}
        </div>

        <div className="min-w-0 lg:col-span-2">
          <Card title="Pre-analysis preview" className="lg:sticky lg:top-6">
            {previewError ? <ErrorState error={previewError} title="Could not parse this email" /> :
              preview ? <PreviewPanel p={preview} /> : (
                <p className="text-sm text-slate-500">Run <strong className="text-slate-300">Safe preview</strong> to see the sender, recipients and plain text before anything is saved or sent externally. HTML is never rendered here.</p>
              )}
          </Card>
        </div>
      </div>
    </>
  );
}

function Row({ k, children }) {
  return (
    <div className="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-2 py-1.5 text-sm">
      <dt className="text-slate-500">{k}</dt>
      <dd className="min-w-0 break-words text-slate-200 [overflow-wrap:anywhere]">{children}</dd>
    </div>
  );
}

function PreviewPanel({ p }) {
  const m = p.metadata ?? {};
  return (
    <div className="flex flex-col gap-4">
      <dl className="divide-y divide-line/60">
        <Row k="Subject"><Iso fallback="(no subject)">{m.subject}</Iso></Row>
        <Row k="From"><Iso>{m.from ? addr(m.from) : null}</Iso></Row>
        <Row k="To">{(m.to ?? []).length ? m.to.map((t, i) => <Fragment key={i}>{i > 0 && ', '}<Iso>{addr(t)}</Iso></Fragment>) : '—'}</Row>
        {m.replyTo?.address && (
          <Row k="Reply-To">
            <Iso>{addr(m.replyTo)}</Iso>{' '}
            {m.from?.domain && m.replyTo.domain && m.replyTo.domain !== m.from.domain && <Badge tone="moderate">differs from From</Badge>}
          </Row>
        )}
        <Row k="Return-Path"><Iso>{m.returnPath?.address}</Iso></Row>
        <Row k="Date">{formatDate(m.date)}</Row>
      </dl>
      <div className="flex flex-wrap gap-2">
        <Badge tone="info">{p.urlCount ?? 0} URL{p.urlCount === 1 ? '' : 's'}</Badge>
        <Badge tone={p.attachments?.length ? 'moderate' : 'neutral'}>{p.attachments?.length ?? 0} attachment{p.attachments?.length === 1 ? '' : 's'}</Badge>
        {p.hasHtml && <Badge>HTML body (not rendered)</Badge>}
      </div>
      {p.parseWarnings?.length > 0 && (
        <Notice tone="moderate"><ShieldAlert className="mr-1 inline h-4 w-4" aria-hidden="true" />{p.parseWarnings.join(' · ')}</Notice>
      )}
      {p.attachments?.length > 0 && (
        <ul className="flex flex-col gap-1 text-xs">
          {p.attachments.map((a, i) => (
            <li key={`${a.sha256}-${i}`} className="rounded border border-line bg-panel-2 px-2 py-1.5">
              <span className="break-all font-mono text-slate-200"><Iso fallback="(unnamed)">{a.filename}</Iso></span>
              <span className="text-slate-500"> · <Iso>{a.contentType}</Iso> · {formatBytes(a.size)}</span>
            </li>
          ))}
        </ul>
      )}
      <div>
        <p className="mb-1 text-xs font-medium uppercase tracking-wider text-slate-500">Plain-text preview</p>
        <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-words rounded border border-line bg-canvas p-3 font-mono text-xs text-slate-300"><Iso fallback="(no text body)">{p.textPreview}</Iso></pre>
      </div>
    </div>
  );
}
