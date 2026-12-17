// Page 10: Settings & System Health (Gemini, Phase 6). Contract: architecture-and-contracts.md §4.7.
// API keys live only in server environment variables: this page shows whether each is configured, never a value.
import { useEffect, useId, useState } from 'react';
import { Activity, KeyRound, RotateCcw, Save, SlidersHorizontal } from 'lucide-react';
import { api } from '../services/api.js';
import { useApi } from '../hooks/useApi.js';
import { useAuth } from '../auth/AuthContext.jsx';
import {
  PageHeader, Card, Button, Badge, AsyncView, ErrorState, Notice, Field, Input, Toggle, ConfirmButton, Mono, cx
} from '../components/ui.jsx';
import { formatDate, label } from '../lib/format.js';

export const CONSENT_COPY =
  'With consent on, new investigations send the email’s content (headers, text and extracted indicators) to Google Gemini for AI analysis, and indicators to VirusTotal, URLhaus and AbuseIPDB for reputation checks. On the Gemini free tier, Google may use submitted content to improve its products, and human reviewers may read it. Do not submit private or sensitive emails unless you accept this.';

const INTEGRATION_NAMES = {
  gemini: 'Google Gemini (AI analysis)',
  virustotal: 'VirusTotal',
  urlhaus: 'URLhaus',
  abuseipdb: 'AbuseIPDB',
  gmailOAuth: 'Gmail import (OAuth)',
  mailboxEncryption: 'Mailbox token encryption'
};

export const LIMITS = {
  weight: { min: 0, max: 30 },
  cap: { min: 0, max: 50 },
  band: { min: 1, max: 99 }
};
const BAND_KEYS = ['low', 'moderate', 'high'];
const BAND_LABELS = { low: 'Low ends at', moderate: 'Moderate ends at', high: 'High ends at' };

/* ---------------- Integrations + health ---------------- */

function Integrations() {
  const { data, error, loading, reload } = useApi((signal) => api.integrations({ signal }), []);
  return (
    <Card title="Integrations">
      <AsyncView loading={loading} error={error} data={data} onRetry={reload}>
        {(d) => (
          <div className="flex flex-col gap-3">
            <ul className="flex flex-col divide-y divide-line/60">
              {(d.integrations ?? []).map((i) => (
                <li key={i.key} className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                  <div className="min-w-0">
                    <p className="text-sm text-slate-200">{INTEGRATION_NAMES[i.key] ?? label(i.key)}</p>
                    {i.detail && <p className="text-xs text-slate-500">{i.detail}</p>}
                  </div>
                  <Badge tone={i.configured ? 'safe' : 'neutral'} dot>{i.configured ? 'Configured' : 'Not configured'}</Badge>
                </li>
              ))}
            </ul>
            {d.geminiModel && <p className="text-xs text-slate-400">Gemini model: <Mono>{d.geminiModel}</Mono></p>}
            <p className="flex items-start gap-2 text-xs text-slate-500">
              <KeyRound className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              Keys are set as server environment variables by the administrator. They are never shown or entered in the browser.
            </p>
          </div>
        )}
      </AsyncView>
    </Card>
  );
}

function Health() {
  const { data, error, loading, reload } = useApi((signal) => api.health({ signal }), []);
  return (
    <Card title="System health" actions={<Button size="sm" variant="ghost" icon={Activity} onClick={reload} loading={loading && Boolean(data)}>Check again</Button>}>
      <AsyncView loading={loading} error={error} data={data} onRetry={reload}>
        {(d) => (
          <dl className="grid grid-cols-[8rem_minmax(0,1fr)] gap-y-2 text-sm">
            <dt className="text-slate-500">API</dt>
            <dd><Badge tone={d.status === 'ok' ? 'safe' : 'high'} dot>{d.status === 'ok' ? 'Online' : label(d.status)}</Badge></dd>
            <dt className="text-slate-500">Database</dt>
            <dd><Badge tone={d.db === 'up' ? 'safe' : 'high'} dot>{d.db === 'up' ? 'Connected' : 'Unavailable'}</Badge></dd>
            {d.version && (<><dt className="text-slate-500">Version</dt><dd><Mono>{d.version}</Mono></dd></>)}
            {d.time && (<><dt className="text-slate-500">Server time</dt><dd className="text-slate-300">{formatDate(d.time)}</dd></>)}
          </dl>
        )}
      </AsyncView>
    </Card>
  );
}

/* ---------------- Preferences ---------------- */

function Preferences() {
  const { user, refreshUser } = useAuth();
  const id = useId();
  const current = user?.settings?.externalLookupDefault === true;
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);
  const [saved, setSaved] = useState(false);

  const change = async (value) => {
    setSaving(true);
    setError(null);
    setSaved(false);
    try {
      await api.updatePreferences({ externalLookupDefault: value });
      await refreshUser();
      setSaved(true);
    } catch (err) {
      setError(err);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card title="Privacy and consent">
      <div className="flex flex-col gap-3">
        <Toggle
          id={id}
          checked={current}
          disabled={saving}
          onChange={change}
          label="Consent to external processing by default"
          description="Sets the starting position of the consent switch on the Analyze page. You can still change it for each email."
        />
        <Notice tone="moderate">{CONSENT_COPY}</Notice>
        <div aria-live="polite" className="empty:hidden">
          {saved && <p className="text-xs text-emerald-300">Saved. New analyses start with consent {current ? 'on' : 'off'}.</p>}
        </div>
        {error && <ErrorState error={error} title="Could not save the preference" />}
      </div>
    </Card>
  );
}

/* ---------------- Scoring ---------------- */

const toForm = (effective) => ({
  bands: Object.fromEntries(BAND_KEYS.map((k) => [k, String(effective?.bands?.[k] ?? '')])),
  categoryCaps: Object.fromEntries(Object.entries(effective?.categoryCaps ?? {}).map(([k, v]) => [k, String(v)])),
  ruleWeights: Object.fromEntries(Object.entries(effective?.ruleWeights ?? {}).map(([k, v]) => [k, String(v)])),
  aiModifierEnabled: effective?.aiModifierEnabled !== false
});

const parseIntIn = (raw, { min, max }) => {
  const s = String(raw).trim();
  if (!/^\d+$/.test(s)) return { error: `Whole number ${min}–${max}` };
  const n = Number(s);
  if (n < min || n > max) return { error: `Must be ${min}–${max}` };
  return { value: n };
};

/** Validates the form and builds the PUT body. Returns { body, errors }. Exported for tests. */
export function buildScoringBody(form, defaults) {
  const errors = {};
  const section = (name, limits) => {
    const out = {};
    for (const [k, raw] of Object.entries(form[name])) {
      const r = parseIntIn(raw, limits);
      if (r.error) errors[`${name}.${k}`] = r.error;
      else if (r.value !== defaults?.[name]?.[k]) out[k] = r.value;
    }
    return out;
  };
  const categoryCaps = section('categoryCaps', LIMITS.cap);
  const ruleWeights = section('ruleWeights', LIMITS.weight);

  const bands = {};
  for (const k of BAND_KEYS) {
    const r = parseIntIn(form.bands[k], LIMITS.band);
    if (r.error) errors[`bands.${k}`] = r.error;
    else bands[k] = r.value;
  }
  if (!BAND_KEYS.some((k) => errors[`bands.${k}`]) && !(bands.low < bands.moderate && bands.moderate < bands.high)) {
    errors.bands = 'Bands must be strictly increasing: low < moderate < high';
  }
  const sameBands = BAND_KEYS.every((k) => bands[k] === defaults?.bands?.[k]);
  const body = {
    ruleWeights,
    categoryCaps,
    bands: sameBands ? null : bands,
    aiModifierEnabled: form.aiModifierEnabled === defaults?.aiModifierEnabled ? null : form.aiModifierEnabled
  };
  return { body, errors };
}

/** Maps server 400 details (path "body.ruleWeights.R-URL-001") to form keys. */
function serverErrors(err) {
  const fields = {};
  const general = [];
  for (const d of err?.details ?? []) {
    const path = String(d.path ?? '').replace(/^body\.?/, '');
    if (path) fields[path] = d.message;
    else general.push(d.message);
  }
  return { fields, general };
}

function NumberField({ name, label: text, value, onChange, error, limits, defaultValue }) {
  const id = useId();
  const changed = defaultValue !== undefined && String(defaultValue) !== String(value).trim();
  return (
    <Field id={id} label={text} error={error} hint={`${limits.min}–${limits.max}${changed ? ` · default ${defaultValue}` : ''}`}>
      <Input
        id={id}
        name={name}
        inputMode="numeric"
        value={value}
        aria-invalid={error ? true : undefined}
        className={cx('font-mono', changed && 'border-info/60')}
        onChange={(e) => onChange(e.target.value)}
      />
    </Field>
  );
}

function ScoringForm({ data, onSaved }) {
  const aiId = useId();
  const { defaults, effective, overrides } = data;
  const [form, setForm] = useState(() => toForm(effective));
  const [errors, setErrors] = useState({});
  const [general, setGeneral] = useState([]);
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState(null);
  const [failure, setFailure] = useState(null);

  useEffect(() => { setForm(toForm(effective)); }, [effective]);

  const set = (section, key) => (v) => setForm((f) => ({ ...f, [section]: { ...f[section], [key]: v } }));
  const hasOverrides = overrides && Object.values(overrides).some((v) => v !== undefined && v !== null && !(typeof v === 'object' && !Object.keys(v).length));

  const submit = async (e) => {
    e.preventDefault();
    setNotice(null);
    setFailure(null);
    setGeneral([]);
    const { body, errors: local } = buildScoringBody(form, defaults);
    setErrors(local);
    if (Object.keys(local).length) return;
    setSaving(true);
    try {
      await api.updateScoring(body);
      setNotice('Scoring settings saved. They apply to new investigations.');
      onSaved();
    } catch (err) {
      if (err.status === 400 && err.details?.length) {
        const { fields, general: g } = serverErrors(err);
        setErrors(fields);
        setGeneral(g.length ? g : Object.keys(fields).length ? [] : [err.message]);
      } else {
        setFailure(err);
      }
    } finally {
      setSaving(false);
    }
  };

  const reset = async () => {
    setNotice(null);
    setFailure(null);
    setErrors({});
    setGeneral([]);
    try {
      await api.updateScoring({ ruleWeights: null, categoryCaps: null, bands: null, aiModifierEnabled: null });
      setNotice('Scoring reset to the defaults.');
      onSaved();
    } catch (err) {
      setFailure(err);
    }
  };

  const errorCount = Object.keys(errors).length;

  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-6">
      <p className="text-sm text-slate-400">
        The risk score is the sum of the matched rules&apos; weights, limited per category, then mapped to a risk level by the bands. Changes apply to new investigations only.
      </p>

      <fieldset className="flex flex-col gap-3">
        <legend className="mb-2 text-sm font-semibold text-slate-200">Risk bands</legend>
        <div className="grid gap-3 sm:grid-cols-3">
          {BAND_KEYS.map((k) => (
            <NumberField key={k} name={`bands.${k}`} label={BAND_LABELS[k]} value={form.bands[k]} onChange={set('bands', k)}
              error={errors[`bands.${k}`]} limits={LIMITS.band} defaultValue={defaults?.bands?.[k]} />
          ))}
        </div>
        <p className="text-xs text-slate-500">Scores above the high band are critical (up to 100).</p>
        {errors.bands && <p role="alert" className="text-xs text-red-300">{errors.bands}</p>}
      </fieldset>

      <fieldset className="flex flex-col gap-3">
        <legend className="mb-2 text-sm font-semibold text-slate-200">Category caps</legend>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {Object.keys(form.categoryCaps).map((k) => (
            <NumberField key={k} name={`categoryCaps.${k}`} label={label(k)} value={form.categoryCaps[k]} onChange={set('categoryCaps', k)}
              error={errors[`categoryCaps.${k}`]} limits={LIMITS.cap} defaultValue={defaults?.categoryCaps?.[k]} />
          ))}
        </div>
      </fieldset>

      <details className="rounded border border-line bg-panel-2/40 p-3" open={Object.keys(errors).some((k) => k.startsWith('ruleWeights.')) || undefined}>
        <summary className="cursor-pointer text-sm font-semibold text-slate-200 max-lg:py-2.5">Rule weights ({Object.keys(form.ruleWeights).length} rules)</summary>
        <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {Object.keys(form.ruleWeights).map((k) => (
            <NumberField key={k} name={`ruleWeights.${k}`} label={k} value={form.ruleWeights[k]} onChange={set('ruleWeights', k)}
              error={errors[`ruleWeights.${k}`]} limits={LIMITS.weight} defaultValue={defaults?.ruleWeights?.[k]} />
          ))}
        </div>
      </details>

      <Toggle
        id={aiId}
        checked={form.aiModifierEnabled}
        onChange={(v) => setForm((f) => ({ ...f, aiModifierEnabled: v }))}
        label="AI score modifier"
        description={`Lets the AI analysis adjust the score by up to ±${effective?.aiModifierMax ?? defaults?.aiModifierMax ?? 10} points. Only used for investigations created with consent.`}
      />

      <div aria-live="polite" className="flex flex-col gap-2 empty:hidden">
        {errorCount > 0 && <Notice tone="high" role="alert">Fix {errorCount === 1 ? 'the highlighted field' : `${errorCount} highlighted fields`} before saving.</Notice>}
        {general.length > 0 && (
          <Notice tone="high" role="alert"><ul className="list-disc pl-4">{general.map((m, i) => <li key={i}>{m}</li>)}</ul></Notice>
        )}
        {notice && <Notice tone="safe">{notice}</Notice>}
      </div>
      {failure && <ErrorState error={failure} title="Could not save scoring settings" />}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <ConfirmButton icon={RotateCcw} confirmLabel="Reset all to defaults" onConfirm={reset}>Reset to defaults</ConfirmButton>
        <Button type="submit" variant="primary" icon={Save} loading={saving}>Save scoring</Button>
      </div>
      {!hasOverrides && <p className="-mt-3 text-xs text-slate-500">Currently using the default scoring.</p>}
    </form>
  );
}

function Scoring() {
  const { data, error, loading, reload } = useApi((signal) => api.scoringSettings({ signal }), []);
  return (
    <Card title={<span className="inline-flex items-center gap-2"><SlidersHorizontal className="h-4 w-4" aria-hidden="true" />Scoring</span>}>
      <AsyncView loading={loading} error={error} data={data} onRetry={reload}>
        {(d) => <ScoringForm data={d} onSaved={reload} />}
      </AsyncView>
    </Card>
  );
}

export default function Settings() {
  return (
    <>
      <PageHeader title="Settings & System Health" description="Integrations, privacy defaults and scoring for your account." />
      <div className="grid gap-6 lg:grid-cols-2">
        <Integrations />
        <div className="flex flex-col gap-6">
          <Health />
          <Preferences />
        </div>
        <div className="lg:col-span-2"><Scoring /></div>
      </div>
    </>
  );
}
