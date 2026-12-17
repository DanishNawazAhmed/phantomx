// Gemini (Phase 8, Alan D-03): email- and user-controlled text is bidi-isolated. A U+202E (RLO) in an attachment
// filename must not reorder what the analyst sees: the control is stripped and the value sits in its own <bdi>.
import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { mockFetchRoutes, renderAt } from '../helpers.jsx';

vi.mock('../../src/auth/AuthContext.jsx', async () => (await import('../helpers.jsx')).mockAuthModule());
import { stripBidi } from '../../src/lib/format.js';
import { stripBidi as triageStripBidi } from '../../src/components/mailbox/TriageTable.jsx';
import { Iso } from '../../src/components/ui.jsx';
import { ReportPreview } from '../../src/components/gemini/ReportPreview.jsx';
import { investigationLabel } from '../../src/components/gemini/shared.jsx';
import InvestigationDetail from '../../src/pages/InvestigationDetail.jsx';
import History from '../../src/pages/History.jsx';

const RLO = '\u202E';
const RLO_FILE = `invoice${RLO}fdp.exe`; // displays as "invoiceexe.pdf" without isolation
const SAFE_FILE = 'invoicefdp.exe';
const BIDI_ANY = /[\u061C\u200B\u200E\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/;

/** The <bdi> that holds exactly this text. */
const bdiWith = (text) => screen.getAllByText(text).find((el) => el.tagName === 'BDI');

describe('stripBidi / <Iso>', () => {
  it('removes embedding, override, isolate, mark and zero-width controls and keeps other text', () => {
    const all = '\u202Aa\u202Bb\u202Cc\u202Dd\u202Ee\u2066f\u2067g\u2068h\u2069';
    expect(stripBidi(all)).toBe('abcdefgh');
    // Marks and invisible padding, same set as backend utils/bidi.js.
    expect(stripBidi('\u200Ea\u200Fb\u061Cc\u200Bd\u2060e\uFEFFf')).toBe('abcdef');
    // ZWNJ/ZWJ stay: real scripts and emoji sequences need them.
    expect(stripBidi('a\u200Cb 👩\u200D💻')).toBe('a\u200Cb 👩\u200D💻');
    expect(stripBidi('שלום world')).toBe('שלום world');
    expect(stripBidi(null)).toBeNull();
    expect(triageStripBidi).toBe(stripBidi);
  });

  it('wraps text in <bdi> without bidi controls and falls back for empty values', () => {
    const { container } = render(<p><Iso>{RLO_FILE}</Iso> | <Iso fallback="(none)">{''}</Iso></p>);
    const bdi = container.querySelector('bdi');
    expect(bdi.textContent).toBe(SAFE_FILE);
    expect(container.textContent).toBe(`${SAFE_FILE} | (none)`);
  });

  it('strips controls from <option> labels, which cannot hold <bdi>', () => {
    expect(investigationLabel({ incidentId: 'PHX-1', subject: `Pay ${RLO}now` })).toBe('PHX-1 · Pay now');
  });
});

describe('RLO attachment filename (D-03)', () => {
  const inv = {
    id: 'a1', incidentId: 'PHX-20261217-0001', createdAt: '2026-12-17T10:00:00Z', source: 'upload', status: 'completed',
    riskScore: 70, riskLevel: 'high', externalLookupConsent: false, parseWarnings: [],
    email: {
      subject: `Invoice ${RLO}fdp.exe attached`, from: { name: `Billing ${RLO}tseT`, address: 'billing@evil.example.test', domain: 'evil.example.test' },
      to: [], date: null, urls: [],
      attachments: [{ filename: RLO_FILE, contentType: 'application/pdf', size: 1024, sha256: 'a'.repeat(64) }]
    },
    scoreBreakdown: [], detections: [], iocs: [], threatIntel: [],
    mitreMappings: [{ techniqueId: 'T1204.002', name: 'Malicious File', tactic: 'Execution', confidence: 'medium', explanation: `Opens ${RLO_FILE}` }],
    aiAnalysis: { status: 'skipped_no_consent' }, tiBudget: { skipped: [] }, feedback: null
  };

  it('Investigation Detail isolates the filename, subject and sender', async () => {
    mockFetchRoutes({ 'GET /investigations/a1': { investigation: inv } });
    renderAt(<InvestigationDetail />, { route: '/investigations/a1', path: '/investigations/:id' });
    const h1 = await screen.findByRole('heading', { level: 1 });
    expect(h1.querySelector('bdi')).toHaveTextContent('Invoice fdp.exe attached');
    expect(bdiWith('Billing tseT <billing@evil.example.test>')).toBeTruthy();

    await userEvent.click(screen.getByRole('tab', { name: /IOCs/ }));
    const cell = bdiWith(SAFE_FILE);
    expect(cell).toBeTruthy();
    expect(cell.closest('td')).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(BIDI_ANY);

    await userEvent.click(screen.getByRole('tab', { name: /MITRE/ }));
    const why = screen.getByText(`Opens ${SAFE_FILE}`);
    expect(why.tagName).toBe('BDI');
    expect(document.body.textContent).not.toMatch(BIDI_ANY);
  });

  it('Report preview isolates the attachment filename and metadata', () => {
    const report = {
      investigationId: 'a1',
      report: {
        incidentId: 'PHX-20261217-0001', riskLevel: 'high', riskScore: 70,
        emailMetadata: { subject: `Invoice ${RLO}fdp.exe`, from: 'billing@evil[.]example[.]test', attachments: [{ filename: RLO_FILE, size: 10 }] }
      }
    };
    render(<MemoryRouter><ReportPreview report={report} /></MemoryRouter>);
    expect(bdiWith(SAFE_FILE)).toBeTruthy();
    expect(bdiWith('Invoice fdp.exe')).toBeTruthy();
    expect(document.body.textContent).not.toMatch(BIDI_ANY);
  });

  it('History rows isolate the subject and sender', async () => {
    mockFetchRoutes({
      'GET /investigations': {
        items: [{ id: 'a1', incidentId: 'PHX-1', subject: `Re: ${RLO}gnp.scr`, fromAddress: `x${RLO}@evil.example.test`, riskLevel: 'high', riskScore: 70, status: 'completed', createdAt: '2026-12-17T10:00:00Z' }],
        total: 1, page: 1, limit: 20
      }
    });
    renderAt(<History />, { route: '/investigations' });
    expect(await screen.findByText('Re: gnp.scr')).toHaveProperty('tagName', 'BDI');
    expect(bdiWith('x@evil.example.test')).toBeTruthy();
    expect(screen.getByText('Re: gnp.scr').closest('p')).toHaveAttribute('title', 'Re: gnp.scr');
  });
});
