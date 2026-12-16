/**
 * Module J: server-side PDF for an incident report (pdfkit).
 *
 *   renderPdf(report) -> Promise<Buffer>
 *
 * Text only: no remote images, no links are made clickable, IOCs are printed defanged (threat
 * model T15). The built-in Helvetica font only covers Latin-1, so other characters are printed as
 * "?"; the JSON export keeps exact values.
 */
import PDFDocument from 'pdfkit';

const COLORS = { critical: '#B91C1C', high: '#DC2626', moderate: '#D97706', low: '#059669' };
const MARGIN = 50;

// Control characters (except newline/tab), zero-width, bidi overrides/isolates, BOM, soft hyphen,
// variation selectors and Unicode tag characters: removed before writing (no reordered or hidden text).
const STRIP = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u034F\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;
// Longest run without a break opportunity; longer runs get a space so pdfkit can wrap them.
const MAX_RUN = 80;

/** Strip control/bidi characters, keep printable Latin-1 only (Helvetica's WinAnsi encoding); everything else becomes "?". */
export function pdfSafe(value, max = 2000) {
  if (value === null || value === undefined || value === '') return '-';
  let s = typeof value === 'string' ? value : String(value);
  if (s.length > max * 2) s = s.slice(0, max * 2);
  s = s.replace(STRIP, '');
  if (s.length > max) s = `${s.slice(0, max)}...`;
  return s
    .replace(/…/g, '...')
    .replace(/[‘’]/g, "'")
    .replace(/[“”]/g, '"')
    .replace(/[–—]/g, '-')
    .replace(/\r\n?/g, '\n')
    .replace(/\t/g, ' ')
    .replace(/[^\n\x20-\x7E\xA0-\xFF]/g, '?')
    .replace(new RegExp(`[^\\s]{${MAX_RUN}}(?=[^\\s])`, 'g'), (run) => `${run} `);
}

/** Download filename: PHX-YYYYMMDD-XXXXXX.pdf, restricted to [A-Z0-9-]. */
export function reportFilename(incidentId, ext = 'pdf') {
  const safe = String(incidentId ?? '').toUpperCase().replace(/[^A-Z0-9-]/g, '').slice(0, 40) || 'PHX-REPORT';
  return `${safe}.${ext}`;
}

function heading(doc, text) {
  if (doc.y > doc.page.height - 120) doc.addPage();
  doc.moveDown(0.8).font('Helvetica-Bold').fontSize(13).fillColor('#111827').text(pdfSafe(text));
  doc.moveTo(MARGIN, doc.y + 2).lineTo(doc.page.width - MARGIN, doc.y + 2).strokeColor('#D1D5DB').stroke();
  doc.moveDown(0.4).font('Helvetica').fontSize(9.5).fillColor('#1F2937');
}

function field(doc, label, value) {
  doc.font('Helvetica-Bold').text(`${pdfSafe(label)}: `, { continued: true }).font('Helvetica').text(pdfSafe(value));
}

function bullets(doc, items, empty = 'None.') {
  if (!items?.length) {
    doc.fillColor('#6B7280').text(empty).fillColor('#1F2937');
    return;
  }
  for (const item of items) doc.text(`- ${pdfSafe(item)}`, { indent: 6 });
}

/**
 * @param {object} report output of buildReport()
 * @returns {Promise<Buffer>}
 */
export function renderPdf(report) {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({
      size: 'A4',
      margin: MARGIN,
      bufferPages: true,
      info: { Title: `PhantomX incident report ${pdfSafe(report.incidentId)}`, Author: 'PhantomX', Creator: 'PhantomX' }
    });
    const chunks = [];
    doc.on('data', (c) => chunks.push(c));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    try {
      const c = report.classification ?? {};
      const level = report.riskLevel ?? 'low';

      doc.font('Helvetica-Bold').fontSize(18).fillColor('#111827').text('PhantomX SOC Incident Report');
      doc.font('Helvetica').fontSize(10).fillColor('#4B5563').text(`Incident ${pdfSafe(report.incidentId)}  |  Generated ${pdfSafe(report.generatedAt)}`);
      doc.moveDown(0.6);
      doc.font('Helvetica-Bold').fontSize(14).fillColor(COLORS[level] ?? '#111827').text(`${level.toUpperCase()}  ${report.riskScore ?? 0}/100`);
      doc.font('Helvetica').fontSize(10).fillColor('#1F2937').text(pdfSafe(c.verdict));
      if (c.analystLabelText) doc.text(`Analyst verdict: ${pdfSafe(c.analystLabelText)}`);
      if (c.analystNotes) doc.text(`Analyst notes: ${pdfSafe(c.analystNotes, 1500)}`);
      doc.fontSize(9.5);

      const m = report.emailMetadata ?? {};
      heading(doc, 'Email metadata');
      field(doc, 'Subject', m.subject);
      field(doc, 'From', m.from);
      field(doc, 'Reply-To', m.replyTo);
      field(doc, 'Return-Path', m.returnPath);
      field(doc, 'To', (m.to ?? []).join(', '));
      field(doc, 'Date', m.date);
      field(doc, 'Message-ID', m.messageId);
      field(doc, 'Source', m.source);
      field(doc, 'URLs found', m.urlCount);
      field(doc, 'Attachments', (m.attachments ?? []).map((a) => `${a.filename ?? '(unnamed)'} (${a.contentType ?? '?'}, ${a.size ?? '?'} bytes)`).join('; '));
      if (m.textBodyExcerpt) {
        doc.font('Helvetica-Bold').text('Body excerpt (plain text, defanged):').font('Helvetica');
        doc.fillColor('#4B5563').text(pdfSafe(m.textBodyExcerpt, 1000), { indent: 12 }).fillColor('#1F2937');
      }

      heading(doc, 'Confirmed evidence');
      bullets(doc, report.confirmedEvidence, 'No confirmed evidence of malicious activity.');
      heading(doc, 'Suspected activity');
      bullets(doc, report.suspectedActivity);
      heading(doc, 'Unavailable data');
      bullets(doc, report.unavailableData);

      heading(doc, 'Risk score breakdown');
      if (!report.scoreBreakdown?.length) doc.text('No contributing factors (score 0).');
      for (const s of report.scoreBreakdown ?? []) {
        doc.text(`${pdfSafe(s.factorId)} [${pdfSafe(s.category)}]  +${s.pointsApplied ?? 0}${s.capApplied ? ` (raw ${s.pointsRaw}, capped)` : ''}  ${pdfSafe(s.label)}`);
        if (s.justification) doc.fillColor('#6B7280').text(pdfSafe(s.justification), { indent: 12 }).fillColor('#1F2937');
      }

      const auth = report.authenticationTable ?? { rows: [] };
      heading(doc, 'Email authentication');
      doc.fillColor('#92400E').text(pdfSafe(auth.disclaimer)).fillColor('#1F2937');
      for (const r of auth.rows ?? []) {
        doc.text(`${pdfSafe(r.check)}: ${pdfSafe(r.result)}${r.domain ? ` (${pdfSafe(r.domain)})` : ''}${r.policy ? ` policy=${pdfSafe(r.policy)}` : ''}`);
        if (r.evidence) doc.fillColor('#6B7280').text(pdfSafe(r.evidence, 300), { indent: 12 }).fillColor('#1F2937');
      }

      heading(doc, 'Detection findings');
      if (!report.detectionFindings?.length) doc.text('No rules matched.');
      for (const d of report.detectionFindings ?? []) {
        doc.font('Helvetica-Bold').text(`${pdfSafe(d.ruleId)} ${pdfSafe(d.name)} (${pdfSafe(d.severity)}, ${pdfSafe(d.category)})`).font('Helvetica');
        if (d.evidence) doc.fillColor('#6B7280').text(`Evidence: ${pdfSafe(d.evidence)}`, { indent: 12 }).fillColor('#1F2937');
      }

      heading(doc, 'Indicators of compromise (defanged)');
      if (!report.iocs?.length) doc.text('No IOCs extracted.');
      for (const i of report.iocs ?? []) {
        doc.text(`[${pdfSafe(i.type)}] ${pdfSafe(i.value, 500)}  reputation: ${pdfSafe(i.reputationStatus)}`);
      }

      const ti = report.threatIntelSummary ?? {};
      heading(doc, 'Threat intelligence');
      if (!ti.externalLookupConsent) doc.text('Not performed: no consent for external lookups.');
      else {
        const v = ti.verdictCounts ?? {};
        doc.text(`Verdicts: malicious ${v.malicious ?? 0}, suspicious ${v.suspicious ?? 0}, clean ${v.clean ?? 0}, unknown ${v.unknown ?? 0}`);
        for (const r of ti.records ?? []) {
          doc.text(`${pdfSafe(r.provider)}  ${pdfSafe(r.indicatorType)}  ${pdfSafe(r.indicator, 300)}  status=${pdfSafe(r.status)} verdict=${pdfSafe(r.verdict)}`);
        }
      }

      heading(doc, 'MITRE ATT&CK mappings');
      if (!report.mitreMappings?.length) doc.text('No techniques mapped.');
      for (const t of report.mitreMappings ?? []) {
        doc.font('Helvetica-Bold').text(`${pdfSafe(t.techniqueId)} ${pdfSafe(t.name)} (${pdfSafe(t.tactic)}, ${pdfSafe(t.confidence)} confidence)`).font('Helvetica');
        if (t.explanation) doc.text(pdfSafe(t.explanation), { indent: 12 });
      }

      if (report.aiSummary) {
        heading(doc, 'AI summary (Gemini, not verified)');
        doc.fillColor('#92400E').text(pdfSafe(report.aiSummary.label)).fillColor('#1F2937');
        doc.text(pdfSafe(report.aiSummary.summary));
        if (report.aiSummary.recommendedContainmentActions?.length) {
          doc.moveDown(0.3).font('Helvetica-Bold').text('AI-suggested containment actions').font('Helvetica');
          bullets(doc, report.aiSummary.recommendedContainmentActions);
        }
      }

      heading(doc, 'Business impact assessment');
      doc.text(pdfSafe(report.businessImpact, 4000));
      heading(doc, 'Containment steps');
      bullets(doc, report.containmentSteps);
      heading(doc, 'Remediation steps');
      bullets(doc, report.remediationSteps);
      heading(doc, 'Disclaimers');
      doc.fillColor('#6B7280');
      bullets(doc, report.disclaimers ?? [report.notice]);
      doc.text('- Non-Latin characters are shown as "?". Use the JSON export for exact values.', { indent: 6 });

      const range = doc.bufferedPageRange();
      for (let i = range.start; i < range.start + range.count; i += 1) {
        doc.switchToPage(i);
        const bottom = doc.page.margins.bottom;
        doc.page.margins.bottom = 0;
        doc.font('Helvetica').fontSize(8).fillColor('#9CA3AF')
          .text(`PhantomX  |  ${pdfSafe(report.incidentId)}  |  Page ${i + 1} of ${range.count}`, MARGIN, doc.page.height - 35, { width: doc.page.width - 2 * MARGIN, align: 'center' });
        doc.page.margins.bottom = bottom;
      }
      doc.end();
    } catch (err) {
      reject(err);
    }
  });
}
