import { useMemo, useState } from 'react';
import { ShieldAlert } from 'lucide-react';
import { buildPreviewDocument } from '../lib/sanitizeEmailHtml.js';
import { Notice, Toggle } from './ui.jsx';

/**
 * Plain text by default. Sanitised HTML only on request, inside an iframe with an EMPTY sandbox
 * (no scripts, no same-origin, no forms, no popups, no top navigation). Never add allow-scripts.
 */
export default function SafeHtmlPreview({ textBody, htmlBody }) {
  const [showHtml, setShowHtml] = useState(false);
  const srcDoc = useMemo(() => (showHtml && htmlBody ? buildPreviewDocument(htmlBody) : ''), [showHtml, htmlBody]);

  return (
    <div className="flex flex-col gap-3">
      {htmlBody && (
        <Toggle id="show-html" checked={showHtml} onChange={setShowHtml} label="Show sanitised HTML"
          description="Scripts, forms, remote images and links are removed; rendered in an isolated sandbox." />
      )}
      {showHtml && htmlBody ? (
        <>
          <Notice tone="moderate"><ShieldAlert className="mr-1 inline h-4 w-4" aria-hidden="true" />Rendered from attacker-controlled HTML. Links are disabled and remote content is blocked.</Notice>
          <iframe title="Sanitised email HTML preview" sandbox="" referrerPolicy="no-referrer" srcDoc={srcDoc}
            className="h-[28rem] w-full rounded border border-line bg-white" />
        </>
      ) : (
        <pre className="max-h-[28rem] overflow-auto whitespace-pre-wrap break-words rounded border border-line bg-canvas p-3 font-mono text-xs text-slate-300">
          {textBody || (htmlBody ? '(no plain-text part; enable the sanitised HTML view above)' : '(empty body)')}
        </pre>
      )}
    </div>
  );
}
