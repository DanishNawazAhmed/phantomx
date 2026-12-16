import { Badge, EmptyState } from '../ui.jsx';
import { label } from '../../lib/format.js';

const SOURCE_TONE = { rule: 'info', auth: 'moderate', threatIntel: 'high', ai: 'neutral' };
const SOURCE_LABEL = { rule: 'Rule', auth: 'Auth', threatIntel: 'Threat intel', ai: 'AI modifier' };

export default function ScoreBreakdown({ items = [] }) {
  if (!items.length) return <EmptyState title="No scoring factors">No rule, authentication or threat-intel factor added points.</EmptyState>;
  const max = Math.max(...items.map((i) => Math.abs(i.pointsApplied ?? 0)), 1);
  return (
    <ul className="flex flex-col gap-3">
      {items.map((f, idx) => (
        <li key={`${f.factorId}-${idx}`}>
          <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
            <span className="flex min-w-0 items-center gap-2">
              <Badge tone={SOURCE_TONE[f.source] ?? 'neutral'}>{SOURCE_LABEL[f.source] ?? label(f.source)}</Badge>
              <span className="truncate text-slate-200" title={f.label}>{f.label}</span>
            </span>
            <span className="font-mono text-xs text-slate-300">
              {f.pointsApplied > 0 ? '+' : ''}{f.pointsApplied}
              {f.capApplied && <span className="ml-1 text-amber-300" title={`Raw ${f.pointsRaw}, trimmed by category cap`}>(cap, raw {f.pointsRaw})</span>}
            </span>
          </div>
          <div className="mt-1 h-1.5 rounded bg-panel-2" aria-hidden="true">
            <div className={`h-1.5 rounded ${f.pointsApplied < 0 ? 'bg-safe' : 'bg-high/80'}`} style={{ width: `${(Math.abs(f.pointsApplied ?? 0) / max) * 100}%` }} />
          </div>
          {f.justification && <p className="mt-1 text-xs text-slate-500">{f.justification}</p>}
        </li>
      ))}
    </ul>
  );
}
