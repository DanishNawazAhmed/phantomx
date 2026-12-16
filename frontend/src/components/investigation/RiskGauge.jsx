import { label } from '../../lib/format.js';

const COLORS = { low: '#10b981', moderate: '#f59e0b', high: '#ef4444', critical: '#dc2626' };

/** Semi-circular 0–100 gauge. */
export default function RiskGauge({ score = 0, level }) {
  const s = Math.max(0, Math.min(100, Number(score) || 0));
  const r = 80;
  const len = Math.PI * r;
  const color = COLORS[level] ?? '#3b82f6';
  return (
    <figure className="flex flex-col items-center" aria-label={`Risk score ${s} of 100, ${label(level)}`} role="img">
      <svg viewBox="0 0 200 115" className="w-48 max-w-full" aria-hidden="true">
        <path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="#1f2937" strokeWidth="16" strokeLinecap="round" />
        <path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke={color} strokeWidth="16" strokeLinecap="round"
          strokeDasharray={`${(s / 100) * len} ${len}`} />
        <text x="100" y="88" textAnchor="middle" className="fill-white" style={{ font: '600 34px system-ui, sans-serif' }}>{s}</text>
        <text x="100" y="108" textAnchor="middle" style={{ font: '12px system-ui, sans-serif', fill: '#94a3b8' }}>/ 100</text>
      </svg>
      <figcaption className="mt-1 text-sm font-semibold uppercase tracking-wider" style={{ color }}>{label(level)} risk</figcaption>
    </figure>
  );
}
