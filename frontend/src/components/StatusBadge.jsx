const TONES = {
  ok: 'border-safe/40 bg-safe/10 text-safe',
  warn: 'border-moderate/40 bg-moderate/10 text-moderate',
  error: 'border-high/40 bg-high/10 text-high',
  info: 'border-info/40 bg-info/10 text-info'
};

export function StatusBadge({ tone = 'info', children }) {
  return (
    <span className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-xs font-medium ${TONES[tone]}`}>
      <span className="h-1.5 w-1.5 rounded-full bg-current" aria-hidden="true" />
      {children}
    </span>
  );
}
