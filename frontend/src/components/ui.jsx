// Shared UI primitives for every page. Dark SOC theme tokens live in src/index.css.
import { useId, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle, ChevronLeft, ChevronRight, Inbox, Loader2, RefreshCw } from 'lucide-react';
import { label as toLabel, stripBidi } from '../lib/format.js';

const cx = (...c) => c.filter(Boolean).join(' ');
export { cx };

// Touch targets (Phase 8): below the lg breakpoint (phones and tablets) controls get at least a 40 px hit area.
// Desktop sizes stay exactly as before. Standalone text links use 'max-lg:inline-flex max-lg:min-h-10 max-lg:items-center'.
const TAP_BOX = 'max-lg:min-h-10 max-lg:min-w-10';

export function PageHeader({ title, description, actions }) {
  return (
    <header className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
      <div className="min-w-0">
        <h1 className="text-xl font-semibold tracking-tight text-white [overflow-wrap:anywhere]">{title}</h1>
        {description && <p className="mt-1 text-sm text-slate-400">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}

export function Card({ title, actions, children, className, bodyClassName, as: Tag = 'section' }) {
  const id = useId();
  return (
    <Tag className={cx('min-w-0 rounded-lg border border-line bg-panel', className)} aria-labelledby={title ? id : undefined}>
      {(title || actions) && (
        <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 border-b border-line px-4 py-3">
          {title && <h2 id={id} className="text-sm font-semibold text-slate-200">{title}</h2>}
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </div>
      )}
      <div className={cx('p-4', bodyClassName)}>{children}</div>
    </Tag>
  );
}

const BTN = {
  primary: 'border-info bg-info text-white hover:bg-blue-500',
  secondary: 'border-line bg-panel-2 text-slate-200 hover:border-slate-500 hover:text-white',
  danger: 'border-high/50 bg-high/10 text-high hover:bg-high/20',
  ghost: 'border-transparent bg-transparent text-slate-300 hover:bg-panel-2 hover:text-white'
};

export function Button({ variant = 'secondary', size = 'md', loading = false, icon: Icon, children, className, disabled, type = 'button', ...rest }) {
  return (
    <button
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={cx(
        'inline-flex items-center justify-center gap-1.5 rounded border font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-info disabled:cursor-not-allowed disabled:opacity-50',
        size === 'sm' ? 'px-2.5 py-1 text-xs' : 'px-3.5 py-2 text-sm',
        TAP_BOX,
        BTN[variant],
        className
      )}
      {...rest}
    >
      {loading ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : Icon ? <Icon className="h-4 w-4" aria-hidden="true" /> : null}
      {children}
    </button>
  );
}

/** Router link styled as a Button (avoids nesting <button> inside <a>). */
export function ButtonLink({ to, variant = 'secondary', size = 'md', icon: Icon, children, className, ...rest }) {
  return (
    <Link
      to={to}
      className={cx(
        'inline-flex items-center justify-center gap-1.5 rounded border font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-info',
        size === 'sm' ? 'px-2.5 py-1 text-xs' : 'px-3.5 py-2 text-sm',
        TAP_BOX,
        BTN[variant],
        className
      )}
      {...rest}
    >
      {Icon && <Icon className="h-4 w-4" aria-hidden="true" />}
      {children}
    </Link>
  );
}

const TONES = {
  critical: 'border-critical/50 bg-critical/15 text-red-300',
  high: 'border-high/40 bg-high/10 text-red-300',
  moderate: 'border-moderate/40 bg-moderate/10 text-amber-300',
  info: 'border-info/40 bg-info/10 text-blue-300',
  safe: 'border-safe/40 bg-safe/10 text-emerald-300',
  neutral: 'border-line bg-panel-2 text-slate-300'
};

export function Badge({ tone = 'neutral', children, dot = false, className, title }) {
  return (
    <span title={title} className={cx('inline-flex items-center gap-1.5 whitespace-nowrap rounded border px-2 py-0.5 text-xs font-medium', TONES[tone] ?? TONES.neutral, className)}>
      {dot && <span className="h-1.5 w-1.5 rounded-full bg-current" aria-hidden="true" />}
      {children}
    </span>
  );
}

export function RiskBadge({ level, score }) {
  const tone = { critical: 'critical', high: 'high', moderate: 'moderate', low: 'safe' }[level] ?? 'neutral';
  return (
    <Badge tone={tone} dot>
      {toLabel(level)}
      {Number.isFinite(score) && <span className="font-mono opacity-80">{score}</span>}
    </Badge>
  );
}

export function Loading({ label = 'Loading…', className }) {
  return (
    <div role="status" className={cx('flex items-center justify-center gap-2 py-10 text-sm text-slate-400', className)}>
      <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
      {label}
    </div>
  );
}

export function ErrorState({ error, onRetry, title = 'Something went wrong' }) {
  const message = error?.status === 429 ? 'Too many requests. Wait a few minutes and try again.' : error?.message || 'Unknown error';
  return (
    <div role="alert" className="flex flex-col gap-3 rounded-lg border border-high/40 bg-high/10 p-4 text-sm text-red-200 sm:flex-row sm:items-center sm:justify-between">
      <div className="flex items-start gap-2">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
        <div>
          <p className="font-medium">{title}</p>
          <p className="text-red-300/90">{message}</p>
        </div>
      </div>
      {onRetry && <Button size="sm" variant="danger" icon={RefreshCw} onClick={onRetry}>Retry</Button>}
    </div>
  );
}

export function EmptyState({ icon: Icon = Inbox, title, children, action }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 py-12 text-center">
      <Icon className="h-8 w-8 text-slate-600" aria-hidden="true" />
      <p className="text-sm font-medium text-slate-300">{title}</p>
      {children && <p className="max-w-md text-sm text-slate-500">{children}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function Notice({ tone = 'info', children, className, ...rest }) {
  return (
    <div className={cx('rounded border px-3 py-2 text-sm', TONES[tone] ?? TONES.info, className)} {...rest}>{children}</div>
  );
}

/** Async-state wrapper: shows Loading / ErrorState / empty, else children(data). */
export function AsyncView({ loading, error, data, onRetry, isEmpty, empty, children }) {
  if (loading && !data) return <Loading />;
  if (error && !data) return <ErrorState error={error} onRetry={onRetry} />;
  if (!data) return null;
  if (isEmpty?.(data)) return empty ?? <EmptyState title="Nothing here yet" />;
  return children(data);
}

export function Pagination({ page, limit, total, onPage }) {
  const pages = Math.max(1, Math.ceil((total ?? 0) / (limit || 20)));
  if (!total) return null;
  const from = (page - 1) * limit + 1;
  const to = Math.min(total, page * limit);
  return (
    <nav className="flex flex-wrap items-center justify-between gap-3 pt-3 text-xs text-slate-400" aria-label="Pagination">
      <span>{from}–{to} of {total}</span>
      <div className="flex flex-wrap items-center gap-1">
        <Button size="sm" variant="ghost" icon={ChevronLeft} disabled={page <= 1} onClick={() => onPage(page - 1)} aria-label="Previous page">Prev</Button>
        <span className="px-2">Page {page} / {pages}</span>
        <Button size="sm" variant="ghost" disabled={page >= pages} onClick={() => onPage(page + 1)} aria-label="Next page">
          Next <ChevronRight className="h-4 w-4" aria-hidden="true" />
        </Button>
      </div>
    </nav>
  );
}

/** Accessible tabs. tabs: [{ id, label, count? }]. */
export function Tabs({ tabs, active, onChange, className }) {
  return (
    <div role="tablist" className={cx('-mx-1 flex gap-1 overflow-x-auto border-b border-line px-1', className)}>
      {tabs.map((t) => (
        <button
          key={t.id}
          role="tab"
          type="button"
          id={`tab-${t.id}`}
          aria-selected={active === t.id}
          aria-controls={`panel-${t.id}`}
          onClick={() => onChange(t.id)}
          className={cx(
            '-mb-px whitespace-nowrap border-b-2 px-3 py-2 text-sm transition-colors max-lg:min-h-11 focus:outline-none focus-visible:ring-2 focus-visible:ring-info',
            active === t.id ? 'border-info text-white' : 'border-transparent text-slate-400 hover:text-slate-200'
          )}
        >
          {t.label}
          {Number.isFinite(t.count) && <span className="ml-1.5 rounded bg-panel-2 px-1.5 text-xs text-slate-400">{t.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function TabPanel({ id, active, children }) {
  if (active !== id) return null;
  return <div role="tabpanel" id={`panel-${id}`} aria-labelledby={`tab-${id}`} className="pt-4">{children}</div>;
}

// Below lg: 40 px tall and 16 px text, so phones do not zoom into the field on focus.
const FIELD = 'w-full min-w-0 rounded border border-line bg-canvas px-3 py-2 text-sm max-lg:min-h-10 max-lg:text-base text-slate-100 placeholder:text-slate-600 focus:border-info focus:outline-none focus:ring-1 focus:ring-info disabled:opacity-60';

export function Field({ label, hint, error, children, id }) {
  return (
    <div className="flex flex-col gap-1">
      {label && <label htmlFor={id} className="text-xs font-medium text-slate-300">{label}</label>}
      {children}
      {error ? <p className="text-xs text-red-300" role="alert">{error}</p> : hint ? <p className="text-xs text-slate-500">{hint}</p> : null}
    </div>
  );
}

export function Input({ className, ...props }) {
  return <input className={cx(FIELD, className)} {...props} />;
}

export function TextArea({ className, ...props }) {
  return <textarea className={cx(FIELD, 'font-mono', className)} {...props} />;
}

/** options: array of values or { value, label }. */
export function Select({ options, placeholder, className, ...props }) {
  return (
    <select className={cx(FIELD, 'pr-8', className)} {...props}>
      {placeholder !== undefined && <option value="">{placeholder}</option>}
      {options.map((o) => {
        const v = typeof o === 'object' ? o.value : o;
        const l = typeof o === 'object' ? o.label : toLabel(o);
        return <option key={v} value={v}>{l}</option>;
      })}
    </select>
  );
}

export function Toggle({ checked, onChange, label, description, id, disabled }) {
  return (
    <label htmlFor={id} className={cx('flex cursor-pointer items-start gap-3 max-lg:min-h-10 max-lg:py-1', disabled && 'cursor-not-allowed opacity-60')}>
      <span className="relative mt-0.5 inline-flex shrink-0">
        <input id={id} type="checkbox" role="switch" className="peer sr-only" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
        <span className="h-5 w-9 rounded-full border border-line bg-panel-2 transition-colors peer-checked:border-info peer-checked:bg-info peer-focus-visible:ring-2 peer-focus-visible:ring-info" />
        <span className="absolute left-0.5 top-0.5 h-4 w-4 rounded-full bg-slate-300 transition-transform peer-checked:translate-x-4 peer-checked:bg-white" />
      </span>
      <span>
        <span className="block text-sm font-medium text-slate-200">{label}</span>
        {description && <span className="block text-xs text-slate-400">{description}</span>}
      </span>
    </label>
  );
}

/** Table wrapper: on small screens the table scrolls sideways inside its card, never the page. */
export function Table({ children, className }) {
  return (
    // `relative` keeps absolutely positioned children (sr-only headers) inside the scroll box, so they cannot widen the page.
    <div className="relative -mx-4 overflow-x-auto px-4">
      <table className={cx('w-full min-w-[640px] border-collapse text-left text-sm', className)}>{children}</table>
    </div>
  );
}
export const Th = ({ children, className }) => (
  <th scope="col" className={cx('border-b border-line px-3 py-2 text-xs font-semibold uppercase tracking-wider text-slate-400', className)}>{children}</th>
);
export const Td = ({ children, className, ...rest }) => (
  <td className={cx('border-b border-line/60 px-3 py-2 align-top text-slate-300', className)} {...rest}>{children}</td>
);

/** Two-step confirm button for destructive actions (no window.confirm). */
export function ConfirmButton({ onConfirm, children, confirmLabel = 'Confirm', icon, size = 'sm', loading }) {
  const [armed, setArmed] = useState(false);
  if (!armed) return <Button size={size} variant="danger" icon={icon} onClick={() => setArmed(true)}>{children}</Button>;
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <Button size={size} variant="danger" loading={loading} onClick={async () => { await onConfirm(); setArmed(false); }}>{confirmLabel}</Button>
      <Button size={size} variant="ghost" onClick={() => setArmed(false)}>Cancel</Button>
    </span>
  );
}

/** Monospace value that never becomes a live link. */
/**
 * Bidi isolation for email- or user-controlled text (D-03): strips bidi override/isolate controls and wraps the
 * result in <bdi>, so an RLO in a filename, subject or address cannot reorder the text around it. Empty → fallback.
 */
export function Iso({ children, fallback = '—', ...rest }) {
  if (children === null || children === undefined || children === '') return fallback;
  return <bdi {...rest}>{stripBidi(children)}</bdi>;
}

export function Mono({ children, className }) {
  return <span className={cx('break-all font-mono text-xs text-slate-300', className)}>{children}</span>;
}
