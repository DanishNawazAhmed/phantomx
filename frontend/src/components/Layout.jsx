import { useCallback, useEffect, useRef, useState } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import {
  Bot, FileSearch, FileText, History, Inbox, LayoutDashboard, LogOut, Menu, Radar, Settings, ShieldCheck, Table2, X
} from 'lucide-react';
import { useAuth } from '../auth/AuthContext.jsx';
import { cx, Iso } from './ui.jsx';

export const NAV = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/analyze', label: 'Email Analysis', icon: FileSearch },
  { to: '/investigations', label: 'Investigations', icon: History },
  { to: '/threat-intel', label: 'Threat Intelligence', icon: Radar },
  { to: '/iocs', label: 'IOC Explorer', icon: Table2 },
  { to: '/assistant', label: 'AI SOC Assistant', icon: Bot },
  { to: '/reports', label: 'Incident Reports', icon: FileText },
  { to: '/mailbox', label: 'Mailbox Scanner', icon: Inbox },
  { to: '/settings', label: 'Settings & Health', icon: Settings }
];

/** The sidebar is permanent from this width up (Tailwind `lg`). Below it, phones and tablets get the drawer. */
export const DESKTOP_QUERY = '(min-width: 1024px)';
export const DRAWER_ID = 'mobile-nav';

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function NavItems({ onNavigate }) {
  return (
    <nav aria-label="Main" className="flex flex-col gap-0.5">
      {NAV.map(({ to, label, icon: Icon, end }) => (
        <NavLink
          key={to}
          to={to}
          end={end}
          onClick={onNavigate}
          className={({ isActive }) =>
            cx(
              'flex items-center gap-2.5 rounded px-3 py-2 text-sm transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-info max-lg:min-h-11',
              isActive ? 'bg-info/15 text-white' : 'text-slate-400 hover:bg-panel-2 hover:text-slate-200'
            )
          }
        >
          <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
          {label}
        </NavLink>
      ))}
    </nav>
  );
}

function Brand() {
  return (
    <div className="flex items-center gap-2 px-3">
      <ShieldCheck className="h-6 w-6 text-info" aria-hidden="true" />
      <span className="text-base font-semibold tracking-tight text-white">PhantomX</span>
    </div>
  );
}

/**
 * Modal navigation drawer for phones and tablets: focus moves in on open, Tab and Shift+Tab stay inside,
 * Esc or the backdrop closes it, and focus returns to the menu button.
 */
function Drawer({ onClose, returnFocusRef, inertRefs, children }) {
  const panelRef = useRef(null);

  useEffect(() => {
    const panel = panelRef.current;
    const returnTo = returnFocusRef.current;
    // Keep the page behind the drawer (and the skip link) out of reach of the keyboard and screen readers.
    const background = inertRefs.map((r) => r.current).filter(Boolean);
    background.forEach((el) => el.setAttribute('inert', ''));
    const focusables = () => Array.from(panel?.querySelectorAll(FOCUSABLE) ?? []);
    focusables()[0]?.focus();

    const onKeyDown = (e) => {
      if (e.key === 'Escape') { e.preventDefault(); onClose(); return; }
      if (e.key !== 'Tab') return;
      const items = focusables();
      if (!items.length) { e.preventDefault(); return; }
      const first = items[0];
      const last = items[items.length - 1];
      const inside = panel.contains(document.activeElement);
      if (e.shiftKey && (document.activeElement === first || !inside)) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && (document.activeElement === last || !inside)) { e.preventDefault(); first.focus(); }
    };
    document.addEventListener('keydown', onKeyDown);

    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    return () => {
      document.removeEventListener('keydown', onKeyDown);
      document.body.style.overflow = prevOverflow;
      background.forEach((el) => el.removeAttribute('inert'));
      // Navigation moves focus to the new page anyway; only restore when focus would otherwise be lost.
      if (returnTo && (!document.activeElement || document.activeElement === document.body || panel?.contains(document.activeElement))) {
        returnTo.focus();
      }
    };
  }, [onClose, returnFocusRef, inertRefs]);

  return (
    <div className="fixed inset-0 z-40 lg:hidden">
      <div aria-hidden="true" className="absolute inset-0 bg-black/60" onClick={onClose} />
      <div
        ref={panelRef}
        id={DRAWER_ID}
        role="dialog"
        aria-modal="true"
        aria-label="Main menu"
        className="relative flex h-full w-72 max-w-[85vw] flex-col justify-between overflow-y-auto border-r border-line bg-panel py-4"
      >
        {children}
      </div>
    </div>
  );
}

export default function Layout() {
  const { user, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const location = useLocation();
  const menuButtonRef = useRef(null);
  const contentRef = useRef(null);
  const skipLinkRef = useRef(null);
  // Stable list, so the drawer effect does not re-run (and re-focus) on every render.
  const inertRefs = useRef([skipLinkRef, contentRef]).current;
  const close = useCallback(() => setOpen(false), []);

  // Close after any navigation (also back/forward), not only after a nav click.
  useEffect(() => { setOpen(false); }, [location.pathname, location.search]);

  // Close if the window grows to desktop width while the drawer is open.
  useEffect(() => {
    if (!open || typeof window.matchMedia !== 'function') return undefined;
    const mq = window.matchMedia(DESKTOP_QUERY);
    if (mq.matches) { setOpen(false); return undefined; }
    const onChange = (e) => { if (e.matches) setOpen(false); };
    mq.addEventListener?.('change', onChange);
    return () => mq.removeEventListener?.('change', onChange);
  }, [open]);

  const userBox = (onLogout) => (
    <div className="border-t border-line px-3 pt-3">
      <p className="truncate text-sm text-slate-200"><Iso fallback="">{user?.displayName}</Iso></p>
      <p className="truncate text-xs text-slate-500"><Iso fallback="">{user?.email}</Iso></p>
      <button
        type="button"
        onClick={onLogout}
        className="mt-2 inline-flex items-center gap-1.5 rounded px-2 py-1 text-xs text-slate-400 hover:bg-panel-2 hover:text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-info max-lg:min-h-10"
      >
        <LogOut className="h-3.5 w-3.5" aria-hidden="true" /> Log out
      </button>
    </div>
  );

  return (
    <div className="flex min-h-full">
      {/* Stays first in tab order for desktop; made inert with the page while the drawer is open. */}
      <a ref={skipLinkRef} href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:rounded focus:bg-info focus:px-3 focus:py-1 focus:text-white">
        Skip to content
      </a>

      {/* Desktop sidebar (unchanged at lg and up) */}
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col justify-between border-r border-line bg-panel py-4 lg:flex">
        <div className="flex flex-col gap-5">
          <Brand />
          <div className="px-2"><NavItems /></div>
        </div>
        {userBox(logout)}
      </aside>

      {/* Phone and tablet drawer */}
      {open && (
        <Drawer onClose={close} returnFocusRef={menuButtonRef} inertRefs={inertRefs}>
          <div className="flex flex-col gap-5">
            <div className="flex items-center justify-between pr-2">
              <Brand />
              <button
                type="button"
                aria-label="Close menu"
                onClick={close}
                className="inline-flex h-10 w-10 items-center justify-center rounded text-slate-400 hover:bg-panel-2 hover:text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-info"
              >
                <X className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>
            <div className="px-2"><NavItems onNavigate={close} /></div>
          </div>
          {userBox(() => { close(); logout(); })}
        </Drawer>
      )}

      <div ref={contentRef} className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center gap-2 border-b border-line bg-panel/95 px-2 py-1.5 backdrop-blur sm:px-4 lg:hidden">
          <button
            ref={menuButtonRef}
            type="button"
            aria-label="Open menu"
            aria-expanded={open}
            aria-controls={open ? DRAWER_ID : undefined}
            aria-haspopup="dialog"
            onClick={() => setOpen(true)}
            className="inline-flex h-10 w-10 items-center justify-center rounded text-slate-300 hover:bg-panel-2 hover:text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-info"
          >
            <Menu className="h-5 w-5" aria-hidden="true" />
          </button>
          <Brand />
        </header>
        <main id="main" className="mx-auto w-full min-w-0 max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
