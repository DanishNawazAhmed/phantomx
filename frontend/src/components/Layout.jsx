import { useEffect, useState } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import {
  Bot, FileSearch, FileText, History, Inbox, LayoutDashboard, LogOut, Menu, Radar, Settings, ShieldCheck, Table2, X
} from 'lucide-react';
import { useAuth } from '../auth/AuthContext.jsx';
import { cx } from './ui.jsx';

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
              'flex items-center gap-2.5 rounded px-3 py-2 text-sm transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-info',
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

export default function Layout() {
  const { user, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const location = useLocation();
  useEffect(() => { setOpen(false); }, [location.pathname]);

  const userBox = (
    <div className="border-t border-line px-3 pt-3">
      <p className="truncate text-sm text-slate-200">{user?.displayName}</p>
      <p className="truncate text-xs text-slate-500">{user?.email}</p>
      <button
        type="button"
        onClick={logout}
        className="mt-2 inline-flex items-center gap-1.5 rounded px-2 py-1 text-xs text-slate-400 hover:bg-panel-2 hover:text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-info"
      >
        <LogOut className="h-3.5 w-3.5" aria-hidden="true" /> Log out
      </button>
    </div>
  );

  return (
    <div className="flex min-h-full">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:rounded focus:bg-info focus:px-3 focus:py-1 focus:text-white">
        Skip to content
      </a>

      {/* Desktop sidebar */}
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col justify-between border-r border-line bg-panel py-4 lg:flex">
        <div className="flex flex-col gap-5">
          <Brand />
          <div className="px-2"><NavItems /></div>
        </div>
        {userBox}
      </aside>

      {/* Mobile drawer */}
      {open && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <button type="button" aria-label="Close menu" className="absolute inset-0 bg-black/60" onClick={() => setOpen(false)} />
          <aside className="relative flex h-full w-64 flex-col justify-between border-r border-line bg-panel py-4">
            <div className="flex flex-col gap-5">
              <div className="flex items-center justify-between pr-2">
                <Brand />
                <button type="button" aria-label="Close menu" onClick={() => setOpen(false)} className="rounded p-1 text-slate-400 hover:text-white">
                  <X className="h-5 w-5" aria-hidden="true" />
                </button>
              </div>
              <div className="px-2"><NavItems onNavigate={() => setOpen(false)} /></div>
            </div>
            {userBox}
          </aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center gap-3 border-b border-line bg-panel/95 px-4 py-3 backdrop-blur lg:hidden">
          <button type="button" aria-label="Open menu" onClick={() => setOpen(true)} className="rounded p-1 text-slate-300 hover:text-white">
            <Menu className="h-5 w-5" aria-hidden="true" />
          </button>
          <Brand />
        </header>
        <main id="main" className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
