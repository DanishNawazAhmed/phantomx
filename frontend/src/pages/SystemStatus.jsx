import { useEffect, useState } from 'react';
import { ShieldCheck, Server, Database, RefreshCw } from 'lucide-react';
import { api } from '../services/api.js';
import { StatusBadge } from '../components/StatusBadge.jsx';

/** Phase 2 landing page: proves the frontend can reach the API health check. */
export default function SystemStatus() {
  const [state, setState] = useState({ loading: true, data: null, error: null });

  const load = (signal) => {
    setState((s) => ({ ...s, loading: true, error: null }));
    api
      .health({ signal })
      .then((data) => setState({ loading: false, data, error: null }))
      .catch((error) => {
        if (error?.name !== 'AbortError') setState({ loading: false, data: null, error });
      });
  };

  useEffect(() => {
    const ctrl = new AbortController();
    load(ctrl.signal);
    return () => ctrl.abort();
  }, []);

  const { loading, data, error } = state;

  return (
    <main className="mx-auto flex min-h-full max-w-3xl flex-col justify-center px-6 py-16">
      <div className="mb-8 flex items-center gap-3">
        <ShieldCheck className="h-8 w-8 text-info" aria-hidden="true" />
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">PhantomX</h1>
          <p className="text-sm text-slate-400">AI-assisted phishing detection, email forensics &amp; threat intelligence</p>
        </div>
      </div>

      <section className="rounded-lg border border-line bg-panel p-6" aria-labelledby="status-title">
        <div className="mb-4 flex items-center justify-between">
          <h2 id="status-title" className="text-sm font-semibold uppercase tracking-wider text-slate-400">System status</h2>
          <button
            type="button"
            onClick={() => load()}
            className="inline-flex items-center gap-1.5 rounded border border-line px-2.5 py-1 text-xs text-slate-300 hover:border-info hover:text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-info"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            Refresh
          </button>
        </div>

        {loading && !data && <p role="status" className="text-sm text-slate-400">Checking API…</p>}

        {error && (
          <div role="alert" className="rounded border border-high/40 bg-high/10 p-3 text-sm text-high">
            API unreachable: {error.message}
          </div>
        )}

        {data && (
          <dl className="grid gap-3 sm:grid-cols-2">
            <div className="flex items-center justify-between rounded border border-line bg-panel-2 px-4 py-3">
              <dt className="flex items-center gap-2 text-sm text-slate-300"><Server className="h-4 w-4" aria-hidden="true" />API</dt>
              <dd><StatusBadge tone={data.status === 'ok' ? 'ok' : 'error'}>{data.status === 'ok' ? 'Online' : 'Error'}</StatusBadge></dd>
            </div>
            <div className="flex items-center justify-between rounded border border-line bg-panel-2 px-4 py-3">
              <dt className="flex items-center gap-2 text-sm text-slate-300"><Database className="h-4 w-4" aria-hidden="true" />Database</dt>
              <dd><StatusBadge tone={data.db === 'up' ? 'ok' : 'error'}>{data.db === 'up' ? 'Connected' : 'Down'}</StatusBadge></dd>
            </div>
            <p className="text-xs text-slate-500 sm:col-span-2">
              API version <span className="font-mono">{data.version}</span> · checked {new Date(data.time).toLocaleTimeString()}
            </p>
          </dl>
        )}
      </section>
    </main>
  );
}
