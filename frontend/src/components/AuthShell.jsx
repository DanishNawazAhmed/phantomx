import { ShieldCheck } from 'lucide-react';

export default function AuthShell({ title, subtitle, children }) {
  return (
    <main className="flex min-h-full items-center justify-center px-4 py-12">
      <div className="w-full max-w-sm">
        <div className="mb-6 flex items-center justify-center gap-2">
          <ShieldCheck className="h-8 w-8 text-info" aria-hidden="true" />
          <span className="text-2xl font-semibold tracking-tight text-white">PhantomX</span>
        </div>
        <section className="rounded-lg border border-line bg-panel p-6" aria-labelledby="auth-title">
          <h1 id="auth-title" className="text-lg font-semibold text-white">{title}</h1>
          {subtitle && <p className="mb-5 mt-1 text-sm text-slate-400">{subtitle}</p>}
          {children}
        </section>
        <p className="mt-4 text-center text-xs text-slate-600">Phishing analysis and email forensics for SOC workflows</p>
      </div>
    </main>
  );
}
