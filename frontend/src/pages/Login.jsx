import { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { LogIn } from 'lucide-react';
import { useAuth } from '../auth/AuthContext.jsx';
import { Button, Field, Input, Notice } from '../components/ui.jsx';
import AuthShell from '../components/AuthShell.jsx';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export default function Login() {
  const { login, sessionExpired } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [form, setForm] = useState({ email: '', password: '' });
  const [errors, setErrors] = useState({});
  const [serverError, setServerError] = useState(null);
  const [busy, setBusy] = useState(false);

  const set = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.value }));

  const submit = async (e) => {
    e.preventDefault();
    const errs = {};
    if (!EMAIL_RE.test(form.email.trim())) errs.email = 'Enter a valid email address.';
    if (!form.password) errs.password = 'Enter your password.';
    setErrors(errs);
    setServerError(null);
    if (Object.keys(errs).length) return;
    setBusy(true);
    try {
      await login(form.email.trim(), form.password);
      const from = location.state?.from;
      navigate(typeof from === 'string' && from.startsWith('/') && !from.startsWith('//') && !from.includes('\\') ? from : '/', { replace: true });
    } catch (err) {
      setServerError(err.status === 429 ? 'Too many sign-in attempts. Wait a few minutes and try again.' : err.message);
      setBusy(false);
    }
  };

  return (
    <AuthShell title="Sign in" subtitle="Access your PhantomX investigation workspace.">
      {sessionExpired && <Notice tone="moderate" className="mb-4">Your session expired. Sign in again.</Notice>}
      <form onSubmit={submit} noValidate className="flex flex-col gap-4">
        <Field label="Email" id="email" error={errors.email}>
          <Input id="email" type="email" autoComplete="email" value={form.email} onChange={set('email')} aria-invalid={Boolean(errors.email)} />
        </Field>
        <Field label="Password" id="password" error={errors.password}>
          <Input id="password" type="password" autoComplete="current-password" value={form.password} onChange={set('password')} aria-invalid={Boolean(errors.password)} />
        </Field>
        {serverError && <Notice tone="high" role="alert">{serverError}</Notice>}
        <Button type="submit" variant="primary" icon={LogIn} loading={busy}>Sign in</Button>
      </form>
      <p className="mt-6 text-center text-sm text-slate-400">
        No account? <Link to="/register" className="text-info hover:underline">Create one</Link>
      </p>
    </AuthShell>
  );
}
