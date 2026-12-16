import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { UserPlus } from 'lucide-react';
import { useAuth } from '../auth/AuthContext.jsx';
import { Button, Field, Input, Notice } from '../components/ui.jsx';
import AuthShell from '../components/AuthShell.jsx';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** Mirrors backend validators/auth.js: password 10–128 chars with a letter and a number. */
export function validateRegister({ displayName, email, password, confirm }) {
  const errs = {};
  if (!displayName.trim()) errs.displayName = 'Enter a display name.';
  else if (displayName.trim().length > 80) errs.displayName = 'Use at most 80 characters.';
  if (!EMAIL_RE.test(email.trim())) errs.email = 'Enter a valid email address.';
  if (password.length < 10 || password.length > 128) errs.password = 'Use 10–128 characters.';
  else if (!/[A-Za-z]/.test(password) || !/\d/.test(password)) errs.password = 'Include at least one letter and one number.';
  if (confirm !== password) errs.confirm = 'Passwords do not match.';
  return errs;
}

export default function Register() {
  const { register } = useAuth();
  const navigate = useNavigate();
  const [form, setForm] = useState({ displayName: '', email: '', password: '', confirm: '' });
  const [errors, setErrors] = useState({});
  const [serverError, setServerError] = useState(null);
  const [busy, setBusy] = useState(false);

  const set = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.value }));

  const submit = async (e) => {
    e.preventDefault();
    const errs = validateRegister(form);
    setErrors(errs);
    setServerError(null);
    if (Object.keys(errs).length) return;
    setBusy(true);
    try {
      await register(form.displayName.trim(), form.email.trim(), form.password);
      navigate('/', { replace: true });
    } catch (err) {
      const detail = Array.isArray(err.details) ? err.details.map((d) => d.message).filter(Boolean).join(' ') : '';
      setServerError(err.status === 429 ? 'Too many attempts. Wait a few minutes and try again.' : detail || err.message);
      setBusy(false);
    }
  };

  return (
    <AuthShell title="Create account" subtitle="Your investigations are private to your account.">
      <form onSubmit={submit} noValidate className="flex flex-col gap-4">
        <Field label="Display name" id="displayName" error={errors.displayName}>
          <Input id="displayName" autoComplete="name" value={form.displayName} onChange={set('displayName')} aria-invalid={Boolean(errors.displayName)} />
        </Field>
        <Field label="Email" id="email" error={errors.email}>
          <Input id="email" type="email" autoComplete="email" value={form.email} onChange={set('email')} aria-invalid={Boolean(errors.email)} />
        </Field>
        <Field label="Password" id="password" error={errors.password} hint="10–128 characters, at least one letter and one number.">
          <Input id="password" type="password" autoComplete="new-password" value={form.password} onChange={set('password')} aria-invalid={Boolean(errors.password)} />
        </Field>
        <Field label="Confirm password" id="confirm" error={errors.confirm}>
          <Input id="confirm" type="password" autoComplete="new-password" value={form.confirm} onChange={set('confirm')} aria-invalid={Boolean(errors.confirm)} />
        </Field>
        {serverError && <Notice tone="high" role="alert">{serverError}</Notice>}
        <Button type="submit" variant="primary" icon={UserPlus} loading={busy}>Create account</Button>
      </form>
      <p className="mt-6 text-center text-sm text-slate-400">
        Already registered? <Link to="/login" className="text-info hover:underline">Sign in</Link>
      </p>
    </AuthShell>
  );
}
