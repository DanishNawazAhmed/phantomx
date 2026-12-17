import { describe, it, expect, vi, beforeEach } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockAuthModule, renderAt } from '../helpers.jsx';

const auth = vi.hoisted(() => ({ login: null, register: null, sessionExpired: false }));
vi.mock('../../src/auth/AuthContext.jsx', async () => {
  const { mockAuthModule: m } = await import('../helpers.jsx');
  const mod = m();
  return { ...mod, useAuth: () => ({ ...mod.useAuth(), login: auth.login, register: auth.register, sessionExpired: auth.sessionExpired }) };
});

import Login from '../../src/pages/Login.jsx';
import Register, { validateRegister } from '../../src/pages/Register.jsx';

beforeEach(() => {
  auth.login = vi.fn(async () => {});
  auth.register = vi.fn(async () => {});
  auth.sessionExpired = false;
});

describe('Login', () => {
  it('validates before calling the API', async () => {
    renderAt(<Login />, { route: '/login', path: '/login' });
    await userEvent.click(screen.getByRole('button', { name: /sign in/i }));
    expect(screen.getByText('Enter a valid email address.')).toBeInTheDocument();
    expect(screen.getByText('Enter your password.')).toBeInTheDocument();
    expect(auth.login).not.toHaveBeenCalled();
  });

  it('signs in and leaves the login page', async () => {
    renderAt(<Login />, { route: '/login', path: '/login' });
    await userEvent.type(screen.getByLabelText('Email'), ' analyst@example.test ');
    await userEvent.type(screen.getByLabelText('Password'), 'secret-pass-1');
    await userEvent.click(screen.getByRole('button', { name: /sign in/i }));
    expect(auth.login).toHaveBeenCalledWith('analyst@example.test', 'secret-pass-1');
    expect(await screen.findByTestId('navigated-away')).toBeInTheDocument();
  });

  it('shows a rate-limit message on 429', async () => {
    auth.login = vi.fn(async () => { throw Object.assign(new Error('Too many'), { status: 429 }); });
    renderAt(<Login />, { route: '/login', path: '/login' });
    await userEvent.type(screen.getByLabelText('Email'), 'a@b.co');
    await userEvent.type(screen.getByLabelText('Password'), 'x');
    await userEvent.click(screen.getByRole('button', { name: /sign in/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/too many sign-in attempts/i);
  });

  it('tells the user when the session expired', () => {
    auth.sessionExpired = true;
    renderAt(<Login />, { route: '/login', path: '/login' });
    expect(screen.getByText(/session expired/i)).toBeInTheDocument();
  });
});

describe('Register', () => {
  it('validateRegister enforces the password policy and confirmation', () => {
    const ok = { displayName: 'Ana', email: 'a@b.co', password: 'longpassword1', confirm: 'longpassword1' };
    expect(Object.keys(validateRegister(ok))).toHaveLength(0);
    expect(validateRegister({ ...ok, password: 'short1', confirm: 'short1' }).password).toBeTruthy();
    expect(validateRegister({ ...ok, password: 'onlyletterslong', confirm: 'onlyletterslong' }).password).toBeTruthy();
    expect(validateRegister({ ...ok, confirm: 'different1x' }).confirm).toBeTruthy();
    expect(validateRegister({ ...ok, displayName: ' ' }).displayName).toBeTruthy();
    expect(validateRegister({ ...ok, email: 'nope' }).email).toBeTruthy();
  });

  it('validateRegister limits passwords to 72 UTF-8 bytes, not characters', () => {
    const ok = { displayName: 'Ana', email: 'a@b.co' };
    const at = (password) => validateRegister({ ...ok, password, confirm: password }).password;
    const ascii72 = `a1${'x'.repeat(70)}`;
    expect(at(ascii72)).toBeUndefined();
    expect(at(`${ascii72}y`)).toMatch(/72 bytes/);
    // 20 characters but 2 + 18×4 = 74 bytes: rejected, although far under 128 characters.
    const emoji = `a1${'😀'.repeat(18)}`;
    expect(emoji.length).toBeLessThan(72);
    expect(at(emoji)).toMatch(/72 bytes/);
    // "é" is 2 bytes: 2 + 35×2 = 72 bytes is still fine.
    expect(at(`a1${'é'.repeat(35)}`)).toBeUndefined();
    expect(at('short1')).toMatch(/at least 10/);
  });

  it('explains the byte limit in the password hint', () => {
    renderAt(<Register />, { route: '/register', path: '/register' });
    expect(screen.getByText(/max 72 bytes \(fewer if you use emoji or accents\)/i)).toBeInTheDocument();
    expect(screen.queryByText(/128/)).not.toBeInTheDocument();
  });

  it('does not submit an invalid form', async () => {
    renderAt(<Register />, { route: '/register', path: '/register' });
    await userEvent.click(screen.getByRole('button', { name: /create account/i }));
    expect(auth.register).not.toHaveBeenCalled();
  });

  it('shows server errors', async () => {
    auth.register = vi.fn(async () => { throw Object.assign(new Error('Email already registered'), { status: 409 }); });
    renderAt(<Register />, { route: '/register', path: '/register' });
    await userEvent.type(screen.getByLabelText(/display name/i), 'Ana');
    await userEvent.type(screen.getByLabelText(/^email/i), 'a@b.co');
    await userEvent.type(screen.getByLabelText(/^password/i), 'longpassword1');
    await userEvent.type(screen.getByLabelText(/confirm/i), 'longpassword1');
    await userEvent.click(screen.getByRole('button', { name: /create account/i }));
    await waitFor(() => expect(auth.register).toHaveBeenCalledWith('Ana', 'a@b.co', 'longpassword1'));
    expect((await screen.findAllByText(/already registered/i)).length).toBeGreaterThan(0);
  });
});
