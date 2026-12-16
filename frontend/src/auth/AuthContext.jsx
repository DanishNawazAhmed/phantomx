import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { api, setAuthToken, setUnauthorizedHandler } from '../services/api.js';

// Threat model D1: token lives in memory plus sessionStorage (cleared when the tab closes), never localStorage.
const STORAGE_KEY = 'phx_token';
const AuthContext = createContext(null);

function readStored() {
  try { return sessionStorage.getItem(STORAGE_KEY); } catch { return null; }
}
function writeStored(token) {
  try {
    if (token) sessionStorage.setItem(STORAGE_KEY, token);
    else sessionStorage.removeItem(STORAGE_KEY);
  } catch { /* storage unavailable: memory only */ }
}

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [status, setStatus] = useState('loading'); // loading | authenticated | anonymous
  const [sessionExpired, setSessionExpired] = useState(false);

  const clear = useCallback(() => {
    setAuthToken(null);
    writeStored(null);
    setUser(null);
    setStatus('anonymous');
  }, []);

  const refreshUser = useCallback(async () => {
    const { user: u } = await api.me();
    setUser(u);
    return u;
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => { setSessionExpired(true); clear(); });
    const token = readStored();
    if (!token) { setStatus('anonymous'); return undefined; }
    setAuthToken(token);
    let alive = true;
    api.me()
      .then(({ user: u }) => { if (alive) { setUser(u); setStatus('authenticated'); } })
      .catch(() => { if (alive) clear(); });
    return () => { alive = false; };
  }, [clear]);

  const startSession = useCallback(({ token, user: u }) => {
    setAuthToken(token);
    writeStored(token);
    setUser(u);
    setSessionExpired(false);
    setStatus('authenticated');
    // /auth/me carries settings; login/register responses do not.
    api.me().then(({ user: full }) => setUser(full)).catch(() => {});
  }, []);

  const login = useCallback(async (email, password) => startSession(await api.login({ email, password })), [startSession]);
  const register = useCallback(
    async (displayName, email, password) => startSession(await api.register({ displayName, email, password })),
    [startSession]
  );
  const logout = useCallback(() => { setSessionExpired(false); clear(); }, [clear]);

  const value = useMemo(
    () => ({ user, status, sessionExpired, login, register, logout, refreshUser, setUser }),
    [user, status, sessionExpired, login, register, logout, refreshUser]
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside <AuthProvider>');
  return ctx;
}
