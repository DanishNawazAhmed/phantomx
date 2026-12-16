// Shared test helpers (owned by Rex). Render a page inside a router with a fake signed-in user.
import { render } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { vi } from 'vitest';

export const TEST_USER = {
  id: '64b000000000000000000001',
  email: 'analyst@example.test',
  displayName: 'Test Analyst',
  settings: { externalLookupDefault: false }
};

/**
 * Mocks the auth module so pages using useAuth() get a fixed user.
 * Call at top level of a test file BEFORE importing the page:
 *   vi.mock('../../src/auth/AuthContext.jsx', () => mockAuthModule());
 */
export function mockAuthModule(overrides = {}) {
  const value = {
    user: TEST_USER,
    status: 'authenticated',
    sessionExpired: false,
    login: vi.fn(),
    register: vi.fn(),
    logout: vi.fn(),
    refreshUser: vi.fn(async () => TEST_USER),
    setUser: vi.fn(),
    ...overrides
  };
  return { useAuth: () => value, AuthProvider: ({ children }) => children };
}

/** Renders `ui` at `route`; `path` is the route pattern (e.g. "/investigations/:id"). */
export function renderAt(ui, { route = '/', path = '*' } = {}) {
  return render(
    <MemoryRouter initialEntries={[route]} future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <Routes>
        <Route path={path} element={ui} />
        <Route path="*" element={<div data-testid="navigated-away" />} />
      </Routes>
    </MemoryRouter>
  );
}

/** JSON Response helper for fetch mocks. */
export const json = (body, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });

/** fetch mock routing by "METHOD /path" prefix. routes: { 'GET /iocs': body | (url, init) => Response }. */
export function mockFetchRoutes(routes) {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init = {}) => {
    const method = (init.method ?? 'GET').toUpperCase();
    const path = String(url).replace(/^.*?\/api/, '');
    const key = Object.keys(routes)
      .filter((k) => { const [m, p] = k.split(' '); return m === method && path.startsWith(p); })
      .sort((a, b) => b.length - a.length)[0];
    if (!key) return json({ error: { code: 'NOT_FOUND', message: `No mock for ${method} ${path}` } }, 404);
    const r = routes[key];
    return typeof r === 'function' ? r(String(url), init) : json(r);
  });
}
