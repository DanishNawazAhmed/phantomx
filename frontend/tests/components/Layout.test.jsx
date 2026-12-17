// Gemini (Phase 8): mobile navigation drawer in Layout — open/close, aria-expanded, Esc, focus trap,
// close on navigation and on growing to desktop width. jsdom's own matchMedia reports a 1024 px (desktop)
// window, so every test mocks a phone-width viewport.
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useNavigate } from 'react-router-dom';
import { mockAuthModule } from '../helpers.jsx';

const logout = vi.fn();
vi.mock('../../src/auth/AuthContext.jsx', () => mockAuthModule({ logout: (...a) => logout(...a) }));

import Layout, { DESKTOP_QUERY, DRAWER_ID } from '../../src/components/Layout.jsx';

const navRef = { current: null };
function NavCapture() { navRef.current = useNavigate(); return null; }

function renderLayout(route = '/') {
  return render(
    <MemoryRouter initialEntries={[route]} future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <NavCapture />
      <Routes>
        <Route element={<Layout />}>
          <Route path="/" element={<h1>Home page</h1>} />
          <Route path="/analyze" element={<h1>Analyze page</h1>} />
          <Route path="/investigations" element={<h1>History page</h1>} />
        </Route>
      </Routes>
    </MemoryRouter>
  );
}

const menuButton = () => screen.getByRole('button', { name: 'Open menu' });
const drawer = () => screen.queryByRole('dialog', { name: 'Main menu' });

async function openDrawer(user) {
  await user.click(menuButton());
  const d = drawer();
  expect(d).toBeInTheDocument();
  return d;
}

/** matchMedia stub: DESKTOP_QUERY matches only when `mq.matches` is true; listeners can be fired by the test. */
function mockViewport({ desktop = false } = {}) {
  const listeners = new Set();
  const mq = {
    matches: desktop,
    media: DESKTOP_QUERY,
    addEventListener: vi.fn((_t, fn) => listeners.add(fn)),
    removeEventListener: vi.fn((_t, fn) => listeners.delete(fn))
  };
  window.matchMedia = vi.fn(() => mq);
  return { mq, listeners };
}

describe('Layout mobile drawer', () => {
  let originalMatchMedia;
  beforeEach(() => { originalMatchMedia = window.matchMedia; mockViewport(); logout.mockReset(); });
  afterEach(() => { window.matchMedia = originalMatchMedia; document.body.style.overflow = ''; });

  it('starts closed with aria-expanded=false and opens a labelled modal dialog', async () => {
    const user = userEvent.setup();
    renderLayout();
    expect(menuButton()).toHaveAttribute('aria-expanded', 'false');
    expect(menuButton()).toHaveAttribute('aria-haspopup', 'dialog');
    expect(menuButton()).not.toHaveAttribute('aria-controls');
    expect(drawer()).not.toBeInTheDocument();

    const d = await openDrawer(user);
    expect(d).toHaveAttribute('id', DRAWER_ID);
    expect(d).toHaveAttribute('aria-modal', 'true');
    expect(menuButton()).toHaveAttribute('aria-expanded', 'true');
    expect(menuButton()).toHaveAttribute('aria-controls', DRAWER_ID);
    // Focus moves into the drawer; the page behind is inert and does not scroll.
    expect(d).toContainElement(document.activeElement);
    expect(screen.getByRole('main', { hidden: true }).parentElement).toHaveAttribute('inert');
    expect(screen.getByText('Skip to content')).toHaveAttribute('inert');
    expect(document.body.style.overflow).toBe('hidden');
    expect(within(d).getAllByRole('link')).toHaveLength(9);
  });

  it('keeps the skip link first in tab order and pointing at main', async () => {
    const user = userEvent.setup();
    renderLayout();
    await user.tab();
    const skip = screen.getByRole('link', { name: 'Skip to content' });
    expect(skip).toHaveFocus();
    expect(skip).toHaveAttribute('href', '#main');
    expect(document.getElementById('main')).toBeInTheDocument();
  });

  it('closes on Esc, restores focus to the menu button and removes inert', async () => {
    const user = userEvent.setup();
    renderLayout();
    await openDrawer(user);
    await user.keyboard('{Escape}');
    expect(drawer()).not.toBeInTheDocument();
    expect(screen.getByText('Skip to content')).not.toHaveAttribute('inert');
    expect(menuButton()).toHaveAttribute('aria-expanded', 'false');
    expect(menuButton()).toHaveFocus();
    expect(screen.getByRole('main').parentElement).not.toHaveAttribute('inert');
    expect(document.body.style.overflow).toBe('');
  });

  it('closes with the close button', async () => {
    const user = userEvent.setup();
    renderLayout();
    const d = await openDrawer(user);
    await user.click(within(d).getByRole('button', { name: 'Close menu' }));
    expect(drawer()).not.toBeInTheDocument();
    expect(menuButton()).toHaveFocus();
  });

  it('traps Tab and Shift+Tab inside the drawer', async () => {
    const user = userEvent.setup();
    renderLayout();
    const d = await openDrawer(user);
    const closeBtn = within(d).getByRole('button', { name: 'Close menu' });
    const logoutBtn = within(d).getByRole('button', { name: 'Log out' });
    expect(closeBtn).toHaveFocus();

    await user.keyboard('{Shift>}{Tab}{/Shift}');
    expect(logoutBtn).toHaveFocus();
    await user.tab();
    expect(closeBtn).toHaveFocus();
  });

  it('closes after choosing a page in the drawer', async () => {
    const user = userEvent.setup();
    renderLayout();
    const d = await openDrawer(user);
    await user.click(within(d).getByRole('link', { name: 'Email Analysis' }));
    expect(screen.getByRole('heading', { name: 'Analyze page' })).toBeInTheDocument();
    expect(drawer()).not.toBeInTheDocument();
    expect(menuButton()).toHaveAttribute('aria-expanded', 'false');
  });

  it('closes on any route change, e.g. browser back/forward', async () => {
    const user = userEvent.setup();
    renderLayout();
    await openDrawer(user);
    act(() => navRef.current('/investigations'));
    expect(screen.getByRole('heading', { name: 'History page' })).toBeInTheDocument();
    expect(drawer()).not.toBeInTheDocument();
  });

  it('closes when the window grows to desktop width', async () => {
    const { mq, listeners } = mockViewport();
    const user = userEvent.setup();
    renderLayout();
    await openDrawer(user);
    expect(window.matchMedia).toHaveBeenCalledWith(DESKTOP_QUERY);
    expect(listeners.size).toBe(1);

    act(() => { mq.matches = true; listeners.forEach((fn) => fn({ matches: true })); });
    expect(drawer()).not.toBeInTheDocument();
    expect(listeners.size).toBe(0);
  });

  it('does not stay open at desktop width', async () => {
    mockViewport({ desktop: true });
    const user = userEvent.setup();
    renderLayout();
    await user.click(menuButton());
    expect(drawer()).not.toBeInTheDocument();
    expect(menuButton()).toHaveAttribute('aria-expanded', 'false');
  });

  it('logs out from the drawer and closes it', async () => {
    const user = userEvent.setup();
    renderLayout();
    const d = await openDrawer(user);
    await user.click(within(d).getByRole('button', { name: 'Log out' }));
    expect(logout).toHaveBeenCalledTimes(1);
    expect(drawer()).not.toBeInTheDocument();
  });
});
