import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import SystemStatus from '../src/pages/SystemStatus.jsx';

const okResponse = (body) => Promise.resolve(new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } }));

describe('SystemStatus page', () => {
  it('shows a loading state, then API and database status', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(() =>
      okResponse({ status: 'ok', db: 'up', time: new Date().toISOString() })
    );
    render(<SystemStatus />);
    expect(screen.getByRole('status')).toHaveTextContent(/checking api/i);
    expect(await screen.findByText('Online')).toBeInTheDocument();
    expect(screen.getByText('Connected')).toBeInTheDocument();
    expect(screen.queryByText(/version/i)).not.toBeInTheDocument(); // /api/health no longer exposes a version
    expect(fetch).toHaveBeenCalledWith(expect.stringMatching(/\/health$/), expect.any(Object));
  });

  it('shows the database as down when the API reports it', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(() =>
      okResponse({ status: 'ok', db: 'down', time: new Date().toISOString() })
    );
    render(<SystemStatus />);
    expect(await screen.findByText('Down')).toBeInTheDocument();
  });

  it('shows an error state when the API is unreachable, and recovers on refresh', async () => {
    const spy = vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new TypeError('Failed to fetch'));
    render(<SystemStatus />);
    expect(await screen.findByRole('alert')).toHaveTextContent(/cannot reach the phantomx api/i);

    spy.mockImplementation(() => okResponse({ status: 'ok', db: 'up', time: new Date().toISOString() }));
    await userEvent.click(screen.getByRole('button', { name: /refresh/i }));
    expect(await screen.findByText('Online')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});
