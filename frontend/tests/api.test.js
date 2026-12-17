import { describe, it, expect, vi } from 'vitest';
import { apiFetch, setAuthToken, ApiError } from '../src/services/api.js';

describe('services/api', () => {
  it('sends the Bearer token when set and parses JSON', async () => {
    const spy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{"ok":true}', { status: 200 }));
    setAuthToken('abc.def.ghi');
    await expect(apiFetch('/auth/me')).resolves.toEqual({ ok: true });
    expect(spy.mock.calls[0][1].headers.Authorization).toBe('Bearer abc.def.ghi');
    setAuthToken(null);
  });

  it('turns the API error envelope into an ApiError', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ error: { code: 'UNAUTHORIZED', message: 'Invalid email or password' } }), { status: 401 })
    );
    const err = await apiFetch('/auth/login', { method: 'POST', body: {} }).catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 401, code: 'UNAUTHORIZED', message: 'Invalid email or password' });
  });

  it('gives a clear message for the platform plain-text 413 (body over the Vercel limit)', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response('Request Entity Too Large\n\nFUNCTION_PAYLOAD_TOO_LARGE', { status: 413, headers: { 'Content-Type': 'text/plain' } })
    );
    const err = await apiFetch('/investigations', { method: 'POST', body: new FormData() }).catch((e) => e);
    expect(err).toMatchObject({ status: 413, code: 'PAYLOAD_TOO_LARGE' });
    expect(err.message).toMatch(/too large.*4 MB/);
  });

  it('keeps the API message for a JSON 413', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ error: { code: 'PAYLOAD_TOO_LARGE', message: 'Payload exceeds the allowed size' } }), { status: 413 })
    );
    const err = await apiFetch('/investigations', { method: 'POST', body: {} }).catch((e) => e);
    expect(err.message).toBe('Payload exceeds the allowed size');
  });
});
