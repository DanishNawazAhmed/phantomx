import { describe, it, expect, vi } from 'vitest';
import { errorHandler } from '../../src/middleware/errorHandler.js';

function run(err) {
  const res = { status: vi.fn().mockReturnThis(), json: vi.fn().mockReturnThis() };
  errorHandler(err, { path: '/api/auth/login', method: 'POST' }, res, () => {});
  return { status: res.status.mock.calls[0][0], body: res.json.mock.calls[0][0] };
}

describe('middleware/errorHandler', () => {
  it('maps body-parser malformed JSON to 400', () => {
    const err = Object.assign(new SyntaxError('Unexpected end of JSON input'), { type: 'entity.parse.failed' });
    expect(run(err)).toEqual({ status: 400, body: { error: { code: 'VALIDATION_ERROR', message: 'Malformed JSON body' } } });
  });

  it('maps the Vercel runtime "Invalid JSON" error (statusCode 400) to 400, not 500', () => {
    const err = Object.assign(new Error('Invalid JSON'), { statusCode: 400 });
    expect(run(err)).toEqual({ status: 400, body: { error: { code: 'VALIDATION_ERROR', message: 'Malformed JSON body' } } });
  });

  it('keeps other unexpected errors as 500 without leaking the message', () => {
    const { status, body } = run(new Error('db exploded'));
    expect(status).toBe(500);
    expect(body).toEqual({ error: { code: 'INTERNAL', message: 'Something went wrong' } });
  });
});
