import { HttpError } from '../utils/httpError.js';
import { logger } from '../utils/logger.js';
import { getEnv } from '../config/env.js';

export function notFoundHandler(_req, _res, next) {
  next(new HttpError(404, 'NOT_FOUND', 'Route not found'));
}

// On Vercel the runtime parses JSON bodies itself (lazy req.body getter) and throws
// Error('Invalid JSON') with statusCode 400 instead of body-parser's entity.parse.failed.
function isVercelJsonError(err) {
  return err?.message === 'Invalid JSON' && (err.statusCode === undefined || err.statusCode === 400);
}

// eslint-disable-next-line no-unused-vars
export function errorHandler(err, req, res, _next) {
  let status = 500;
  let code = 'INTERNAL';
  let message = 'Something went wrong';
  let details;

  if (err instanceof HttpError) {
    ({ status, code, message, details } = err);
  } else if (err?.type === 'entity.too.large' || err?.code === 'LIMIT_FILE_SIZE') {
    status = 413; code = 'PAYLOAD_TOO_LARGE'; message = 'Payload exceeds the allowed size';
  } else if (err?.type === 'entity.parse.failed' || isVercelJsonError(err)) {
    status = 400; code = 'VALIDATION_ERROR'; message = 'Malformed JSON body';
  } else if (err?.name === 'CastError') {
    status = 404; code = 'NOT_FOUND'; message = 'Resource not found';
  }

  if (status >= 500) {
    // Database validation and driver errors can quote stored values (email content): log name/code only.
    const quotesData = ['ValidationError', 'ValidatorError', 'MongoServerError', 'MongoBulkWriteError', 'StrictModeError'].includes(err?.name);
    logger.error('Unhandled error', {
      path: req.path,
      method: req.method,
      name: err?.name,
      code: err?.code,
      ...(quotesData ? {} : { message: err?.message })
    });
  }

  // Phase 8 A7 (D-02, QA-2): the stack is shown only with DEBUG_ERRORS=true, never on Vercel or in
  // production, and never for an expected HttpError (e.g. 503 UNCONFIGURED).
  let exposeStack = false;
  try { exposeStack = getEnv().exposeErrorStack; } catch { /* env invalid: be conservative */ }

  const body = { error: { code, message } };
  if (details) body.error.details = details;
  if (exposeStack && status >= 500 && !(err instanceof HttpError) && err?.stack) body.error.stack = err.stack;
  res.status(status).json(body);
}
