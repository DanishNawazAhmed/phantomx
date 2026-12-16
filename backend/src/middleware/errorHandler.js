import { HttpError } from '../utils/httpError.js';
import { logger } from '../utils/logger.js';
import { getEnv } from '../config/env.js';

export function notFoundHandler(_req, _res, next) {
  next(new HttpError(404, 'NOT_FOUND', 'Route not found'));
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
  } else if (err?.type === 'entity.parse.failed') {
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

  let isProduction = true;
  try { isProduction = getEnv().isProduction; } catch { /* env invalid: be conservative */ }

  const body = { error: { code, message } };
  if (details) body.error.details = details;
  if (!isProduction && status >= 500 && err?.stack) body.error.stack = err.stack;
  res.status(status).json(body);
}
