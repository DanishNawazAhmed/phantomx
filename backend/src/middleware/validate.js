import { z } from 'zod';
import { badRequest } from '../utils/httpError.js';

/**
 * Validate req.body / req.params / req.query with Zod schemas.
 * Parsed (coerced, stripped-of-nothing because schemas are strict) values
 * replace the originals on req.valid.
 */
export const validate = (schemas) => (req, _res, next) => {
  req.valid = req.valid ?? {};
  for (const part of ['params', 'query', 'body']) {
    const schema = schemas[part];
    if (!schema) continue;
    const result = schema.safeParse(req[part] ?? {});
    if (!result.success) {
      const details = result.error.issues.map((i) => ({ path: [part, ...i.path].join('.'), message: i.message }));
      return next(badRequest('Request validation failed', details));
    }
    req.valid[part] = result.data;
  }
  next();
};

/** Strict empty query (Phase 8 A2): routes that take no query string reject any parameter. */
export const emptyQuerySchema = z.object({}).strict();

/** `?anything=1` on a route without a query → 400 VALIDATION_ERROR. */
export const noQuery = validate({ query: emptyQuerySchema });
