import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import { getEnv } from './config/env.js';
import { apiRouter } from './routes/index.js';
import { errorHandler, notFoundHandler } from './middleware/errorHandler.js';

// POST /api/investigations and /api/investigations/preview take pasted emails and parse JSON
// themselves after requireAuth + rate limiting (routes/investigations.js).
const LARGE_JSON_PATH = /^\/api\/investigations(?:\/preview)?\/?$/i;

/** Build the Express app (no listen) so it can run locally, in tests, or as a Vercel function. */
export function createApp() {
  const env = getEnv();
  const app = express();

  app.disable('x-powered-by');
  // Phase 8 A9 (D-04): Vercel's edge overwrites X-Forwarded-For, so 1 hop is trusted there. Elsewhere the
  // default is false, so a client cannot rotate its rate-limit IP key by sending the header itself.
  // Behind another proxy (Render, nginx) set TRUST_PROXY to its hop count.
  app.set('trust proxy', env.trustProxy);
  // Phase 8 A14 (D-13): the API only serves JSON, CSV and PDF downloads, so nothing may load or frame it.
  app.use(
    helmet({
      contentSecurityPolicy: { useDefaults: false, directives: { defaultSrc: ["'none'"], frameAncestors: ["'none'"] } },
      frameguard: { action: 'deny' }
    })
  );
  app.use(
    cors({
      origin: env.CORS_ORIGIN.split(',').map((o) => o.trim()),
      methods: ['GET', 'POST', 'PUT', 'DELETE'],
      allowedHeaders: ['Content-Type', 'Authorization'],
      maxAge: 600
    })
  );
  // Small JSON limit everywhere. The one route that takes a pasted email
  // (POST /api/investigations/preview) parses its large body itself, after
  // requireAuth and its rate limiter, so unauthenticated clients cannot make
  // the server parse multi-megabyte JSON on any route.
  const smallJson = express.json({ limit: '100kb' });
  app.use((req, res, next) => (LARGE_JSON_PATH.test(req.path) ? next() : smallJson(req, res, next)));

  // Phase 8 A11 (D-07): API responses carry email content and must not stay in browser or proxy caches.
  app.use('/api', (_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });
  app.use('/api', apiRouter());
  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}
