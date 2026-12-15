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
  app.set('trust proxy', 1); // Vercel / Render sit behind one proxy hop
  app.use(helmet());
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

  app.use('/api', apiRouter());
  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}
