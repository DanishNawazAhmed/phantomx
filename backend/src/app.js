import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import { getEnv } from './config/env.js';
import { apiRouter } from './routes/index.js';
import { errorHandler, notFoundHandler } from './middleware/errorHandler.js';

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
  app.use(express.json({ limit: env.MAX_EML_BYTES + 64 * 1024 }));

  app.use('/api', apiRouter());
  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}
