// Vercel serverless entry: every /api/* request is handled by the Express app.
import { getEnv } from '../backend/src/config/env.js';
import { connectDb } from '../backend/src/config/db.js';
import { createApp } from '../backend/src/app.js';
import { logger } from '../backend/src/utils/logger.js';

let app;

export default async function handler(req, res) {
  const env = getEnv();
  app ??= createApp();
  try {
    await connectDb(env.MONGODB_URI);
  } catch (err) {
    // /api/health still answers (db: "down"); data routes fail with a JSON 500.
    logger.error('MongoDB connection failed', { message: err?.message });
  }
  return app(req, res);
}
