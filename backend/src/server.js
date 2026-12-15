import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

// Load backend/.env for local development (Node 20.12+ built-in, no dotenv dependency).
const envFile = fileURLToPath(new URL('../.env', import.meta.url));
if (fs.existsSync(envFile)) process.loadEnvFile(envFile);

const { getEnv } = await import('./config/env.js');
const { connectDb } = await import('./config/db.js');
const { createApp } = await import('./app.js');
const { logger } = await import('./utils/logger.js');

const env = getEnv(); // fails fast if MONGODB_URI / JWT_SECRET are missing
await connectDb(env.MONGODB_URI);
const app = createApp();
app.listen(env.PORT, () => {
  logger.info(`PhantomX API listening on http://localhost:${env.PORT}/api`, { features: env.features });
});
