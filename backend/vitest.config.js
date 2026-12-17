import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/**/*.test.js'],
    testTimeout: 30000,
    hookTimeout: 120000, // first run downloads the in-memory MongoDB binary
    fileParallelism: false,
    env: {
      NODE_ENV: 'test',
      MONGODB_URI: 'mongodb://placeholder-replaced-by-memory-server/phantomx',
      JWT_SECRET: 'test-secret-test-secret-test-secret-0123456789',
      CORS_ORIGIN: 'http://localhost:5173',
      // Each createApp() gets its own in-memory limiter counters, so test files do not share limits.
      RATE_LIMIT_STORE: 'memory'
    }
  }
});
