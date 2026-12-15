import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // Dev only: forward /api to the local backend so the app can use VITE_API_URL=/api everywhere.
  server: { port: 5173, strictPort: true, proxy: { '/api': 'http://localhost:5000' } },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./tests/setup.js'],
    include: ['tests/**/*.test.{js,jsx}']
  }
});
