import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// `npm run build` writes web/dist, which the Express server serves.
// `npx vite web` runs a dev server that forwards /api to the API on 8780.
export default defineConfig({
  plugins: [react()],
  build: { outDir: 'dist', emptyOutDir: true },
  server: { proxy: { '/api': 'http://127.0.0.1:8780' } },
});
