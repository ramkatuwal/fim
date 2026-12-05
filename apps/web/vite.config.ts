import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react()],
  server: {
    host: '0.0.0.0',
    port: 5173,
    strictPort: true,
    proxy: {
      '/auth': { target: 'http://api:3000', changeOrigin: false },
      '/api': { target: 'http://api:3000', changeOrigin: false },
      '/health': { target: 'http://api:3000', changeOrigin: false },
    },
  },
  build: { outDir: 'dist', sourcemap: false },
});
