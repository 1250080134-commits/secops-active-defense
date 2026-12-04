import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const proxyConfig = {
  '/api': {
    target: 'http://127.0.0.1:8000',
    changeOrigin: true,
    xfwd: true,
  },
  '/.env': {
    target: 'http://127.0.0.1:8000',
    changeOrigin: true,
    xfwd: true,
    rewrite: () => '/api/v1/client/exposed-env',
  },
  '/.git/config': {
    target: 'http://127.0.0.1:8000',
    changeOrigin: true,
    xfwd: true,
    rewrite: () => '/api/v1/client/exposed-git',
  },
};

// Cấu hình Vite cho ứng dụng React Dashboard + Proxy API cho Local, LAN và Online HTTPS
export default defineConfig({
  plugins: [react()],
  server: {
    port: 3000,
    strictPort: true,
    host: true,
    proxy: proxyConfig,
  },
  preview: {
    port: 3000,
    strictPort: true,
    host: true,
    proxy: proxyConfig,
  },
});
