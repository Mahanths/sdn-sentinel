import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

const BACKEND_HTTP = 'http://localhost:5000';
const BACKEND_WS = 'ws://localhost:5000';

// Proxy backend routes through Vite so same-origin HttpOnly cookies and Bearer auth both work seamlessly.
export default defineConfig({
  plugins: [react()],
  cacheDir: '/tmp/sentinel_vite_cache',
  server: {
    proxy: {
      '/ws': { target: BACKEND_WS, ws: true, changeOrigin: true },
      '/api': {
        target: BACKEND_HTTP,
        changeOrigin: true,
        configure: (proxy) => {
          // Safe lifecycle diagnostics for /api/action (never logs auth headers, cookies, tickets, or bodies).
          proxy.on('proxyReq', (proxyReq, req) => {
            if (req.url && req.url.startsWith('/api/action')) {
              req._actionStartMs = Date.now();
              const rawId = req.headers['x-request-id'];
              req._actionReqId = typeof rawId === 'string' ? rawId.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 64) : 'none';
              console.info(`[VITE-PROXY-START] method=${req.method} path=/api/action req_id=${req._actionReqId}`);
            }
          });
          proxy.on('proxyRes', (proxyRes, req) => {
            if (req.url && req.url.startsWith('/api/action')) {
              const ms = req._actionStartMs ? Date.now() - req._actionStartMs : -1;
              console.info(`[VITE-PROXY-END] method=${req.method} path=/api/action req_id=${req._actionReqId || 'none'} status=${proxyRes.statusCode} elapsed_ms=${ms}`);
            }
          });
          proxy.on('error', (err, req) => {
            if (req && req.url && req.url.startsWith('/api/action')) {
              const ms = req._actionStartMs ? Date.now() - req._actionStartMs : -1;
              console.error(`[VITE-PROXY-ERROR] method=${req.method} path=/api/action req_id=${req._actionReqId || 'none'} code=${err?.code || 'ERR'} elapsed_ms=${ms}`);
            }
          });
          proxy.on('close', (_res, _socket, head) => {
            void head;
          });
        },
      },
      '/health': { target: BACKEND_HTTP, changeOrigin: true },
      '/healthz': { target: BACKEND_HTTP, changeOrigin: true },
      '/metrics': { target: BACKEND_HTTP, changeOrigin: true },
      '/hosts': { target: BACKEND_HTTP, changeOrigin: true },
      '/flows': { target: BACKEND_HTTP, changeOrigin: true },
      '/alerts': { target: BACKEND_HTTP, changeOrigin: true },
      '/actions': { target: BACKEND_HTTP, changeOrigin: true },
      '/enroll-device': { target: BACKEND_HTTP, changeOrigin: true },
      '/remove-device': { target: BACKEND_HTTP, changeOrigin: true },
      '/config': { target: BACKEND_HTTP, changeOrigin: true },
      '/sdn': { target: BACKEND_HTTP, changeOrigin: true },
      '/telemetry': { target: BACKEND_HTTP, changeOrigin: true },
      '/model_info': { target: BACKEND_HTTP, changeOrigin: true },
      '/predict': { target: BACKEND_HTTP, changeOrigin: true },
      '/forensics': { target: BACKEND_HTTP, changeOrigin: true },
    },
  },
})
