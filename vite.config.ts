/**
 * 2026-08-28 04:55
 * 实现 AVB 签名工作台的 Vite 构建与本地开发配置
 * by white 2026
 */
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  // Relative asset URLs so the build can be dropped into any subdirectory of the
  // tool navigation site (it is served from /AVB/ there).
  base: './',
  plugins: [react()],
  server: {
    host: '0.0.0.0',
    port: 5174,
    watch: {
      ignored: ['**/wasm/target/**'],
    },
  },
  build: {
    target: 'es2022',
    sourcemap: true,
  },
});
