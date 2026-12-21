import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    // The backend: `uv run uvicorn app.main:app --port 8000` in backend/.
    proxy: { '/api': process.env.VITE_PROXY_TARGET || 'http://127.0.0.1:8000' },
  },
  css: { preprocessorOptions: { scss: { quietDeps: true, silenceDeprecations: ['import'] } } },
  test: { setupFiles: ['./src/test/setup.js'] },
})
