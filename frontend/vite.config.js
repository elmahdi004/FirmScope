import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

export default defineConfig({
  plugins: [vue()],
  // During development, run the API on port 8600 and "npm run dev" next to it.
  server: { proxy: { '/api': 'http://127.0.0.1:8600' } },
})
