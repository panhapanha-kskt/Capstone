import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    // The project lives on the Windows drive (/mnt/c); WSL gets no file-change
    // events from there, so poll for edits to keep hot reload working.
    watch: { usePolling: true, interval: 300 },
  },
})
