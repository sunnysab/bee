import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

// 纯前端骨架：构建产物由 bee-node 的嵌入入口托管，暂不做 Tauri 外壳。
import pkg from './package.json' with { type: 'json' }

export default defineConfig({
  plugins: [react(), tailwindcss()],
  define: { __APIARY_VERSION__: JSON.stringify(pkg.version) },
  server: { port: 5174, strictPort: true },
  build: { target: 'es2022', sourcemap: false },
})
