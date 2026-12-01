import { defineConfig } from "vite";

export default defineConfig({
  build: { outDir: "dist", target: "es2022", sourcemap: false },
  server: { port: 5173, proxy: { "/api": "http://127.0.0.1:8787" } },
  test: { include: ["tests/**/*.test.ts"] },
} as never);
