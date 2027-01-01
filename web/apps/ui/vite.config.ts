/// <reference types="vitest/config" />
import { fileURLToPath, URL } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const backend = process.env.MAST_DEV_BACKEND ?? "http://127.0.0.1:8443";
const proxyTarget = {
  target: backend,
  changeOrigin: true,
  secure: false,
  headers: { origin: backend },
};

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      "@": fileURLToPath(new URL("./src", import.meta.url)),
      // The source, as in tsconfig.json, so nothing here depends on a built (or stale) SDK.
      "@mast/sdk": fileURLToPath(new URL("../../packages/sdk/src/index.ts", import.meta.url)),
    },
  },
  // SPA: assets are absolute so deep links (/approve/:id) resolve; the Rust
  // server falls back to index.html for unknown non-API paths.
  base: "/",
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    target: "es2022",
    // Cache dependencies and shared UI components separately from route code.
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            { name: "vendor", test: /[\\/]node_modules[\\/]/ },
            { name: "ui", test: /[\\/]src[\\/]components[\\/]ui[\\/]/ },
          ],
        },
      },
    },
    // The CSP has no `data:` for fonts, so font files must never be inlined.
    assetsInlineLimit: (file) => (/\.woff2?$/.test(file) ? false : undefined),
  },
  server: {
    port: 5173,
    proxy: {
      "/api": proxyTarget,
      "/mcp": proxyTarget,
      "/oauth": proxyTarget,
      "/proxy": proxyTarget,
    },
  },
  preview: { port: 4173 },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test/setup.ts"],
    css: false,
    restoreMocks: true,
  },
});
