import fs from "node:fs";
import path from "node:path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

function readLocalDevToken(): string | undefined {
  if (process.env.BT_KNIFE_API_TOKEN) return process.env.BT_KNIFE_API_TOKEN;
  const tokenPath = path.resolve(__dirname, "../bt-knife/.bt-knife-api.token");
  try {
    if (fs.existsSync(tokenPath)) {
      return fs.readFileSync(tokenPath, "utf-8").trim() || undefined;
    }
  } catch {
    // Ignore read errors
  }
  return undefined;
}

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8000",
        changeOrigin: false,
        configure: (proxy) => {
          proxy.on("proxyReq", (proxyReq) => {
            const token = readLocalDevToken();
            if (token && !proxyReq.getHeader("X-API-Key")) {
              proxyReq.setHeader("X-API-Key", token);
            }
          });
        },
      },
    },
  },
});
