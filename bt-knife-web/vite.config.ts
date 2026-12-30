import fs from "node:fs";
import path from "node:path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

function readLocalDevToken(): string | undefined {
  if (process.env.DONZARK_API_TOKEN) return process.env.DONZARK_API_TOKEN;
  if (process.env.BT_KNIFE_API_TOKEN) return process.env.BT_KNIFE_API_TOKEN;
  for (const name of [".donzark-api.token", ".bt-knife-api.token"]) {
    const tokenPath = path.resolve(__dirname, `../bt-knife/${name}`);
    try {
      if (fs.existsSync(tokenPath)) {
        const val = fs.readFileSync(tokenPath, "utf-8").trim();
        if (val) return val;
      }
    } catch {
      // Ignore read errors
    }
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
