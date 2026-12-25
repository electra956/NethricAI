import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig(({ mode }) => {
  // NETHRIC_DEV_API (e.g. https://localhost:8443 for the local Docker deployment) may be set
  // in frontend/.env.development.local; it is not exposed to client code (no VITE_ prefix).
  const env = loadEnv(mode, process.cwd(), "");
  const target = env.NETHRIC_DEV_API || "http://localhost:8000";
  const rule = { target, changeOrigin: true, secure: !target.includes("localhost") };
  const proxy = { "/api": rule, "/health": rule };
  return {
    plugins: [react()],
    server: { port: 5173, proxy },
    preview: { port: 4173, proxy },
  };
});
