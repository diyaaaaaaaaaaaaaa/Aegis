import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Local only (decision E4): the dev and preview servers listen on 127.0.0.1.
export default defineConfig({
  plugins: [react()],
  server: { host: "127.0.0.1", port: 5173, strictPort: true },
  preview: { host: "127.0.0.1", port: 4173, strictPort: true },
});
