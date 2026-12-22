import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  // "npm run dev" shows changes at once, with data from the running containers.
  server: { proxy: { "/api": "http://localhost:8080" } },
  // The charts and the world map make one larger file. That is fine here.
  build: { chunkSizeWarningLimit: 1000 },
  test: {
    environment: "jsdom",
    setupFiles: "./tests/setup.js",
    // The test container may not write next to the packages.
    fsModuleCache: false,
    // A fixed time zone, so the tests give the same result everywhere.
    env: { TZ: "Africa/Nairobi" },
  },
});
