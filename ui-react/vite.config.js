import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  resolve: {
    dedupe: ["react", "react-dom"],
  },
  optimizeDeps: {
    include: [
      "reactflow",
      "zustand",
      "zustand/traditional",
      "use-sync-external-store/shim/with-selector",
    ],
  },
});
