import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// El resultado se guarda en el paquete de Python: para usar Kuntur no hace falta Node.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: { outDir: "../kuntur/web/estatico", emptyOutDir: true, assetsInlineLimit: 0, chunkSizeWarningLimit: 900, license: { fileName: "licencias.md" } },
  test: { environment: "jsdom" },
});
