import path from "node:path"
import react from "@vitejs/plugin-react"
import { defineConfig } from "vite"

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  build: {
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: "react-vendor",
              test: /node_modules[/\\](react|react-dom|react-router|react-router-dom|scheduler)[/\\]/,
              priority: 40,
            },
            {
              name: "editor-vendor",
              test: /node_modules[/\\](@tiptap|prosemirror|dompurify)[/\\]/,
              priority: 30,
            },
            {
              name: "ui-vendor",
              test: /node_modules[/\\](@radix-ui|lucide-react|@tanstack|react-resizable-panels)[/\\]/,
              priority: 20,
            },
          ],
        },
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      "/api": "http://localhost:8080",
      "/healthz": "http://localhost:8080",
    },
  },
})
