import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";
import { tlsFor } from "../../vite-tls";

/** Stop a build or dev server that would ship without the key derivation program. */
function requireArgon2Wasm(): Plugin {
  return {
    name: "require-argon2-wasm",
    buildStart() {
      for (const file of ["argon2.wasm", "wasm_exec.js"]) {
        const path = fileURLToPath(new URL(`./public/argon2/${file}`, import.meta.url));
        if (!existsSync(path)) {
          this.error(`${path} is missing: run "make argon2-wasm" at the repository root`);
        }
      }
    },
  };
}

// The dev server serves TLS only, with the app's certificate from the stack's
// CA, read only when serving: a build or a test run needs none. The port is
// strict because the agent answers this origin alone.
export default defineConfig(({ command }) => ({
  plugins: [react(), requireArgon2Wasm()],
  server: {
    port: 3000,
    strictPort: true,
    ...(command === "serve" ? { https: tlsFor("user-app") } : {}),
  },
}));
