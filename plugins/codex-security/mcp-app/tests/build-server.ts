import { join, resolve } from "node:path";
import { build, type BuildOptions } from "esbuild";

export const applicationRoot = resolve(import.meta.dirname, "..");

export function buildServer(outfile: string, options: BuildOptions = {}) {
  return build({
    bundle: true,
    define: { "import.meta.url": "__filename" },
    entryPoints: [join(applicationRoot, "main.ts")],
    external: ["fsevents"],
    format: "cjs",
    loader: { ".md": "text" },
    logLevel: "silent",
    outfile,
    platform: "node",
    ...options,
  });
}
