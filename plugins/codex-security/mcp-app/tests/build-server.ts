import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { after } from "node:test";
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

export async function buildTemporaryServer() {
  const directory = await mkdtemp(join(tmpdir(), "mcp-bundle-"));
  after(() => rm(directory, { recursive: true, force: true }));
  const serverPath = join(directory, "server.cjs");
  await buildServer(serverPath, {
    define: {
      __dirname: JSON.stringify(applicationRoot),
      "import.meta.url": "__filename",
    },
    target: "node20",
  });
  return { serverPath, pluginRoot: resolve(applicationRoot, "..") };
}
