import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { after } from "node:test";
import { join, resolve } from "node:path";
import { build, type BuildOptions } from "esbuild";
import { bundledMcpDefine } from "./import-module.ts";
import { installedPlugin } from "./support/commands.ts";

export const applicationRoot = resolve(import.meta.dirname, "..");

export function buildServer(outfile: string, options: BuildOptions = {}) {
  return build({
    bundle: true,
    define: { "import.meta.url": "__filename" },
    entryPoints: [join(applicationRoot, "main.ts")],
    external: ["fsevents"],
    format: "cjs",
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
      // Compile the server from source with the same adjacent helpers as an installation.
      __dirname: JSON.stringify(join(installedPlugin, "mcp")),
      ...bundledMcpDefine("server"),
    },
    target: "node20",
  });
  return { serverPath, pluginRoot: installedPlugin };
}
