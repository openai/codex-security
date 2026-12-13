import { syncBuiltinESMExports } from "node:module";
import type { TestContext } from "node:test";
import { build, type BuildOptions } from "esbuild";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// Resolve packaged schemas when a source fixture runs from a temporary bundle.
export const bundledMcpServerUrl = pathToFileURL(
  join(
    process.env["CODEX_SECURITY_TEST_PLUGIN_ROOT"] ??
      fileURLToPath(
        new URL("../../../../sdk/typescript/_bundled_plugin", import.meta.url),
      ),
    "mcp/server.mjs",
  ),
).href;

const applicationRoot = fileURLToPath(new URL("../", import.meta.url));
const moduleDirectory = mkdtempSync(
  join(tmpdir(), "codex-security-test-modules-"),
);
const writtenModules = new Set<string>();
process.once("exit", () =>
  rmSync(moduleDirectory, { recursive: true, force: true }),
);

export async function importModule(options: BuildOptions) {
  const result = await build({
    // Bundled CommonJS dependencies such as yaml load Node builtins.
    banner: {
      js: 'const require = process.getBuiltinModule("node:module").createRequire(import.meta.url);',
    },
    bundle: true,
    format: "esm",
    platform: "node",
    write: false,
    ...options,
  });
  const contents = result.outputFiles![0]!.contents;
  // Keep content-based module identity without embedding the bundle in stacks.
  const digest = createHash("sha256").update(contents).digest("hex");
  const modulePath = join(moduleDirectory, `${digest}.mjs`);
  if (!writtenModules.has(modulePath)) {
    writeFileSync(modulePath, contents);
    writtenModules.add(modulePath);
  }
  return import(pathToFileURL(modulePath).href);
}

export function importSource(entryPoint: string, options: BuildOptions = {}) {
  return importModule({
    absWorkingDir: applicationRoot,
    entryPoints: [entryPoint],
    ...options,
  });
}

// Give temporary source bundles the same plugin-relative layout as the installed helper.
export function importPluginSource(entryPoint: string) {
  const entry = new URL("../../mcp/helpers.mjs", import.meta.url);
  return importSource(entryPoint, {
    define: { "import.meta.url": JSON.stringify(entry.href) },
  });
}

export function syncBuiltinMocks(t: TestContext) {
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });
}

export function bundledMcpUrl(entry: "helpers" | "server") {
  return new URL(entry + ".mjs", bundledMcpServerUrl);
}

export function bundledMcpDefine(entry: "helpers" | "server") {
  return { "import.meta.url": JSON.stringify(bundledMcpUrl(entry).href) };
}
