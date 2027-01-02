import { spawnSync } from "node:child_process";
import { mkdtemp } from "node:fs/promises";
import { join, resolve } from "node:path";
import { expect, onTestFinished } from "bun:test";
import { removeTemporaryDirectory } from "./temporary-directories.js";

export function runTestInSubprocess(
  file: string,
  name: string,
  environment: NodeJS.ProcessEnv = {},
  cwd: string | URL = new URL("../../", import.meta.url),
): boolean {
  const identity = `${file}::${name}`;
  if (process.env["CODEX_SECURITY_ISOLATED_TEST"] === identity) return false;
  const timeout = process.env["CODEX_SECURITY_TEST_TIMEOUT_MS"] ?? "30000";
  const pattern = `${name.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&")}$`;

  const result = spawnSync(
    process.execPath,
    ["test", "--timeout", timeout, "--test-name-pattern", pattern, file],
    {
      cwd,
      encoding: "utf8",
      env: {
        ...process.env,
        ...environment,
        CODEX_SECURITY_ISOLATED_TEST: identity,
      },
      windowsHide: true,
    },
  );
  expect(result.status, result.stderr || result.error?.message).toBe(0);
  return true;
}

// Keep test bundles under the SDK so Node resolves its external packages.
// Callers that supply a directory own its lifetime.
export async function buildNodeModule(
  entrypoint: string | string[],
  outdir?: string,
) {
  const sdk = join(import.meta.dirname, "../..");
  const directory = outdir ?? (await mkdtemp(join(sdk, ".node-")));
  if (outdir === undefined)
    onTestFinished(() => removeTemporaryDirectory(directory));
  const built = await Bun.build({
    entrypoints: [entrypoint].flat().map((path) => resolve(sdk, path)),
    outdir: directory,
    target: "node",
    format: "esm",
    packages: "external",
  });
  expect(built.success).toBe(true);
  return built.outputs[0]!.path;
}
