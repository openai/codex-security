import { spawnSync } from "node:child_process";
import { expect } from "bun:test";

export function runTestInSubprocess(
  file: string,
  name: string,
  environment: NodeJS.ProcessEnv = {},
  cwd: string | URL = new URL("../../", import.meta.url),
  preload?: string,
): boolean {
  const identity = `${file}::${name}`;
  if (process.env["CODEX_SECURITY_ISOLATED_TEST"] === identity) return false;
  const timeout = process.env["CODEX_SECURITY_TEST_TIMEOUT_MS"] ?? "30000";
  const pattern = `${name.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&")}$`;

  const result = spawnSync(
    process.execPath,
    [
      "test",
      ...(preload === undefined ? [] : ["--preload", preload]),
      "--timeout",
      timeout,
      "--test-name-pattern",
      pattern,
      file,
    ],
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

export async function buildNodeModule(entrypoint: string, outdir: string) {
  const built = await Bun.build({
    entrypoints: [entrypoint],
    outdir,
    target: "node",
    format: "esm",
    packages: "external",
  });
  expect(built.success).toBe(true);
  return built.outputs[0]!.path;
}
