import { readFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { expect } from "bun:test";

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

export async function waitForProcessExit(
  pid: number,
  attempts = 250,
): Promise<void> {
  if (!Number.isSafeInteger(pid) || pid < 1) {
    throw new Error(`Invalid test process ID: ${pid}`);
  }
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try {
      process.kill(pid, 0);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ESRCH") return;
      throw error;
    }
    if (process.platform === "linux") {
      const state = await readFile(`/proc/${pid}/stat`, "utf8").catch(
        () => undefined,
      );
      if (state === undefined || /\) Z /u.test(state)) return;
    }
    await Bun.sleep(20);
  }
  throw new Error(`Test process ${pid} did not exit.`);
}

export async function bounded<T>(
  promise: Promise<T>,
  timeoutMs: number,
  message: string,
): Promise<T> {
  const timeout = Promise.withResolvers<never>();
  using _timer = setTimeout(
    () => timeout.reject(new Error(message)),
    timeoutMs,
  );
  return await Promise.race([promise, timeout.promise]);
}
