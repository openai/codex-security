import {
  copyFile,
  mkdtemp,
  realpath,
  rm,
  stat,
  symlink,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { importModule } from "../../plugins/codex-security/mcp-app/tests/import-module.ts";
import { createIsolatedHome } from "../../sdk/typescript/dist/runtime.js";
import type { RuntimeHelpers } from "../../sdk/typescript/scripts/eval-sdk.mjs";

export {
  configuredCodexHome,
  environmentEntry,
} from "../../sdk/typescript/scripts/eval-sdk.mjs";

// Bundle production runtime helpers directly for the deterministic checks.
export const {
  DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID,
  preflightDeepScanWorkerPermissionProfile,
  deepScanPermissionProfileFallbackError,
  executablePathForSpawn,
  inlineToml,
  bundledCodexSdkEnvironment,
}: RuntimeHelpers = await importModule({
  entryPoints: [join(import.meta.dirname, "runtime-helpers.mts")],
});

/** Codex saves a renewed login behind a symbolic link, but rejects a hard link. */
async function linkLogin(auth: string, path: string) {
  try {
    await symlink(auth, path);
  } catch (error) {
    // Windows allows symbolic links only for administrators or in Developer Mode.
    if ((error as NodeJS.ErrnoException).code !== "EPERM") throw error;
    await copyFile(auth, path);
  }
}

/** Keep temporary source and the login link alive until cancelled work stops. */
export async function withEvalState(
  ambientHome: string | undefined,
  run: (state: {
    home: string;
    root: string;
    signal: AbortSignal;
  }) => Promise<void>,
) {
  const controller = new AbortController();
  let interrupted: NodeJS.Signals | undefined;
  const signals = ["SIGINT", "SIGTERM"];
  const handler = (signal: NodeJS.Signals) => {
    interrupted = signal;
    controller.abort(
      new DOMException(`Eval interrupted by ${signal}`, "AbortError"),
    );
  };
  for (const signal of signals) process.on(signal, handler);
  let root;
  let home;
  try {
    root = await realpath(await mkdtemp(join(tmpdir(), "source-audit-")));
    // Share saved login updates without importing the caller's configuration.
    let auth;
    if (ambientHome !== undefined) {
      try {
        const path = await realpath(join(ambientHome, "auth.json"));
        if ((await stat(path)).isFile()) auth = path;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
    }
    // Codex cannot create its helper binaries under the system temporary directory.
    const allocatedHome = await createIsolatedHome(
      auth ? dirname(auth) : undefined,
    );
    try {
      if (auth) await linkLogin(auth, join(allocatedHome, "auth.json"));
    } catch (error) {
      await rm(allocatedHome, { recursive: true, force: true });
      throw error;
    }
    home = allocatedHome;
    if (!interrupted) await run({ root, home, signal: controller.signal });
  } catch (error) {
    if (!interrupted) throw error;
  } finally {
    await Promise.all([
      root && rm(root, { recursive: true, force: true }),
      home && rm(home, { recursive: true, force: true }),
    ]).finally(() => {
      for (const signal of signals) process.off(signal, handler);
      if (interrupted) process.exitCode = interrupted === "SIGINT" ? 130 : 143;
    });
  }
}
