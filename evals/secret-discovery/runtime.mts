import { mkdtemp, realpath, rm, stat, symlink } from "node:fs/promises";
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
    home = await createIsolatedHome(auth ? dirname(auth) : undefined);
    if (auth) {
      // Codex refuses to save over hard links. A copy would lose rotated tokens.
      try {
        await symlink(auth, join(home, "auth.json"), "file");
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EPERM") throw error;
        throw new Error(
          "Sharing the saved Codex login requires permission to create a symbolic link. Enable symbolic links (Developer Mode on Windows), or use an empty CODEX_HOME with an API key.",
          { cause: error },
        );
      }
    }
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
