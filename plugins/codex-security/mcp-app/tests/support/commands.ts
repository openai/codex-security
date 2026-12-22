import { execFile, execFileSync } from "node:child_process";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import type { WorkbenchFields } from "../../src/workbench-arguments.ts";
import { workbenchRequest } from "../../src/workbench-request.ts";

export const pluginRootOverride = process.env.CODEX_SECURITY_TEST_PLUGIN_ROOT;
export const installedPlugin = pluginRootOverride
  ? resolve(pluginRootOverride)
  : resolve(
      import.meta.dirname,
      "../../../../../sdk/typescript/_bundled_plugin",
    );
export const serverPath = join(installedPlugin, "mcp/server.mjs");
export const helpersPath = join(installedPlugin, "mcp/helpers.mjs");
export const workbenchPath = join(installedPlugin, "scripts/workbench_db.mjs");

export function viaCli<T>(run: (args: string[], input?: string) => T) {
  return (command: string, fields: WorkbenchFields) =>
    run(...workbenchRequest(command, fields));
}

export function runHelper(command: string, ...args: string[]) {
  return promisify(execFile)(process.execPath, [helpersPath, command, ...args]);
}

// Callers select JSON.parse or the lossless parser for their command's output.
export function bundledWorkbench(
  stateDirectory: string,
  command: string,
  payload: object,
  options: { env?: NodeJS.ProcessEnv; stdio?: "pipe" } = {},
): string {
  return execFileSync(process.execPath, [helpersPath, command], {
    ...options,
    input: JSON.stringify({ stateDirectory, payload }),
    encoding: "utf8",
  });
}

export function pipedWorkbench(
  state: string,
  command: string,
  payload: object,
  env?: NodeJS.ProcessEnv,
) {
  return JSON.parse(
    bundledWorkbench(state, command, payload, { stdio: "pipe", env }),
  );
}

export function scanCommand(state: string, scanId: string) {
  return (command: string, fields: object = {}) =>
    pipedWorkbench(
      state,
      command,
      { scanId, ...fields },
      {
        ...process.env,
        CODEX_HOME: join(state, "../codex-home"),
      },
    );
}
