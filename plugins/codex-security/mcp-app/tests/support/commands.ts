import { execFile, execFileSync } from "node:child_process";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { bundledMcpServerUrl } from "../import-module.ts";

export const installedPlugin = fileURLToPath(
  new URL("../", bundledMcpServerUrl),
);
export const workbenchPath = fileURLToPath(
  new URL("../scripts/workbench_db.mjs", bundledMcpServerUrl),
);
export const helpersPath = fileURLToPath(
  new URL("helpers.mjs", bundledMcpServerUrl),
);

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
