import { execFile } from "node:child_process";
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
