import { importSource } from "./import-module.ts";
import { serverPath } from "./support/commands.ts";

// The engine runs fresh target checks in a child process using __filename.
export const engineDefine = { __filename: JSON.stringify(serverPath) };

export function importDeepScanHost(
  define?: Record<string, string>,
): Promise<typeof import("./deep_scan_host.ts")> {
  return importSource("tests/deep_scan_host.ts", { define });
}
