import type { PayloadCommand } from "./workbench/cli-options.js";
import { execFile } from "node:child_process";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import type { JsonObject } from "./types.js";
import { isRecord } from "./record.js";
import {
  unsupportedWorkbenchResponse,
  type WorkbenchFields,
} from "./workbench-arguments.js";
import { preserveProfilePaths } from "./helpers/helper-files.js";
import { workbenchRequest } from "./workbench-request.js";
import { usesLoadedWorkbench } from "./workbench/loaded-plugin.js";
import { environmentValue } from "./helpers/helper-files.js";
import { canonicalScanRoot, statePath } from "./workbench/state-path.js";

const execFileAsync = promisify(execFile);
const configuredScanRoot = environmentValue("CODEX_SECURITY_SCAN_ROOT");
// A padded absolute or home-relative override must keep its original base.
const CONFIGURED_SCAN_ROOT =
  process.platform !== "win32" &&
  configuredScanRoot?.trimStart() === configuredScanRoot
    ? configuredScanRoot
    : configuredScanRoot?.trim();
export const PLUGIN_ROOT =
  process.env.CODEX_SECURITY_PLUGIN_ROOT || resolve(__dirname, "..");

export async function scanRoot(): Promise<string> {
  const root = await resolveScanRoot();
  // POSIX symlinks can resolve to bytes that JS filesystem calls and
  // workbench arguments would replace with a different directory name.
  if (!root.isWellFormed())
    throw new Error("The scan artifact root must resolve to a UTF-8 path.");
  return root;
}

async function resolveScanRoot(): Promise<string> {
  if (usesLoadedWorkbench())
    return CONFIGURED_SCAN_ROOT
      ? canonicalScanRoot(CONFIGURED_SCAN_ROOT, true, PLUGIN_ROOT)
      : join(statePath(PLUGIN_ROOT).stateDirectory, "scans");
  // An alternate workbench receives Unicode arguments over JSON.
  if (CONFIGURED_SCAN_ROOT && !CONFIGURED_SCAN_ROOT.isWellFormed())
    return CONFIGURED_SCAN_ROOT;
  const result = await runWorkbench([
    "resolve-scan-root",
    ...(CONFIGURED_SCAN_ROOT ? [`--scan-root=${CONFIGURED_SCAN_ROOT}`] : []),
  ]);
  if (typeof result.scanRoot !== "string")
    throw new Error("Missing scan artifact root.");
  return result.scanRoot;
}

export async function savedScanCommand(
  command: PayloadCommand,
  fields: WorkbenchFields,
  stdin?: string | Buffer,
  signal?: AbortSignal,
): Promise<JsonObject> {
  if (!usesLoadedWorkbench()) {
    const [args, context] = workbenchRequest(command, fields);
    return runWorkbench(args, context ?? stdin, { signal });
  }
  const { stateDirectory } = statePath(PLUGIN_ROOT);
  if (!stateDirectory.isWellFormed())
    throw new Error(
      "The workbench state directory must resolve to a UTF-8 path.",
    );
  // Keep SQLite waits off the MCP event loop. Stdin preserves embedded NULs.
  const input = JSON.stringify(
    {
      stateDirectory,
      payload:
        command === "set-finding-remediation" &&
        fields.patchStdin &&
        stdin !== undefined
          ? { ...fields, patchBase64: Buffer.from(stdin).toString("base64") }
          : fields,
    },
    (_key, value) => (typeof value === "string" ? value.toWellFormed() : value),
  );
  return executeWorkbench(command, input, signal);
}

export async function runWorkbench(
  args: string[],
  input?: string | Buffer,
  options: { signal?: AbortSignal } = {},
): Promise<JsonObject> {
  const { stateDirectory, configuredState } = statePath(PLUGIN_ROOT);
  return executeWorkbench(
    args,
    JSON.stringify({
      stateDirectory,
      configuredState,
      args: args.map((argument) => argument.toWellFormed()),
      ...(Buffer.isBuffer(input)
        ? { inputBase64: input.toString("base64") }
        : { input }),
    }),
    options.signal,
  );
}

function workbenchExitMessage(error: unknown, command: string) {
  if (!isRecord(error) || typeof error.stderr !== "string") return;
  const stderr = error.stderr.trim();
  if (stderr) return stderr;

  const operation = `Codex Security workbench ${command}`;
  if (typeof error.signal === "string")
    return `${operation} was terminated by signal ${error.signal}.`;
  if (typeof error.code === "number")
    return `${operation} exited with code ${error.code}.`;
}

function workbenchTimeout(command: string, returnsContext: boolean): number {
  const contextHandoff = command === "mark-handoff-delivered" && returnsContext;
  const longRunningCommand = [
    "begin-deep-scan",
    "claim-deep-scan-coordinator",
    "cancel-scan",
    "fail-scan",
    "record-deep-scan-iteration",
    "complete-scan",
    "export-findings",
    "finish-deep-scan",
    "finding-issues",
    "get-scan",
    "get-deep-scan",
    "get-workspace",
    "inspect-setup",
    "list-findings",
    "prepare-scan-draft",
    "preserve-scan-results",
    "recover-scan-results",
    "request-finding-remediation",
    "request-finding-remediation-action",
    "save-workspace",
    "set-finding-triage",
    "set-finding-remediation",
    "start-headless-standard-scan",
    "start-prompt-only-scan",
    "start-scan",
    "upsert-deep-scan-worker",
  ].includes(command);
  return contextHandoff || longRunningCommand ? 300_000 : 30_000;
}

async function executeWorkbench(
  request: PayloadCommand | string[],
  input: string,
  signal?: AbortSignal,
): Promise<JsonObject> {
  const native = typeof request === "string";
  const command = native ? request : request[0];
  const timeout = workbenchTimeout(
    command,
    native || request.includes("--return-context"),
  );
  const env = {
    ...process.env,
    CODEX_MCP_NODE_PATH: process.env.CODEX_MCP_NODE_PATH || process.execPath,
  };
  preserveProfilePaths(env);
  const execution = execFileAsync(
    process.execPath,
    [
      "--disable-warning=ExperimentalWarning",
      join(PLUGIN_ROOT, "mcp", "helpers.mjs"),
      native ? request : "workbench-cli",
    ],
    {
      cwd: PLUGIN_ROOT,
      windowsHide: true,
      env,
      encoding: "utf8" as const,
      maxBuffer: Infinity,
      timeout,
      signal,
    },
  );
  execution.child.stdin!.on("error", () => {
    // The workbench may exit before consuming stdin; surface its process error.
  });
  execution.child.stdin!.end(input);
  const { stdout } = await execution.catch((error: unknown) => {
    if (
      error instanceof Error &&
      "killed" in error &&
      error.killed === true &&
      "signal" in error &&
      error.signal === "SIGTERM"
    ) {
      throw new Error(
        `Codex Security workbench ${command} timed out after ${timeout / 1000} seconds: ${error.message}`,
        { cause: error },
      );
    }
    const message = workbenchExitMessage(error, command);
    if (message) throw new Error(message, { cause: error });
    throw error;
  });
  const result = JSON.parse(stdout) as unknown;
  if (!isRecord(result)) {
    throw new Error("Codex Security workbench helper returned invalid JSON.");
  }
  if (unsupportedWorkbenchResponse(result))
    throw new Error(
      "The Codex Security workbench does not support this operation on the saved state.",
    );
  return result;
}
