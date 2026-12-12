import type {
  ScanStartName,
  HandoffCommand,
  FindingActionName,
} from "./workbench-operations.js";
import { existsSync } from "node:fs";
import { execFile } from "node:child_process";
import { isBuiltin } from "node:module";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import type { JsonObject } from "./types.js";
import { isRecord } from "./record.js";
import { resolvedPathText } from "./helpers/helper-files.js";
import {
  scanWritePayload,
  workbenchArgs,
  type WorkbenchFields,
} from "./workbench-arguments.js";
import { usesLoadedWorkbench } from "./workbench/loaded-plugin.js";
import { statePath } from "./workbench/state-path.js";

const execFileAsync = promisify(execFile);
const configuredScanRoot = process.env.CODEX_SECURITY_SCAN_ROOT;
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

function bundledDirectory(override: string | undefined): string | undefined {
  const windows = process.platform === "win32";
  const home = windows ? process.env.USERPROFILE : process.env.HOME;
  const base = override || process.env.CODEX_HOME || home;
  // The workbench expands relative paths from PLUGIN_ROOT and follows links
  // before '..'. Only handle normalized local absolute paths here.
  if (
    base &&
    resolve(base) === base &&
    !base.startsWith("\\") &&
    usesLoadedWorkbench()
  ) {
    try {
      if (!override) return statePath(PLUGIN_ROOT).stateDirectory;
      // Windows non-strict realpath cannot follow a dangling junction.
      return resolvedPathText(override, windows);
    } catch {
      // Temporary storage must still work if the persistent root is blocked.
    }
  }
}

async function resolveScanRoot(): Promise<string> {
  const directory = bundledDirectory(
    CONFIGURED_SCAN_ROOT || process.env.CODEX_SECURITY_STATE_DIR,
  );
  if (directory)
    return CONFIGURED_SCAN_ROOT ? directory : join(directory, "scans");
  const result = await runWorkbench([
    "resolve-scan-root",
    ...(CONFIGURED_SCAN_ROOT ? [`--scan-root=${CONFIGURED_SCAN_ROOT}`] : []),
  ]);
  if (typeof result.scanRoot !== "string")
    throw new Error("Missing scan artifact root.");
  return result.scanRoot;
}

function bundledWorkbenchStateDirectory() {
  const directory = bundledDirectory(process.env.CODEX_SECURITY_STATE_DIR);
  if (
    directory?.isWellFormed() &&
    isBuiltin("node:sqlite") &&
    existsSync(join(__dirname, "helpers.mjs"))
  )
    return directory;
}

export async function savedScanCommand(
  command:
    | "complete-scan"
    | HandoffCommand
    | FindingActionName
    | ScanStartName
    | "get-scan"
    | "inspect-target"
    | "inspect-setup"
    | "create-workspace"
    | "save-workspace"
    | "get-workspace"
    | "rename-scan"
    | "update-progress"
    | "list-scans"
    | "export-findings"
    | "list-findings"
    | "begin-deep-scan"
    | "claim-deep-scan-coordinator"
    | "finish-deep-scan"
    | "fail-deep-scan"
    | "record-deep-scan-publication-failure"
    | "cancel-scan"
    | "preserve-scan-results"
    | "recover-scan-results"
    | "fail-scan"
    | "get-deep-scan"
    | "upsert-deep-scan-worker"
    | "record-deep-scan-iteration"
    | "acknowledge-deep-scan-result"
    | "list-global-findings"
    | "list-repositories",
  fields: WorkbenchFields,
  fallback?: (args: string[]) => Promise<JsonObject>,
  stdin?: string | Buffer,
  signal?: AbortSignal,
): Promise<JsonObject> {
  const stateDirectory = bundledWorkbenchStateDirectory();
  if (stateDirectory !== undefined) {
    // Keep SQLite waits off the MCP event loop. Stdin preserves embedded NULs.
    const input = JSON.stringify(
      {
        stateDirectory,
        payload:
          command === "set-finding-remediation" &&
          fields.patchStdin &&
          stdin !== undefined
            ? { ...fields, patchBase64: Buffer.from(stdin).toString("base64") }
            : fields.userContextStdin
              ? { ...fields, userContext: stdin?.toString() }
              : fields,
      },
      (_key, value) =>
        typeof value === "string" ? value.toWellFormed() : value,
    );
    const result = await executeWorkbench([command], input, { signal });
    if (command === "rename-scan" || result.requiresCompatibility !== true)
      return result;
  }
  const args = workbenchArgs(command, fields);
  return fallback ? fallback(args) : runWorkbench(args, stdin, { signal });
}

interface WorkbenchOptions {
  signal?: AbortSignal;
}

export async function runWorkbench(
  args: string[],
  input?: string | Buffer,
  options: WorkbenchOptions = {},
): Promise<JsonObject> {
  const { stateDirectory, configuredState } = statePath(PLUGIN_ROOT);
  const payload = scanWritePayload(args);
  if (
    payload ||
    (args.length === 1 && args[0] === "finding-issues" && input !== undefined)
  ) {
    if (payload && args[0] !== "write-scan-draft")
      payload.content = Buffer.from(input ?? "").toString("base64");
    const result = await executeWorkbench(
      [args[0]!],
      JSON.stringify({
        stateDirectory,
        payload: payload ?? JSON.parse(input!.toString()),
      }),
      options,
    );
    if (result.requiresCompatibility !== true) return result;
    options.signal?.throwIfAborted();
  }
  return executeWorkbench(
    args,
    JSON.stringify({
      stateDirectory,
      configuredState,
      args: args.map((argument) => argument.toWellFormed()),
      input: input?.toString(),
    }),
    options,
    "workbench-cli",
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

function workbenchTimeout(args: string[], native: boolean): number {
  const contextHandoff =
    args[0] === "mark-handoff-delivered" &&
    (native || args.includes("--return-context"));
  const longRunningCommand = [
    "begin-deep-scan",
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
  ].includes(args[0] ?? "");
  return contextHandoff || longRunningCommand ? 300_000 : 30_000;
}

async function executeWorkbench(
  args: string[],
  input?: string | Buffer,
  options: WorkbenchOptions = {},
  command = args[0],
): Promise<JsonObject> {
  const timeout = workbenchTimeout(args, command !== "workbench-cli");
  const execution = execFileAsync(
    process.execPath,
    [
      "--disable-warning=ExperimentalWarning",
      join(PLUGIN_ROOT, "mcp", "helpers.mjs"),
      command!,
    ],
    {
      cwd: PLUGIN_ROOT,
      windowsHide: true,
      env: {
        ...process.env,
        CODEX_MCP_NODE_PATH:
          process.env.CODEX_MCP_NODE_PATH || process.execPath,
      },
      encoding: "utf8" as const,
      maxBuffer: Infinity,
      timeout,
      signal: options.signal,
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
        `Codex Security workbench ${args[0]} timed out after ${timeout / 1000} seconds: ${error.message}`,
        { cause: error },
      );
    }
    const message = workbenchExitMessage(error, args[0]);
    if (message) throw new Error(message, { cause: error });
    throw error;
  });
  const result = JSON.parse(stdout) as unknown;
  if (!isRecord(result)) {
    throw new Error("Codex Security workbench helper returned invalid JSON.");
  }
  return result;
}
