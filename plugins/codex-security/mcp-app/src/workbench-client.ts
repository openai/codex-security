import type { PayloadCommand } from "./workbench/cli-options.js";
import { existsSync } from "node:fs";
import { execFile } from "node:child_process";
import { isBuiltin } from "node:module";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import type { JsonObject } from "./types.js";
import { isRecord } from "./record.js";
import { resolvedPathText } from "./helpers/helper-files.js";
import { workbenchArgs, type WorkbenchFields } from "./workbench-arguments.js";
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
  command: PayloadCommand,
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
    const result = await executeWorkbench(command, input, signal);
    if (command === "rename-scan" || result.requiresCompatibility !== true)
      return result;
  }
  const args = workbenchArgs(command, fields);
  return fallback ? fallback(args) : runWorkbench(args, stdin, { signal });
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
      env: {
        ...process.env,
        CODEX_MCP_NODE_PATH:
          process.env.CODEX_MCP_NODE_PATH || process.execPath,
      },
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
  return result;
}
