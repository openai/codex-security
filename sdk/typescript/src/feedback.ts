import { spawn } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { finished } from "node:stream/promises";
import { configuredCodexHome, readCodexHomeConfig } from "./auth.js";
import { definedEnvironment } from "./codex-sdk-environment.js";
import { isConfigTable } from "./config.js";
import { CodexSecurityError } from "./errors.js";
import {
  codexSecurityCredentialHome,
  executablePathForSpawn,
  openCodexStdio,
  resolveCodexCommand,
  type StartCodex,
} from "./runtime.js";
import { readSavedScanLogs, type ScanLogSource } from "./scan-logs.js";
import {
  BUNDLED_PLUGIN_VERSION,
  CODEX_EXECUTABLE_VERSION,
  CODEX_SDK_VERSION,
  VERSION,
} from "./version.js";

interface FeedbackOptions {
  reason: string;
  includeLogs: boolean;
  scan?: ScanLogSource;
  environment: NodeJS.ProcessEnv;
  workingDirectory: string;
  signal?: AbortSignal;
}

export async function sendFeedback(
  options: FeedbackOptions,
  startCodex: StartCodex = spawn,
) {
  const { scan, environment, includeLogs } = options;
  options.signal?.throwIfAborted();
  const codexHome = codexSecurityCredentialHome(environment);
  const config = await readCodexHomeConfig(environment);
  const feedback = config["feedback"];
  if (feedback !== undefined && !isConfigTable(feedback))
    throw new CodexSecurityError(
      "Codex feedback must be a table. Use feedback.enabled = false to disable feedback.",
    );
  const enabled = feedback?.["enabled"];
  if (enabled !== undefined && typeof enabled !== "boolean")
    throw new CodexSecurityError("Codex feedback.enabled must be a boolean.");
  if (enabled === false) {
    throw new CodexSecurityError(
      "Sending feedback is disabled by configuration.",
    );
  }

  let directory: string | undefined;
  try {
    let threadId = scan?.continuationThreadId;
    const extraLogFiles: string[] = [];
    if (includeLogs && scan !== undefined) {
      // Codex would also collect the entire thread and its descendants.
      if (
        scan.progress?.status === "running" ||
        scan.logCompletedAt != null ||
        !scan.executionThreadIds?.includes(threadId ?? "")
      )
        threadId = undefined;
      try {
        const logs = await readSavedScanLogs(
          scan,
          [codexHome, configuredCodexHome(environment)],
          { allowMissingRoot: true },
        );
        if (logs.sessions.length > 0) {
          directory = await mkdtemp(join(tmpdir(), "codex-security-feedback-"));
          const path = join(directory, "scan-logs.json");
          await writeFile(path, JSON.stringify(logs), { mode: 0o600 });
          extraLogFiles.push(path);
        }
      } catch {
        options.signal?.throwIfAborted();
        console.warn(
          "Codex Security could not attach saved scan logs; sending feedback with available Codex logs.",
        );
      }
    }

    options.signal?.throwIfAborted();
    const command = resolveCodexCommand(environment);
    const child = startCodex(
      executablePathForSpawn(command.command),
      ["app-server", "--stdio"],
      {
        cwd: options.workingDirectory,
        env: definedEnvironment({ ...environment, CODEX_HOME: codexHome }),
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
        signal: options.signal,
      },
    );
    const { lines, send, close, errors } = openCodexStdio(
      child,
      options.signal,
    );
    let pendingId = 1;
    let uploaded = false;
    try {
      send({
        id: 1,
        method: "initialize",
        params: { clientInfo: { name: "codex-security", version: VERSION } },
      });
      for await (const line of lines) {
        options.signal?.throwIfAborted();
        const message = JSON.parse(line) as {
          id?: number;
          method?: string;
          error?: { message: string };
          result?: { threadId?: unknown };
        };
        if (message.method !== undefined || message.id !== pendingId) continue;
        if (message.error) throw new CodexSecurityError(message.error.message);
        if (message.id === 1) {
          pendingId = 2;
          send({ method: "initialized" });
          send({
            id: 2,
            method: "feedback/upload",
            params: {
              classification: "bug",
              reason: options.reason,
              threadId,
              includeLogs,
              extraLogFiles,
              tags: {
                codex_security_version: VERSION,
                codex_security_plugin_version: BUNDLED_PLUGIN_VERSION,
                codex_security_codex_version: CODEX_EXECUTABLE_VERSION,
                codex_security_sdk_version: CODEX_SDK_VERSION,
                ...(scan === undefined
                  ? {}
                  : { codex_security_scan_id: scan.scanId }),
              },
            },
          });
        } else {
          const feedbackId = message.result?.threadId;
          if (typeof feedbackId !== "string" || !feedbackId.trim())
            throw new CodexSecurityError("Codex did not return a feedback ID.");
          uploaded = true;
          return {
            feedbackId,
            scanId: scan?.scanId ?? null,
            includedLogs: includeLogs,
          };
        }
      }
      // On premature stdout EOF, the server can still be writing its
      // diagnostic. Bound the wait in case a descendant holds stderr open.
      if (!errors.process && !errors.input && !options.signal?.aborted) {
        const timeout = AbortSignal.timeout(500);
        await finished(child.stderr, {
          cleanup: true,
          signal: options.signal
            ? AbortSignal.any([options.signal, timeout])
            : timeout,
        }).catch(() => {});
      }
    } finally {
      await close();
      // Cancellation during shutdown wins over errors, but cannot undo an upload.
      if (!uploaded) options.signal?.throwIfAborted();
    }
    if (errors.process) throw errors.process;
    if (errors.input && !errors.stderr) throw errors.input;
    throw new CodexSecurityError(
      errors.stderr || "Codex exited before feedback was uploaded.",
      errors.input ? { cause: errors.input } : undefined,
    );
  } finally {
    if (directory !== undefined)
      await rm(directory, { recursive: true, force: true });
  }
}
