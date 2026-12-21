import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join, toNamespacedPath } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "bun:test";
import type { JsonObject } from "../../src/config.js";
import { sendFeedback } from "../../src/feedback.js";
import {
  codexSecurityCredentialHome,
  type StartCodex,
} from "../../src/runtime.js";
import type { readSavedScanLogs } from "../../src/scan-logs.js";
import { readJson } from "./json.js";

const fixture = fileURLToPath(
  new URL("../fixtures/feedback.mjs", import.meta.url),
);
interface Transcript {
  requests: { method: string; params: JsonObject }[];
  attachments: {
    path: string;
    mode: number;
    logs: Awaited<ReturnType<typeof readSavedScanLogs>>;
  }[];
}

/** Exercise the real uploader with a local stdio app server. */
export function feedbackServer(root: string) {
  const path = join(root, "requests.json");
  const hostCredentials = {
    CODEX_SECURITY_EMBEDDINGS_API_KEY: "synthetic-embedding-key",
    Codex_Security_Embeddings_Api_Key: "mixed-case-key",
    TENZAI_SERVICE_ACCOUNT_TOKEN: "synthetic-tenzai-token",
    Tenzai_Service_Account_Token: "mixed-case-token",
  };
  const environment = {
    CODEX_HOME: join(root, "ambient"),
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
    CODEX_CLI_PATH: process.execPath,
    OPENAI_API_KEY: "synthetic-api-key",
    ...hostCredentials,
    FEEDBACK_REQUEST_FILE: path,
    FEEDBACK_STDERR: "",
    FEEDBACK_REPLY: JSON.stringify({
      id: 2,
      result: { threadId: "feedback-1" },
    }),
  };
  const home = codexSecurityCredentialHome(environment);
  let child: ChildProcessWithoutNullStreams;
  const start: StartCodex = (command, args, options) => {
    expect(command).toBe(toNamespacedPath(process.execPath));
    expect(args).toEqual(["app-server", "--stdio"]);
    expect(options.env?.["CODEX_HOME"]).toBe(home);
    expect(options.env?.["OPENAI_API_KEY"]).toBe("synthetic-api-key");
    for (const name of Object.keys(hostCredentials)) {
      expect(options.env?.[name]).toBeUndefined();
    }
    expect(environment).toMatchObject(hostCredentials);
    child = spawn(command, [fixture], options);
    return child;
  };
  const send = (options: Parameters<typeof sendFeedback>[0]) =>
    sendFeedback(options, start);
  async function receipt() {
    expect(child.exitCode !== null || child.signalCode !== null).toBe(true);
    const { requests, attachments } = await readJson<Transcript>(path);
    expect(requests.map(({ method }) => method)).toEqual([
      "initialize",
      "initialized",
      "feedback/upload",
    ]);
    for (const { path, mode } of attachments) {
      if (process.platform !== "win32") expect(mode).toBe(0o600);
      expect(existsSync(dirname(path))).toBe(false);
    }
    return {
      params: requests[2]!.params,
      logs: attachments.map((file) => file.logs),
    };
  }
  return { environment, home, start, send, receipt };
}
