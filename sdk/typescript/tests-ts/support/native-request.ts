import { spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import {
  executablePathForSpawn,
  resolveCodexCommand,
} from "../../src/runtime.js";

export const nativeTestTimeoutMs = Number(
  process.env["CODEX_SECURITY_TEST_TIMEOUT_MS"] ?? 30_000,
);

export function spawnNativeAppServer(
  environment: NodeJS.ProcessEnv,
  cwd: string,
  args: string[] = [],
) {
  return spawn(
    executablePathForSpawn(resolveCodexCommand({}).command),
    [...args, "app-server", "--stdio"],
    {
      cwd,
      // Keep the background marketplace fetch from holding the temporary Codex home open.
      env: {
        PATH: process.env["PATH"],
        ...environment,
        GIT_ALLOW_PROTOCOL: "file",
      },
      windowsHide: true,
    },
  );
}

export async function nativeRequest(
  environment: NodeJS.ProcessEnv,
  cwd: string,
  args: string[],
  method: string,
  params: unknown,
) {
  const child = spawnNativeAppServer(environment, cwd, args);
  const closed = once(child, "close");
  const lines = createInterface({ input: child.stdout });
  let stderr = "";
  child.stderr.on("data", (chunk) => (stderr += chunk));
  // Keep the child deadline inside the CI runner's per-test budget.
  const probeTimeoutMs = nativeTestTimeoutMs / 2;
  let timedOut = false;
  let reply;
  using _timer =
    probeTimeoutMs === 0
      ? undefined
      : setTimeout(() => {
          timedOut = true;
          // A descendant may retain stdout, so EOF cannot be the signal to stop reading.
          lines.close();
          child.kill("SIGKILL");
        }, probeTimeoutMs);
  const send = (message: unknown) =>
    child.stdin.write(JSON.stringify(message) + "\n");
  try {
    send({
      id: 1,
      method: "initialize",
      params: {
        clientInfo: { name: "sdk_test", version: "1" },
        capabilities: { experimentalApi: true },
      },
    });
    for await (const line of lines) {
      const response = JSON.parse(line);
      if (response.error) throw new Error(JSON.stringify(response.error));
      if (response.id === 1) {
        send({ method: "initialized", params: {} });
        send({ id: 2, method, params });
      }
      if (response.id === 2) {
        reply = response;
        break;
      }
    }
  } finally {
    lines.close();
    // EOF lets the app-server shut down its workers before fixture cleanup.
    child.stdin.end();
    // Bun on Windows can keep these pipes open after the app-server process exits.
    child.stdout.destroy();
    child.stderr.destroy();
    await closed;
  }
  if (timedOut) {
    const phase = reply ? "shutdown" : "response";
    throw new Error(
      `Native ${method} probe timed out after ${probeTimeoutMs}ms waiting for ${phase}: ${stderr}`,
    );
  }
  if (!reply)
    throw new Error(`Native ${method} probe closed before replying: ${stderr}`);
  return reply.result;
}
