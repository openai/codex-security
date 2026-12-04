import type { ChildProcessWithoutNullStreams } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";

export const nativeTestTimeoutMs = Number(
  process.env["CODEX_SECURITY_TEST_TIMEOUT_MS"] ?? 30_000,
);

export async function requestNativeResult(
  child: ChildProcessWithoutNullStreams,
  clientName: string,
  method: string,
  params: unknown,
  shutdown: "graceful" | "terminate",
) {
  const closed = once(child, "close");
  const lines = createInterface({ input: child.stdout });
  void closed.catch(() => lines.close());
  let stderr = "";
  child.stdin.on("error", (error) => (stderr += String(error)));
  child.stderr.on("data", (chunk) => (stderr += chunk));
  // Sequential provider checks share the test budget. Their deadline includes graceful exit.
  const probeTimeoutMs = shutdown === "graceful" ? nativeTestTimeoutMs / 2 : 0;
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
        clientInfo: { name: clientName, version: "1" },
        capabilities: { experimentalApi: true },
      },
    });
    for await (const line of lines) {
      const response = JSON.parse(line);
      if (response.method !== undefined) continue;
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
    if (shutdown === "terminate") child.kill();
    // Bun on Windows can keep these pipes open after the app-server process exits.
    child.stdout.destroy();
    child.stderr.destroy();
    using _kill =
      shutdown === "terminate"
        ? setTimeout(() => child.kill("SIGKILL"), 5_000)
        : undefined;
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
