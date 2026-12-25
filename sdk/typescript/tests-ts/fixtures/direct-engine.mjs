import { readFileSync, writeFileSync } from "node:fs";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { createInterface } from "node:readline";

export function profileConfigOverrides({ model }) {
  return model ? ["selected_model=" + JSON.stringify(model)] : [];
}

let initializing = false;
export async function prepareCliDeepScanSession({
  env,
  commandArgs,
  configOverrides,
  cwd,
  prompt,
}) {
  // Two scans in the same Codex home must serialize SQLite cold starts.
  if (initializing) throw new Error("Concurrent native SQLite initialization");
  initializing = true;
  try {
    await writeFile(join(env.CODEX_HOME, "initialized"), "");
    if (env.ENGINE_MODE === "missing-profile")
      return { threadId: "engine-session", model: "synthetic-model" };
    return {
      threadId: env.ENGINE_THREAD_ID ?? "engine-session",
      model: "synthetic-model",
      reasoningEffort: "high",
      permissionProfile: { commandArgs, configOverrides, cwd, prompt },
    };
  } finally {
    initializing = false;
  }
}

async function run() {
  const env = process.env;
  const mode = env.ENGINE_MODE;
  if (mode === "startup-failure") {
    process.stderr.write("engine startup failure");
    process.exitCode = 23;
    return;
  }

  const lines = createInterface({ input: process.stdin });
  const request = JSON.parse(
    (await lines[Symbol.asyncIterator]().next()).value,
  );
  const directory = env.CODEX_SECURITY_SCAN_DIR;
  const plugin = env.CODEX_SECURITY_PLUGIN_ROOT;
  writeFileSync(
    join(directory, "received.json"),
    JSON.stringify({
      request,
      ipc: !!process.send,
      command: process.argv.slice(2),
      node: process.execPath,
      bun: process.versions.bun,
      key: env.CODEX_API_KEY,
      profile: env.AWS_PROFILE,
      snapshot: env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH,
      skill:
        plugin &&
        readFileSync(join(plugin, "skills/security-scan/SKILL.md"), "utf8"),
    }),
  );

  if (request.diagnosticsVersion === 1 && !env.ENGINE_OLD) {
    process.send({ event: 1 });
    process.send({
      event: "worker",
      scanId: request.scanId,
      attempt: 2,
      retry: true,
      resumed: false,
      "bad-key": 9,
      nested: { private: 1 },
    });
  }
  if (mode === "wait") {
    const timeout = setTimeout(() => process.exit(91), 15_000);
    lines.once("close", () => {
      clearTimeout(timeout);
      writeFileSync(join(directory, "stopped"), "stopped");
    });
    return;
  }

  lines.close();
  process.stdin.destroy();
  if (mode === "failure" || mode === "silent-failure") {
    if (mode === "failure") process.stderr.write("first detail\nlast detail");
    process.exitCode = 7;
    return;
  }
  if (env.ENGINE_OUTPUT !== undefined)
    return process.stdout.write(env.ENGINE_OUTPUT);
  if (mode === "null-result") return console.log("null");
  const root = mode === "wrong-path" ? join(directory, "other") : directory;
  console.log(
    JSON.stringify({
      scanId: mode === "wrong-id" ? "elsewhere" : request.scanId,
      manifestPath: join(root, "scan-manifest.json"),
    }),
  );
}

if (process.argv[2] === "--deep-scan-engine") await run();
