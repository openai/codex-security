import assert from "node:assert/strict";
import { hash, randomUUID } from "node:crypto";
import { mkdir, writeFile, readFile, lstat, rm } from "node:fs/promises";
import { join } from "node:path";
import { CodexSecurity } from "../../src/api.ts";
import { importScan } from "../../src/import-scan.ts";
import {
  resolvePluginPython,
  resolveScanPython,
  runWorkbench,
  setScanThread,
} from "../../src/runtime.ts";

const [root, pluginRoot] = process.argv.slice(2);
const home = join(root, "home");
const repository = join(root, "repository");
const sourcePath = join(pluginRoot, "examples/completed-scan/findings.json");
const environment = { ...process.env, CODEX_CLI_PATH: process.execPath };
const source = await readFile(sourcePath);
const importedDir = join(root, "imported");
const retained = join(importedDir, "artifacts/import/source.json");
const imported = await importScan(
  { format: "json", sourcePath, outputDir: importedDir },
  {
    environment,
    runWorkbench: async (options, args, input) => {
      if (args[0] === "prepare-scan-completion") {
        await writeFile(retained, "changed");
        await assert.rejects(
          runWorkbench(options, args, input),
          /retained import source has changed/,
        );
        await writeFile(retained, source);
      }
      return runWorkbench(options, args, input);
    },
  },
);
const { scan } = imported.manifest;
assert.equal(scan.status, "completed");
assert.equal(imported.findings.findings.length, 1);
assert.equal(
  scan.artifacts.find((row) => row.path === "artifacts/import/source.json")
    .sha256,
  hash("sha256", source),
);

await writeFile(
  join(repository, "python3"),
  '#!/bin/sh\nprintf bad > "$0.called"\n',
  { mode: 0o700 },
);
environment.PATH = repository + ":" + environment.PATH;
const options = { environment, protectedRoot: repository };
await assert.rejects(resolvePluginPython(options), /no usable interpreter/);
await assert.rejects(
  resolveScanPython({ ...options, configuredPath: "python3" }, pluginRoot),
);
await assert.rejects(
  resolveScanPython(
    { ...options, environment: { ...environment, PYTHON: "python3" } },
    pluginRoot,
  ),
);
await assert.rejects(
  resolveScanPython(options, repository),
  /no usable interpreter/,
);
const python = await resolveScanPython(options, pluginRoot);
await assert.rejects(
  runWorkbench({ python, pluginRoot, environment }, ["unsupported"]),
  /requires a trusted Python/,
);

const metadata = JSON.parse(
  await readFile(join(pluginRoot, ".codex-plugin/plugin.json"), "utf8"),
);
async function* fakeTurn(dir, threadId) {
  yield { type: "thread.started", thread_id: threadId };
  yield { type: "turn.started" };
  await writeFile(join(dir, "findings.json"), JSON.stringify({ findings: [] }));
  await writeFile(
    join(dir, "scan-manifest.json"),
    JSON.stringify({
      scan: {
        target: { kind: "directory_snapshot" },
        reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
      },
    }),
  );
  yield {
    type: "item.completed",
    item: { id: "1", type: "agent_message", text: "Scan complete." },
  };
  yield {
    type: "turn.completed",
    usage: { input_tokens: 10, cached_input_tokens: 0, output_tokens: 1 },
  };
}
const savedThreadId = randomUUID();
async function runScan(outputDir, options = {}, config = {}) {
  const { resumeScanId } = options;
  let launched = false;
  const client = new CodexSecurity(
    config,
    {
      environment,
      prepareRuntime: async () => ({
        credentialsAvailable: true,
        environment,
        codexHome: home,
        deepScanConfigPath: join(home, "deep-scan-config.toml"),
        plugin: {
          ...metadata,
          pluginRoot,
          installedRoot: pluginRoot,
          marketplaceRoot: pluginRoot,
          marketplaceName: "codex-security-sdk",
        },
      }),
      probeCodexSandbox: async () => {},
      createOperationTelemetry: () => null,
      createCodex: ({ env }) => {
        assert.equal(env.PYTHON, python);
        assert.equal(env.CODEX_SECURITY_PYTHON_COMMAND, python);
        const open = (id) => {
          launched = true;
          return {
            id,
            runStreamed: async () => ({
              events: fakeTurn(outputDir, id ?? "test"),
            }),
          };
        };
        return {
          startThread: () => {
            assert.equal(resumeScanId, undefined);
            return open(null);
          },
          resumeThread: (id) => {
            assert.equal(id, savedThreadId);
            assert.equal(env.CODEX_SECURITY_SCAN_ID, resumeScanId);
            return open(id);
          },
        };
      },
    },
    { surface: "sdk" },
  );
  try {
    const result = await client.run(repository, {
      mode: "standard",
      outputDir,
      ...options,
    });
    assert.ok(launched);
    assert.equal(result.manifest.scan.status, "completed");
    return result.manifest.scan.id;
  } finally {
    await client.close();
  }
}

const fresh = join(root, "scan");
const freshId = await runScan(fresh);
let archived;
assert.notEqual(
  await runScan(fresh, {
    archiveExisting: true,
    onOutputArchived: (path) => {
      archived = path;
    },
  }),
  freshId,
);
assert.equal(
  JSON.parse(await readFile(join(archived, "scan-manifest.json"))).scan.id,
  freshId,
);

// Simulate interruption after registration and the first session event.
const scanId = randomUUID();
const outputDir = join(root, "interrupted");
await mkdir(outputDir, { mode: 0o700 });
const workbench = { python, pluginRoot, environment };
await runWorkbench(
  workbench,
  [
    "register-cli-scan",
    "--repository",
    repository,
    "--scan-dir",
    outputDir,
    "--registration-json-stdin",
  ],
  JSON.stringify({
    scanId,
    recipe: {
      repository,
      config: {},
      target: { kind: "repository", paths: [] },
      mode: "standard",
    },
  }),
);
await setScanThread(runWorkbench, workbench, {
  scanId,
  threadId: savedThreadId,
});
const resume = { resumeScanId: scanId };
await assert.rejects(
  runScan(outputDir, resume),
  /original Codex session .* is unavailable/,
);
const sessions = join(home, "sessions");
await mkdir(sessions, { recursive: true });
await writeFile(
  join(sessions, "rollout-" + savedThreadId + ".jsonl"),
  JSON.stringify({
    type: "session_meta",
    payload: { id: savedThreadId, cwd: outputDir },
  }) + "\n",
);
await assert.rejects(
  runScan(outputDir, resume, { pythonPath: join(repository, "python3") }),
  /configured plugin Python interpreter is unavailable or unusable/,
);
await assert.rejects(
  runScan(outputDir, { ...resume, mode: "deep" }),
  /mismatched scan resume context/,
);
const changed = join(repository, "changed");
await writeFile(changed, "after interruption");
await assert.rejects(
  runScan(outputDir, resume),
  /original checkout revision or contents changed/,
);
await rm(changed);
assert.equal(await runScan(outputDir, resume), scanId);
await assert.rejects(lstat(join(repository, "python3.called")), {
  code: "ENOENT",
});
