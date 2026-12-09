import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdir, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { parse as parseToml } from "smol-toml";
import { createWorkbenchRunner } from "./deep_scan_coverage_fixture.ts";
import {
  assertWorkerPermissionProfile,
  fakeCodexFixture,
} from "./deep_scan_executor_fixture.ts";
import { importModule } from "./import-module.ts";
import { trustedParentSandbox as parentSandbox } from "./support/fake-codex-fixture.ts";
import { restoreEnv } from "./support/fake-codex-source.ts";
import { readJson, writeJson } from "./support/json.ts";
import { fixturePython } from "./support/python.ts";

// Let the runner retry after a missing result. Capture both actual SDK turns
// beside their result in the directory chosen by the engine.
const child = `#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
const args = process.argv.slice(2);
if (args.includes('app-server')) {
  await import('./fake-codex.mjs');
} else {
  const stdin = (await process.stdin.toArray()).join('');
  const root = args[args.indexOf('--cd') + 1];
  const resume = args.indexOf('resume');
  const turn = resume === -1 ? "fresh" : "resumed";
  const settings = readFileSync(process.env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH, 'utf8');
  const scanId = resume < 0 ? JSON.parse(stdin.match(/\x60\x60\x60json\\n([\\s\\S]*?)\\n\x60\x60\x60/)[1]).scanId : args[resume + 1];
  writeFileSync(path.join(root, "..", turn + '.json'), JSON.stringify({stdin, args, settings, scanId}));
  console.log(JSON.stringify({type: 'thread.started', thread_id: scanId}));
  if (resume !== -1) writeFileSync(path.join(root, 'result.json'), JSON.stringify({
    scanId, findings: [], reviewState: {surfaces: [], explicitExclusions: [], deferred: []}
  }));
  console.log(JSON.stringify({type: 'turn.completed', usage: {input_tokens: 1, cached_input_tokens: 0, output_tokens: 1}}));
}
`;

export async function testDeepScanContextSnapshots() {
  const {
    WorkbenchDeepScanStore,
    DeepScanCoordinatorRegistry,
    startDeepScanEngine,
  } = await importModule({
    stdin: {
      contents: `export { WorkbenchDeepScanStore } from "./store.ts";
        export { DeepScanCoordinatorRegistry } from "./registry.ts";
        export { startDeepScanEngine } from "./engine.ts";`,
      resolveDir: path.resolve(import.meta.dirname, "../src/deep-scan"),
    },
  });
  const previousPath = process.env.CODEX_CLI_PATH;
  const previousConfig = process.env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH;
  const { root } = await fakeCodexFixture(null);
  const executable = path.join(root, "context-worker.mjs");
  const config = path.join(root, "config.toml");
  const projectConfigPath = path.join(root, "selected.json");
  const scanRoot = path.join(root, "scans");
  const existing = path.join(root, "registered");
  const repo = path.join(root, "repo");
  const targetPath = path.join(root, "target");
  for (const directory of [repo, targetPath]) {
    await mkdir(directory);
    await writeFile(path.join(directory, "fixture.py"), "value = 1\n");
  }
  await writeFile(executable, child, { mode: 0o755 });
  await writeFile(
    config,
    "[deep_scan]\nworkers=1\nmax_discovery_runs=1\nmax_time_hours=0.25\nsubagents=0\n",
  );
  await writeJson(projectConfigPath, {
    scan: { max_time_minutes: 16.5, deep: { subagents_per_worker: 1 } },
  });
  process.env.CODEX_CLI_PATH = executable;
  process.env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH = config;
  try {
    const runWorkbench = createWorkbenchRunner(root, false);
    const markdown = "# Registered policy\n";
    const rubric = {
      markdown,
      revision: 17,
      sha256: createHash("sha256").update(markdown).digest("hex"),
    };
    const owner = "owner";
    const original = "Inspect authentication only.";
    const later = "Updated instructions for later phases.";
    const update = (id: string, context: string) =>
      runWorkbench([
        "update-scan-context",
        "--scan-id",
        id,
        "--thread-id",
        owner,
        "--user-context",
        context,
      ]);
    await mkdir(existing, { mode: 0o700 });
    const { scanId } = await runWorkbench(
      [
        "register-cli-scan",
        "--repository",
        repo,
        "--scan-dir",
        existing,
        "--registration-json-stdin",
      ],
      JSON.stringify({
        recipe: {
          repository: repo,
          mode: "deep",
          target: { kind: "repository", paths: [] },
          config: {},
          chaining: false,
          severityRubric: rubric,
        },
        userContext: "Registration context.",
      }),
    );
    await runWorkbench([
      "set-scan-thread",
      "--scan-id",
      scanId,
      "--thread-id",
      owner,
    ]);
    await update(scanId, original);
    const init = new WorkbenchDeepScanStore(runWorkbench);
    const scans = [
      await init.begin({ scanId, threadId: owner, scanRoot }),
      await init.begin({
        confirmedConcurrentScanIds: [scanId],
        targetPath,
        projectConfigPath,
        threadId: owner,
        scanRoot,
      }),
    ];
    await writeFile(config, "[deep_scan]\nmax_time_hours=23\nsubagents=3\n");
    await rm(projectConfigPath);
    const registry = new DeepScanCoordinatorRegistry();
    const start = registry.start.bind(registry);
    registry.start = (options: object) =>
      start({ ...options, retryDelaysMs: [0] });
    const checks = await Promise.allSettled(
      scans.map(async (initial, index) => {
        const { scanId, createdAt, workerUsageDirectory } = initial;
        const pluginRoot = path.resolve(
          import.meta.dirname,
          index === 0 ? "../../../../sdk/typescript/_bundled_plugin" : "../..",
        );
        await update(scanId, later);
        const store = new WorkbenchDeepScanStore(runWorkbench);
        const run = await store.begin({ scanId, threadId: owner, scanRoot });
        assert.ok(createdAt);
        assert.equal(run.createdAt, createdAt);
        const { coordinator } = await startDeepScanEngine({
          run,
          store,
          registry,
          runWorkbench,
          pluginRoot,
          pythonCommand: fixturePython,
          parentSandbox,
          threadId: owner,
        });
        const result = await coordinator.settled();
        assert.equal(result.status, "succeeded", result.error);
        const persisted = await store.get(scanId, owner);
        const output = path.dirname(
          persisted.persistedWorkers.find(
            (w: { kind: string }) => w.kind === "discovery",
          ).artifactDir,
        );
        const fresh = await readJson(output, "fresh.json");
        const resumed = await readJson(output, "resumed.json");
        const context = JSON.parse(
          fresh.stdin.match(/```json\n([\s\S]*?)\n```/)[1],
        );
        assert.equal(context.pluginRoot, pluginRoot);
        assert.equal(context.userContext, index === 0 ? original : null);
        assert.deepEqual(
          context.severityRubric,
          index === 0 ? rubric : undefined,
        );
        assert.equal(
          resumed.stdin.includes(JSON.stringify({ severityRubric: rubric })),
          index === 0,
        );
        for (const { args, stdin, settings, scanId: workerId } of [
          fresh,
          resumed,
        ]) {
          assert.equal(workerId, scanId);
          assert.ok(
            stdin.includes(JSON.stringify(path.join(pluginRoot, "skills"))),
          );
          assert.doesNotMatch(stdin, /--no-chaining|chain-findings\.md/iu);
          assert.ok(!stdin.includes(later));
          const deep_scan = parseToml(settings).deep_scan as Record<
            string,
            unknown
          >;
          assert.equal(
            deep_scan.max_time_hours,
            index === 0 ? 0.25 : 16.5 / 60,
          );
          assert.equal(deep_scan.subagents, index);
          assert.ok(workerUsageDirectory);
          assertWorkerPermissionProfile(args, {
            extends: ":read-only",
            filesystem: {
              ":root": "read",
              [workerUsageDirectory]: { ".": "deny" },
            },
            network: { enabled: false },
          });
        }
        assert.equal(
          (await runWorkbench(["get-scan", "--scan-id", scanId])).scan
            .userContext,
          later,
        );
      }),
    );
    for (const check of checks)
      if (check.status === "rejected") throw check.reason;
  } finally {
    restoreEnv("CODEX_CLI_PATH", previousPath);
    restoreEnv("CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH", previousConfig);
  }
}
