import { mkdir, realpath, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { stringify } from "yaml";
import {
  DiffTarget,
  loadProjectConfig,
  resolveProjectConfig,
  type ProjectConfigInput,
} from "../src/index.js";
import { TestClient } from "./support/api-client.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { rejecting } from "./support/errors.js";

const { cleanup, temporaryDirectory } = createApiTestFixtures();
afterEach(cleanup);

test("a typed project and its file resolve to the same usable SDK settings", async () => {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  const directory = join(root, "settings");
  const output = join(root, "output");
  const knowledge = join(directory, "context.md");
  const prompt = join(directory, "scan.md");
  await mkdir(join(repository, "src"), { recursive: true });
  await mkdir(directory);
  await writeFile(knowledge, "Synthetic context.");
  await writeFile(prompt, "Synthetic instructions.");
  const input = {
    auth: "api-key",
    scan: {
      mode: "deep",
      max_time_minutes: 90,
      scope: { paths: ["src"] },
      knowledge_base: ["context.md"],
      instructions_file: "scan.md",
      deep: {
        workers: 2,
        subagents_per_worker: 0,
        stop_after_no_new: 3,
        stop_after_consecutive_errors: 2,
        max_discovery_runs: 6,
      },
    },
    output: { directory: "../output" },
    limits: { max_cost_usd_per_scan: 5 },
    policy: { fail_on_severity: "high" },
    codex: {
      profile: "review",
      profiles: {
        review: { model: "gpt-5.6-terra", model_reasoning_effort: "high" },
      },
    },
  } satisfies ProjectConfigInput;
  const original = structuredClone(input);
  const file = join(directory, "scan.yaml");
  await writeFile(file, stringify(input));
  const typed = resolveProjectConfig(input, directory);
  const loaded = await loadProjectConfig("settings/scan.yaml", root);
  expect(input).toEqual(original);
  expect(loaded.projectConfig?.path).toBe(file);
  expect(loaded.config).toEqual({
    ...typed.config,
    executableSourcePaths: [...new Set([file, await realpath(file)])],
  });
  expect(typed.options).toEqual(loaded.options);
  expect(loaded.options).toMatchObject({
    auth: "api-key",
    target: ["src"],
    scanPromptFile: prompt,
    failureSeverity: "high",
  });
  const state = join(root, "state");
  await using client = new TestClient(loaded.config, {
    environment: {
      CODEX_HOME: join(root, "ambient"),
      CODEX_SECURITY_STATE_DIR: state,
      OPENAI_API_KEY: "synthetic-test-key",
    },
    prepareRuntime: rejecting("Preflight must not initialize a runtime"),
  });
  expect(await client.preflight(repository, loaded.options)).toMatchObject({
    model: "gpt-5.6-terra",
    reasoningEffort: "high",
    mode: "deep",
    maxTimeMinutes: 90,
    workers: 2,
    subagents: 0,
    stopAfterNoNew: 3,
    stopAfterConsecutiveErrors: 2,
    maxDiscoveryRuns: 6,
    knowledgeBasePaths: [knowledge],
    outputDir: output,
    maxCostUsd: 5,
  });
  await expect(stat(state)).rejects.toMatchObject({ code: "ENOENT" });
  await expect(stat(output)).rejects.toMatchObject({ code: "ENOENT" });
});

test("typed configuration keeps repository-relative scopes and does not discover files", async () => {
  const directory = await temporaryDirectory();
  await writeFile(join(directory, "codex-security.yaml"), "scan: [");
  const resolved = resolveProjectConfig(
    { scan: { deep: { workers: 8 } } },
    directory,
  );
  expect(resolved).toMatchObject({
    config: { codexOverrides: {} },
    options: {
      auth: "auto",
      mode: "standard",
      target: "repository",
      knowledgeBasePaths: [],
    },
  });
  expect(resolved.projectConfig).toBeUndefined();
  expect(resolved.options.workers).toBeUndefined();
  for (const [scope, target] of [
    [{ diff: { base: "HEAD~1" } }, DiffTarget.refs({ base: "HEAD~1" })],
    [{ working_tree: {} }, DiffTarget.workingTree({})],
  ] as const) {
    expect(
      resolveProjectConfig(
        { scan: { scope: structuredClone(scope) } } as ProjectConfigInput,
        directory,
      ).options.target,
    ).toEqual(target);
  }
});

test("public object and file loaders diagnose invalid project options", async () => {
  const directory = await temporaryDirectory();
  expect(() =>
    resolveProjectConfig({ scan: { deep: { workers: 0 } } }, directory),
  ).toThrow("/scan/deep/workers: must be > 0");
  const input = JSON.parse('{"scan":{"deep":{"workres":2}}}');
  const file = join(directory, "scan.json");
  await writeFile(file, JSON.stringify(input));
  expect(() => resolveProjectConfig(input, directory)).toThrow(
    "Unknown key workres",
  );
  await expect(loadProjectConfig(file)).rejects.toThrow("Unknown key workres");
});
