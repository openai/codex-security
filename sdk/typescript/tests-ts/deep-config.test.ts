import { mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { parse as parseToml } from "smol-toml";
import {
  deepScanOptions,
  resolveDeepScanConfig,
  writeDeepScanConfig,
} from "../src/deep-config.js";
import { DEFAULT_DEEP_SCAN_SETTINGS } from "../src/deep-scan-defaults.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const workerRuntime = { config: { model: "synthetic" } };
const temporaryDirectory = useTestDirectory(afterEach, "deep-config-");
async function fixture(contents?: string) {
  const root = await temporaryDirectory();
  const ambient = join(root, "ambient");
  await mkdir(join(ambient, "codex-security"), { recursive: true });
  const source = join(ambient, "codex-security", "config.toml");
  if (contents !== undefined) await writeFile(source, contents);
  return { root, source };
}

test("minute settings keep Standard advisory and preserve Deep limits and aliases", () => {
  expect(deepScanOptions({ mode: "deep", maxTimeMinutes: 5760 })).toEqual({
    maxTimeHours: 96,
  });
  expect(
    deepScanOptions({ mode: "deep", maxTimeMinutes: 7.2, maxTimeHours: 0.12 }),
  ).toMatchObject({ maxTimeHours: expect.closeTo(0.12) });
  expect(() =>
    deepScanOptions({ mode: "deep", maxTimeMinutes: 90, maxTimeHours: 2 }),
  ).toThrow("Conflicting");
  expect(() => deepScanOptions({ mode: "deep", maxTimeMinutes: 5761 })).toThrow(
    "5760 minutes",
  );
  expect(() => deepScanOptions({ maxTimeHours: 1 })).toThrow(
    "Deep scan settings require deep mode",
  );
});

test("validates positive finite minutes before deciding whether to use Deep mode", () => {
  for (const maxTimeMinutes of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
    expect(() => deepScanOptions({ maxTimeMinutes })).toThrow(
      "finite positive number",
    );
  }
  expect(() =>
    deepScanOptions({ mode: "deep", maxTimeMinutes: Number.MIN_VALUE }),
  ).toThrow("maxTimeHours must be a positive number");
  expect(() => deepScanOptions({ mode: "deep", maxTimeMinutes: 0 })).toThrow(
    "finite positive number",
  );
});

test("Standard minutes accept fractions and large representable deadlines", () => {
  for (const maxTimeMinutes of [Number.MIN_VALUE, 0.5, 1e11]) {
    expect(deepScanOptions({ maxTimeMinutes })).toEqual({});
  }
});

test.each([
  ["missing file", {}],
  ["missing directory", {}],
  ["partial overrides", { workers: 8 }],
  ["complete settings", DEFAULT_DEEP_SCAN_SETTINGS],
] as const)(
  "rejects a worker snapshot linked to ambient config (%s)",
  async (state, options) => {
    const { root, source } = await fixture();
    if (state === "missing directory")
      await rm(dirname(source), { recursive: true });
    const existing = !state.startsWith("missing");
    if (existing) await writeFile(source, "[deep_scan]\nworkers = 7\n");
    const resolved = await resolveDeepScanConfig(options, source);
    const changed = "[other]\nkeep = true\n";
    if (existing) await writeFile(source, changed);
    const link = join(root, "linked-home");
    await symlink(dirname(dirname(source)), link, "junction");
    const destination = join(
      link,
      "codex-security",
      process.platform === "win32" && !existing ? "CONFIG.toml" : "config.toml",
    );
    await expect(
      writeDeepScanConfig(destination, resolved, workerRuntime),
    ).rejects.toThrow("separate");
    if (existing) expect(await readFile(source, "utf8")).toBe(changed);
    else
      await expect(readFile(source)).rejects.toMatchObject({ code: "ENOENT" });
  },
);

test("writes merged settings to the runtime snapshot even after the legacy file changes", async () => {
  const input = await fixture(
    '[deep_scan]\nworkers = "auto"\nsubagents = 2\nstop_after_no_new = 6\nmax_time_hours = "invalid"\n[other]\nkeep = true\n[worker_runtime]\nmodel = "stale"\n',
  );
  const result = await resolveDeepScanConfig(
    { subagents: 0, maxTimeMinutes: 90 },
    input.source,
  );
  expect(result.sources).toEqual({
    workers: "legacy",
    subagents: "override",
    stopAfterNoNew: "legacy",
    stopAfterConsecutiveErrors: "default",
    maxDiscoveryRuns: "default",
    maxTimeHours: "override",
  });
  const destination = join(input.root, "runtime", "config.toml");
  await writeFile(input.source, "not valid TOML [");
  await writeDeepScanConfig(destination, result, {
    config: { ...workerRuntime.config, artifact_environment_id: "stale" },
  });
  expect(parseToml(await readFile(destination, "utf8"))).toEqual({
    deep_scan: {
      workers: 4,
      subagents: 0,
      stop_after_no_new: 6,
      stop_after_consecutive_errors: 3,
      max_discovery_runs: 40,
      max_time_hours: 1.5,
    },
    other: { keep: true },
    worker_runtime: workerRuntime.config,
  });
  expect(await readFile(input.source, "utf8")).toBe("not valid TOML [");
  await writeDeepScanConfig(destination, result, {
    ...workerRuntime,
    artifactEnvironmentId: "windows",
  });
  expect(
    parseToml(await readFile(destination, "utf8"))["worker_runtime"],
  ).toEqual({
    ...workerRuntime.config,
    artifact_environment_id: "windows",
  });
});

test("rejects malformed UTF-8 in unrelated ambient settings", async () => {
  const { source } = await fixture();
  const original = Buffer.from('[other]\nlabel = "café"\n', "latin1");
  await writeFile(source, original);
  await expect(resolveDeepScanConfig({ workers: 2 }, source)).rejects.toThrow(
    `UTF-8: ${source}`,
  );
  expect(await readFile(source)).toEqual(original);
});

test("reports the TOML key and source file for an invalid ambient value", async () => {
  const input = await fixture("[deep_scan]\nstop_after_no_new = 0\n");
  await expect(resolveDeepScanConfig({}, input.source)).rejects.toThrow(
    `Deep scan stop_after_no_new in ${input.source} must be a positive integer`,
  );
});

test("does not write a snapshot when source path resolution fails", async () => {
  const input = await fixture();
  const resolved = await resolveDeepScanConfig({}, input.source);
  const loop = join(input.root, "loop");
  await symlink(loop, loop, "junction");
  const destination = join(input.root, "runtime", "config.toml");
  await expect(
    writeDeepScanConfig(
      destination,
      {
        ...resolved,
        source: join(loop, "config.toml"),
      },
      workerRuntime,
    ),
  ).rejects.toThrow();
  await expect(readFile(destination)).rejects.toMatchObject({ code: "ENOENT" });
});

test("integral decimals in TOML preserve exact worker and stopping counts", async () => {
  const { source } = await fixture(
    "[deep_scan]\nworkers = 4.0\nsubagents = 2.0\nstop_after_no_new = 3.0\nstop_after_consecutive_errors = 5.0\nmax_discovery_runs = 8.0\n",
  );
  expect((await resolveDeepScanConfig({}, source)).settings).toMatchObject({
    workers: 4,
    subagents: 2,
    stopAfterNoNew: 3,
    stopAfterConsecutiveErrors: 5,
    maxDiscoveryRuns: 8,
  });
});

test.each([
  ["deep_scan = []\n", "TOML table"],
  ["deep_scan = 2026-01-01\n", "TOML table"],
  ["[deep_scan]\nworkers = true\n", "integer"],
  ...["0", "1.5", "true", "nan", '"4"'].map((value) => [
    "[deep_scan]\nstop_after_consecutive_errors = " + value + "\n",
    "integer",
  ]),
  ...["0", "96.5", "true", "nan", '"2"'].map((value) => [
    "[deep_scan]\nmax_time_hours = " + value + "\n",
    "no greater than 96",
  ]),
  ["[deep_scan]\nmax_time_hours = 97\n", "no greater than 96"],
  ["[deep_scan]\nworkres = 2\n", "Unknown"],
  ["[deep_scan\n", "Cannot read"],
])("rejects invalid ambient settings: %s", async (contents, message) => {
  const input = await fixture(contents);
  await expect(resolveDeepScanConfig({}, input.source)).rejects.toThrow(
    message,
  );
});

test("complete saved settings do not read a changed or invalid legacy file", async () => {
  const input = await fixture("not valid TOML [");
  const saved = {
    workers: 2,
    subagents: 0,
    stopAfterNoNew: 7,
    stopAfterConsecutiveErrors: 2,
    maxDiscoveryRuns: 12,
    maxTimeHours: 1.5,
  };
  const result = await resolveDeepScanConfig(saved, input.source);
  expect(result.settings).toEqual(saved);
  const destination = join(input.root, "runtime", "deep-scan.toml");
  await writeDeepScanConfig(destination, result, workerRuntime);
  expect(parseToml(await readFile(destination, "utf8"))).toMatchObject({
    deep_scan: { workers: 2, subagents: 0, stop_after_no_new: 7 },
  });
  await expect(
    writeDeepScanConfig(input.source, result, workerRuntime),
  ).rejects.toThrow("separate");
  expect(await readFile(input.source, "utf8")).toBe("not valid TOML [");
});

test.each<{
  name: string;
  contents: string;
  discovery: Record<string, string>;
}>([
  { name: "neither", contents: "", discovery: {} },
  {
    name: "model only",
    contents: 'discovery_model = "fixture-discovery"\n',
    discovery: { discovery_model: "fixture-discovery" },
  },
  {
    name: "effort only",
    contents: 'discovery_reasoning_effort = "future-effort"\n',
    discovery: { discovery_reasoning_effort: "future-effort" },
  },
  {
    name: "both",
    contents:
      'discovery_model = "fixture-discovery"\ndiscovery_reasoning_effort = "high"\n',
    discovery: {
      discovery_model: "fixture-discovery",
      discovery_reasoning_effort: "high",
    },
  },
])(
  "snapshots optional discovery settings: $name",
  async ({ contents, discovery }) => {
    const input = await fixture(`[deep_scan]\nworkers = 2\n${contents}`);
    const resolved = await resolveDeepScanConfig({}, input.source);
    await writeFile(
      input.source,
      '[deep_scan]\ndiscovery_model = "later-model"\n',
    );
    const destination = join(input.root, "runtime", "deep-scan.toml");
    await writeDeepScanConfig(destination, resolved, workerRuntime);
    expect(parseToml(await readFile(destination, "utf8"))["deep_scan"]).toEqual(
      {
        workers: 2,
        subagents: 3,
        stop_after_no_new: 4,
        stop_after_consecutive_errors: 3,
        max_discovery_runs: 40,
        max_time_hours: 96,
        ...discovery,
      },
    );
    await writeFile(input.source, "invalid TOML [");
    const replay = await resolveDeepScanConfig(resolved.settings, input.source);
    expect(replay.settings).toEqual(resolved.settings);
    const replayDestination = join(input.root, "replay", "deep-scan.toml");
    await writeDeepScanConfig(replayDestination, replay, workerRuntime);
    expect(
      parseToml(await readFile(replayDestination, "utf8"))["deep_scan"],
    ).toEqual(parseToml(await readFile(destination, "utf8"))["deep_scan"]);
  },
);

test("SDK discovery overrides merge independently with legacy settings", async () => {
  const input = await fixture(
    '[deep_scan]\ndiscovery_model = "legacy-model"\ndiscovery_reasoning_effort = "high"\n',
  );
  const model = await resolveDeepScanConfig(
    { discoveryModel: "sdk-model" },
    input.source,
  );
  expect(model.settings).toMatchObject({
    discoveryModel: "sdk-model",
    discoveryReasoningEffort: "high",
  });
  expect(model.sources).toMatchObject({
    discoveryModel: "override",
    discoveryReasoningEffort: "legacy",
  });
  const effort = await resolveDeepScanConfig(
    { discoveryReasoningEffort: "low" },
    input.source,
  );
  expect(effort.settings).toMatchObject({
    discoveryModel: "legacy-model",
    discoveryReasoningEffort: "low",
  });
  const complete = await resolveDeepScanConfig(
    { ...DEFAULT_DEEP_SCAN_SETTINGS, discoveryModel: "sdk-model" },
    input.source,
  );
  expect(complete.settings.discoveryModel).toBe("sdk-model");
  expect(complete.settings).not.toHaveProperty("discoveryReasoningEffort");
});

test("independent scans retain their own discovery configuration", async () => {
  const inputs = await Promise.all(
    ["first-model", "second-model"].map((model) =>
      fixture(`[deep_scan]\ndiscovery_model = "${model}"\n`),
    ),
  );
  const snapshots = await Promise.all(
    inputs.map(async (input) => {
      const resolved = await resolveDeepScanConfig({}, input.source);
      const destination = join(input.root, "runtime", "deep-scan.toml");
      await writeDeepScanConfig(destination, resolved, workerRuntime);
      return parseToml(await readFile(destination, "utf8"))["deep_scan"];
    }),
  );
  expect(snapshots).toMatchObject([
    { discovery_model: "first-model" },
    { discovery_model: "second-model" },
  ]);
});
