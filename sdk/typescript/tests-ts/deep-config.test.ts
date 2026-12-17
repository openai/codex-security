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

test.each(["missing file", "missing directory"])(
  "preserves absent ambient configuration through a directory link with a %s",
  async (state) => {
    const input = await fixture();
    if (state === "missing directory")
      await rm(dirname(input.source), { recursive: true });
    const home = dirname(dirname(input.source));
    const linkedHome = join(input.root, "linked-home");
    await symlink(home, linkedHome, "junction");
    const source = join(linkedHome, "codex-security", "config.toml");
    await writeDeepScanConfig(
      input.source,
      await resolveDeepScanConfig({}, source),
    );
    await expect(readFile(input.source)).rejects.toMatchObject({
      code: "ENOENT",
    });
  },
);

test("writes merged settings to the runtime snapshot even after the legacy file changes", async () => {
  const input = await fixture(
    '[deep_scan]\nworkers = "auto"\nsubagents = 2\nstop_after_no_new = 6\nmax_time_hours = "invalid"\n[other]\nkeep = true\n',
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
  await writeDeepScanConfig(destination, result);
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
  });
  expect(await readFile(input.source, "utf8")).toBe("not valid TOML [");
});

test("does not rewrite malformed UTF-8 in unrelated ambient settings", async () => {
  const { source } = await fixture();
  const original = Buffer.from('[other]\nlabel = "café"\n', "latin1");
  const resolved = await resolveDeepScanConfig({ workers: 2 }, source);
  await writeFile(source, original);
  const write = writeDeepScanConfig(source, resolved);
  await expect(write).rejects.toThrow(`UTF-8: ${source}`);
  expect(await readFile(source)).toEqual(original);
});

test("reports the TOML key and source file for an invalid ambient value", async () => {
  const input = await fixture("[deep_scan]\nstop_after_no_new = 0\n");
  await expect(resolveDeepScanConfig({}, input.source)).rejects.toThrow(
    `Deep scan stop_after_no_new in ${input.source} must be a positive integer`,
  );
});

test("updating through a directory link preserves ambient sections and unpinned defaults", async () => {
  const { root, source } = await fixture(
    "[deep_scan]\nworkers = 7\nmax_time_hours = 12\n[other]\nkeep = true\n",
  );
  const link = join(root, "linked");
  await symlink(dirname(source), link, "junction");
  await writeDeepScanConfig(
    join(link, "config.toml"),
    await resolveDeepScanConfig({ workers: 8 }, source),
  );
  expect(parseToml(await readFile(source, "utf8"))).toEqual({
    deep_scan: { workers: 8, max_time_hours: 12 },
    other: { keep: true },
  });
});

test("does not write a snapshot when source path resolution fails", async () => {
  const input = await fixture();
  const resolved = await resolveDeepScanConfig({}, input.source);
  const loop = join(input.root, "loop");
  await symlink(loop, loop, "junction");
  const destination = join(input.root, "runtime", "config.toml");
  await expect(
    writeDeepScanConfig(destination, {
      ...resolved,
      source: join(loop, "config.toml"),
    }),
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
  await writeDeepScanConfig(destination, result);
  expect(parseToml(await readFile(destination, "utf8"))).toMatchObject({
    deep_scan: { workers: 2, subagents: 0, stop_after_no_new: 7 },
  });
  await expect(writeDeepScanConfig(input.source, result)).rejects.toThrow(
    "Cannot read Codex Security configuration",
  );
  expect(await readFile(input.source, "utf8")).toBe("not valid TOML [");
});

test("a complete snapshot replaces stale Deep keys and preserves changed ambient sections through a directory link", async () => {
  const input = await fixture("[other]\nenabled = true\n");
  const result = await resolveDeepScanConfig(
    { ...DEFAULT_DEEP_SCAN_SETTINGS, workers: 2 },
    input.source,
  );
  await writeFile(
    input.source,
    "[deep_scan]\nobsolete_setting = true\n[other]\nenabled = false\n",
  );

  const link = join(input.root, "runtime");
  await symlink(dirname(input.source), link, "junction");
  await writeDeepScanConfig(join(link, "config.toml"), result);
  expect(parseToml(await readFile(input.source, "utf8"))).toEqual({
    deep_scan: {
      workers: 2,
      subagents: 3,
      stop_after_no_new: 4,
      stop_after_consecutive_errors: 3,
      max_discovery_runs: 40,
      max_time_hours: 96,
    },
    other: { enabled: false },
  });
});
