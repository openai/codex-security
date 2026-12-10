import { expectCliExit } from "./support/cli-expect.js";
import { readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { expect, test } from "bun:test";
import { parse as parseYaml } from "yaml";
import { main } from "../src/cli.js";
import { loadContract } from "../src/index.js";
import {
  FakeSignals,
  dependencies,
  fakeResult,
  savedRecipe,
} from "./cli-fixtures.js";
import { copyCompletedScan, PLUGIN_ROOT } from "./plugin-root.js";
import { captureCli } from "./support/cli-run.js";
import { throwing } from "./support/errors.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const message = "Synthetic execution failure: token=SYNTHETIC_SAVED_FAILURE";
const scanError = { code: "SCAN_FAILED", message };
const savedLaunch = () => ({ ...savedRecipe(), scanDir: "/tmp/saved-scan" });

async function failureOutput(
  args: string[],
  deps = dependencies({ onWorkbench: savedLaunch, onRun: throwing(message) }),
  diagnostic = message,
) {
  const { stdout, stderr } = await expectCliExit(2, args, deps);
  expect(stderr).toContain(diagnostic);
  return stdout;
}

test.each([
  ["resume", "SCAN_RESUME_UNAVAILABLE"],
  ["rerun", "SCAN_REPLAY_UNAVAILABLE"],
])(
  "retains %s preparation failures through an output filter",
  async (verb, code) => {
    const diagnostic = "This scan does not have a saved launch recipe.";
    const output = await failureOutput(
      ["scans", verb, "saved", "--json", "--filter-output=manifest"],
      dependencies({
        onWorkbench: () => ({ scanId: "saved", scanDir: "/tmp/scan" }),
      }),
      diagnostic,
    );
    expect(JSON.parse(output)).toEqual({
      status: "failed",
      code,
      message: diagnostic,
    });
  },
);

test("rerun explains how to select the latest completed scan", async () => {
  const { stdout, stderr } = await expectCliExit(
    2,
    ["scans", "rerun", "latest", "--json"],
    dependencies(),
  );
  expect(JSON.parse(stdout)).toMatchObject({
    code: "SCAN_REPLAY_UNAVAILABLE",
    message: expect.stringContaining("codex-security scans rerun."),
  });
  expect(stderr).toContain("latest completed scan in this worktree");
});

test("reports empty rerun history once with the replay failure code", async () => {
  const deps = dependencies({ onWorkbench: () => ({ scans: [] }) });
  const diagnostic = "No completed scans found for the current repository.";
  const { stdout, stderr } = await expectCliExit(
    2,
    ["scans", "rerun", "--json"],
    deps,
  );
  expect(JSON.parse(stdout)).toEqual({
    status: "failed",
    code: "SCAN_REPLAY_UNAVAILABLE",
    message: diagnostic,
  });
  expect(stderr).toBe(`codex-security: ${diagnostic}\n`);
});

test("reports unavailable working directories as rerun preparation failures", async () => {
  const deps = dependencies();
  deps.currentDirectory = throwing(message);
  const output = await failureOutput(
    ["scans", "rerun", "--json", "--full-output"],
    deps,
  );
  expect(JSON.parse(output)).toMatchObject({
    ok: false,
    error: { code: "SCAN_REPLAY_UNAVAILABLE", message },
  });
});

test.each(["csv", "json"])(
  "reports a failed %s import rerun with its import error code",
  async (format) => {
    const deps = dependencies({
      onWorkbench: () => ({
        recipe: { import: { sourcePath: `/tmp/findings.${format}`, format } },
      }),
    });
    deps.importScan = throwing(message);
    const output = await failureOutput(
      ["scans", "rerun", "saved", "--json"],
      deps,
    );
    expect(JSON.parse(output)).toEqual({
      status: "failed",
      code: "SCAN_IMPORT_FAILED",
      message,
    });
  },
);

test.each([
  {
    args: ["scan", "--json"],
    signal: "SIGINT",
    exitCode: 130,
    diagnostic: "Scan canceled by Ctrl-C.",
  },
  {
    args: ["scans", "resume", "saved", "--json", "--full-output"],
    signal: "SIGTERM",
    exitCode: 143,
    diagnostic: "Scan terminated by SIGTERM.",
  },
])(
  "retains the $signal exit code when the scan delivers its result after interruption",
  async ({ args, signal, exitCode, diagnostic }) => {
    const signals = new FakeSignals();
    const result = fakeResult(["high"]);
    const deps = dependencies({
      signals,
      result,
      onRun: () => signals.emit(signal),
      onWorkbench: savedLaunch,
    });
    const { stdout } = await expectCliExit(exitCode, args, deps);
    const output = JSON.parse(stdout);
    const error = { code: "SCAN_FAILED", message: diagnostic };
    if (args.at(-1) === "--full-output") {
      expect(output).toMatchObject({ ok: false, error });
      expect(output.data).toEqual(result.toJSON());
    } else expect(output).toEqual({ status: "failed", ...error });
  },
);

async function registeredFailure(
  args: string[],
  invalid?: "missing findings" | "different scan",
) {
  await using temp = await scopedTemporaryDirectory("cli-retained-failure-");
  const scanDir = await copyCompletedScan(temp.path);
  const manifestPath = join(scanDir, "scan-manifest.json");
  const originalManifest = await readFile(manifestPath);
  const contract = await loadContract(scanDir, { pluginRoot: PLUGIN_ROOT });
  const scan = { scanDir, scanId: contract.manifest.scan.id };
  if (invalid === "missing findings") await rm(join(scanDir, "findings.json"));
  if (invalid === "different scan") scan.scanId = crypto.randomUUID();
  const deps = dependencies({
    currentDirectory: temp.path,
    onWorkbench: () => ({ ...savedRecipe(), ...scan }),
    onTurn: (_repository, options) => options.onScanRegistered?.(scan),
    onRun: throwing(message),
  });
  const { stdout, stderr } = await expectCliExit(2, args, deps);
  expect(stderr).toContain(message);
  expect(stderr).toContain(scan.scanId);
  if (invalid === "missing findings")
    expect(stderr).not.toContain("findings.json");
  if (invalid === "different scan")
    expect(stderr).not.toContain(contract.manifest.scan.id);
  expect(await readFile(manifestPath)).toEqual(originalManifest);
  return {
    text: stdout,
    data: { ...contract, scanDir, reportPath: join(scanDir, "report.md") },
  };
}

test.each([
  { args: ["scan", "--json"], command: "scan" },
  {
    args: ["scans", "rerun", "saved", "--format=jsonl"],
    command: "scans rerun",
  },
  {
    args: ["scans", "resume", "saved", "--format=yaml"],
    command: "scans resume",
  },
])(
  "recovers registered artifacts after $args fails with full output",
  async ({ args, command }) => {
    const { text, data } = await registeredFailure([...args, "--full-output"]);
    const output =
      args.at(-1) === "--format=yaml" ? parseYaml(text) : JSON.parse(text);
    expect(output).toMatchObject({
      ok: false,
      error: scanError,
      meta: { command },
    });
    expect(output.data).toEqual(data);
  },
);

test.each([
  { args: ["scan"], command: "scan" },
  {
    args: ["scans", "rerun", "saved", "--format=toon"],
    command: "scans rerun",
  },
])(
  "recovers registered findings in full TOON output from $args",
  async ({ args, command }) => {
    const { text, data } = await registeredFailure([...args, "--full-output"]);
    expect(text).toStartWith("ok: false\n");
    expect(text).toContain("code: SCAN_FAILED");
    expect(text).toContain(message);
    expect(text).toContain(`findings[${data.findings.findings.length}]:`);
    expect(text).toContain(data.findings.findings[0]!.occurrenceId);
    expect(text).toContain(`command: ${command}\n`);
  },
);

test.each(["yaml", "toon"])(
  "keeps registered failure data off %s stdout without full output",
  async (format) => {
    const { text } = await registeredFailure(["scan", `--format=${format}`]);
    expect(text).toBe("");
  },
);

test.each(["yaml", "toon"])(
  "preserves the execution error if registered findings disappeared in full %s output",
  async (format) => {
    const { text } = await registeredFailure(
      ["scans", "resume", "saved", `--format=${format}`, "--full-output"],
      "missing findings",
    );
    expect(text).toBe("");
  },
);

test("keeps the execution error without attaching artifacts from a different scan", async () => {
  const { text } = await registeredFailure(
    ["scan", "--json", "--full-output"],
    "different scan",
  );
  const result = JSON.parse(text);
  expect(result).toMatchObject({ ok: false, error: scanError });
  expect(result).not.toHaveProperty("data");
});

test("keeps execution failures on stderr by default", async () => {
  expect(await failureOutput(["scans", "rerun", "saved"])).toBe("");
});

test.each([
  [["scan"], ["SCAN_FAILED"]],
  [
    ["scans", "rerun"],
    ["SCAN_FAILED", "SCAN_REPLAY_UNAVAILABLE", "SCAN_IMPORT_FAILED"],
  ],
  [
    ["scans", "resume"],
    ["SCAN_FAILED", "SCAN_RESUME_UNAVAILABLE"],
  ],
])(
  "documents failure codes in the %j output schema",
  async (command, codes) => {
    const stdout = captureCli(main, "stdout");
    expect(
      await stdout.run([...command, "--schema", "--json"], dependencies()),
    ).toBe(0);
    const schema = JSON.parse(stdout.text());
    const failure = schema.output.anyOf.find(
      (variant: { properties?: { status?: { const?: string } } }) =>
        variant.properties?.status?.const === "failed",
    );
    expect(failure.required).toEqual(["status", "code", "message"]);
    expect(
      failure.properties.code.enum ?? [failure.properties.code.const],
    ).toEqual(codes);
  },
);

test("keeps the full execution error when the output filter selects only successful fields", async () => {
  const output = await failureOutput([
    "scans",
    "rerun",
    "saved",
    "--json",
    "--filter-output",
    "manifest,findings",
  ]);
  expect(JSON.parse(output)).toEqual({ status: "failed", ...scanError });
});

test("keeps full JSONL error envelopes with an output filter", async () => {
  const output = await failureOutput([
    "scans",
    "resume",
    "saved",
    "--format=jsonl",
    "--full-output",
    "--filter-output=findings",
  ]);
  const result = JSON.parse(output);
  expect(result).toMatchObject({ ok: false, error: scanError });
  expect(result).not.toHaveProperty("data");
});

test("applies token controls to the complete failure despite a success-only filter", async () => {
  const args = ["scans", "rerun", "saved", "--format=jsonl"];
  const total = JSON.parse(await failureOutput([...args, "--token-count"]));
  const filtered = [...args, "--filter-output=manifest"];
  expect(JSON.parse(await failureOutput([...filtered, "--token-count"]))).toBe(
    total,
  );
  const page = JSON.parse(
    await failureOutput([...filtered, "--token-offset=4", "--token-limit=4"]),
  );
  expect(page).toContain(`showing tokens 4–8 of ${total}`);
});

test("filters a successful saved scan to the requested fields", async () => {
  const stdout = captureCli(main, "stdout");
  const result = fakeResult(["high"]);
  const deps = dependencies({ result, onWorkbench: savedLaunch });
  expect(
    await stdout.run(
      [
        "scans",
        "resume",
        "saved",
        "--json",
        "--filter-output",
        "manifest,findings",
      ],
      deps,
    ),
  ).toBe(0);
  expect(JSON.parse(stdout.text())).toEqual({
    manifest: result.manifest,
    findings: result.findings,
  });
});

test.each([
  { verb: "resume", ownerSuggestions: true },
  { verb: "rerun", ownerSuggestions: false },
  { verb: "rerun", ownerSuggestions: undefined },
])(
  "restores saved owner suggestions (%j)",
  async ({ verb, ownerSuggestions }) => {
    const saved = savedLaunch();
    const observed: (boolean | undefined)[] = [];
    const deps = dependencies({
      onWorkbench: () => ({
        ...saved,
        recipe: {
          ...saved.recipe,
          ...(ownerSuggestions === undefined ? {} : { ownerSuggestions }),
        },
      }),
      onTurn: (_repository, options) => {
        observed.push(options.ownerSuggestions);
      },
    });
    await expectCliExit(0, ["scans", verb, "saved", "--json"], deps);
    expect(observed).toEqual([ownerSuggestions]);
  },
);
