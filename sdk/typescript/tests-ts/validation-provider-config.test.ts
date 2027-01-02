import { expect, test } from "bun:test";
import { mkdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import type { JsonObject } from "../src/config.js";
import { ScanResult } from "../src/index.js";
import {
  saveValidationAssessments,
  savedValidationAssessments,
  validationHistory,
} from "../src/saved-validation-assessments.js";
import { resolveProjectConfig } from "../src/project-config.js";
import { dependencies, resultWithFindings } from "./cli-fixtures.js";
import { expectCliExit } from "./support/cli-expect.js";
import {
  assessment,
  mockContinuum,
  mockTenzai,
  runtimeAssessment,
  type RuntimeVerdict,
  testId,
  tenzai,
} from "./support/validation-provider.js";
import { readJson, writeJson } from "./support/json.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const continuum = {
  environment_id: "environment-1",
  include_local_validation: true,
  aws_profile: "synthetic-profile",
};
const approval = `occ_2@${testId}`;

async function configuration(dir: string, provider?: string) {
  const file = join(dir, "config.json");
  await writeJson(file, {
    scan: { validation: { provider, continuum, tenzai } },
  });
  return file;
}

const scanResult = (scanDir: string) =>
  new ScanResult({ ...resultWithFindings(["high", "high"]), scanDir });

test("project settings preserve the configured Continuum AWS profile", () => {
  const validation = { provider: "continuum", continuum };
  const { options } = resolveProjectConfig({ scan: { validation } });
  expect(options.validationProvider?.continuum).toEqual(continuum);
});

async function savedValidation(directory: string, provider?: string) {
  const file = await configuration(directory, provider);
  const result = scanResult(directory);
  const { findings } = result.findings;
  const scan = {
    scanId: "scan",
    targetPath: directory,
    progress: { status: "complete" },
    sealManifestDigest: "sha256:" + "a".repeat(64),
    findings: findings.map(({ occurrenceId, findingId }) => ({
      occurrenceId,
      findingId,
    })),
  };
  const deps = dependencies({
    currentDirectory: directory,
    onWorkbench: () => ({ scan }),
    result,
  });
  const args = ["validate", "--scan", scan.scanId, "-c", file];
  const ambient = {
    ...deps,
    environment: { CODEX_SECURITY_PROJECT_CONFIG: file },
  };
  return { scan, findings, deps, args, file, ambient };
}

test("latest permits a sibling scan for history but requires an ID for submission", async () => {
  await using dir = await scopedTemporaryDirectory("validation-");
  const { deps, file, scan } = await savedValidation(dir.path, "continuum");
  using provider = mockContinuum();
  const preferWorktree: boolean[] = [];
  deps.runWorkbench = async (args): Promise<JsonObject> => {
    if (args[0] !== "list-scans") return { scan };
    preferWorktree.push(args.includes("--prefer-worktree"));
    return { scans: [{ scanId: scan.scanId, inCurrentWorktree: false }] };
  };

  const latest = ["validate", "--scan", "latest"];
  const rejected = await expectCliExit(2, [...latest, "-c", file], deps);
  expect(rejected.stderr).toContain(`--scan ${scan.scanId}`);
  await expectCliExit(0, [...latest, "--history"], deps);
  expect(provider).not.toHaveBeenCalled();

  await expectCliExit(0, ["validate", "--scan", scan.scanId, "-c", file], deps);
  expect(provider).toHaveBeenCalledTimes(1);
  expect(preferWorktree).toEqual([true, false]);
});

test("paid validation requires an explicit file and unambiguous occurrences", async () => {
  await using dir = await scopedTemporaryDirectory("saved-tenzai-");
  const { deps, args, file, ambient } = await savedValidation(
    dir.path,
    "tenzai",
  );
  using provider = mockTenzai();
  const refused = await expectCliExit(
    2,
    ["validate", "--scan", "scan", "occ_2"],
    ambient,
  );
  expect(refused.stderr).toContain("-c FILE");
  for (const invalid of [
    [],
    ["csf_2"],
    ["occ_2@bad"],
    [approval + "@extra"],
    ["occ_2", approval],
  ])
    await expectCliExit(2, [...args, ...invalid], deps);
  const automatic = await expectCliExit(
    2,
    ["scan", ".", "-c", file, "--validate"],
    deps,
  );
  expect(automatic.stderr).toContain("validate --scan");
  expect(provider).not.toHaveBeenCalled();
});

test("a saved scan with no default requires an explicit provider and a paid test still needs a file and IDs", async () => {
  await using dir = await scopedTemporaryDirectory("validation-");
  const { deps, args, findings, ambient } = await savedValidation(dir.path);
  using paid = mockTenzai();
  using aws = mockContinuum();
  for (const invalid of [
    [...args, "occ_2"],
    [...args, "--provider", "tenzai"],
    [...args, "--history", "occ_2"],
    ["validate", "--scan", "scan", "--provider", "tenzai", "occ_2"],
    ["validate", "--provider", "continuum", "text:claim"],
  ])
    await expectCliExit(2, invalid, ambient);
  expect(paid).not.toHaveBeenCalled();
  expect(aws).not.toHaveBeenCalled();
  await expectCliExit(0, [...args, "--provider", "continuum"], deps);
  expect(aws.mock.calls[0]![0]).toHaveLength(2);
  await expectCliExit(0, [...args, "--provider=tenzai", "occ_2"], deps);
  expect(paid.mock.calls[0]![0]).toEqual([findings[1]!]);
});

test("history keeps previous tests while remediation uses only unambiguous, current deployment evidence", async () => {
  await using dir = await scopedTemporaryDirectory("validation-");
  const env = { CODEX_SECURITY_STATE_DIR: join(dir.path, "state") };
  const repo = join(dir.path, "repo");
  await mkdir(repo);
  function submit(
    at: number,
    verdict: RuntimeVerdict,
    target_url = tenzai.target_url,
  ) {
    const config = { provider: "tenzai", tenzai: { ...tenzai, target_url } };
    const { record } = runtimeAssessment("occ_1", verdict);
    return saveValidationAssessments(env, repo, "scan", config, [record], at);
  }
  async function read() {
    const saved = await savedValidationAssessments(env, "scan", repo, [
      "occ_1",
    ]);
    return saved.get("occ_1");
  }
  await submit(2, "NOT_EXPLOITED");
  await submit(1, "CONFIRMED");
  expect(await read()).toBeUndefined();
  await submit(3, "REFUTED");
  expect(await read()).toMatchObject([{ verdict: "REFUTED" }]);
  await submit(4, "UNAVAILABLE");
  expect(await read()).toBeUndefined();
  await submit(5, "CONFIRMED", "https://another.example.test/");
  expect(await read()).toBeUndefined();
  const [item] = await validationHistory(env, "scan", repo, ["occ_1"]);
  expect(item!.history.map((entry) => entry.verdict)).toEqual([
    "CONFIRMED",
    "NOT_EXPLOITED",
    "REFUTED",
    "UNAVAILABLE",
    "CONFIRMED",
  ]);
});

test("a terminated test displaces the verdict of an earlier test", async () => {
  await using dir = await scopedTemporaryDirectory("validation-");
  const env = { CODEX_SECURITY_STATE_DIR: join(dir.path, "state") };
  const repo = join(dir.path, "repo");
  await mkdir(repo);
  const config = { provider: "tenzai", tenzai };
  const earlier = runtimeAssessment("occ_1", "REFUTED").record!;
  const terminated = assessment("occ_1", {
    provider: "tenzai",
    findingId: "00000000-0000-4000-8000-000000000002",
    submittedAt: "2026-01-03T00:00:00Z",
    verdict: "INCONCLUSIVE",
    terminalStatus: "TERMINATED",
  }).record;
  await saveValidationAssessments(env, repo, "scan", config, [earlier], 1);
  await saveValidationAssessments(env, repo, "scan", config, [terminated], 2);
  const saved = await savedValidationAssessments(env, "scan", repo, ["occ_1"]);
  expect(saved.get("occ_1")).toBeUndefined();
  const [item] = await validationHistory(env, "scan", repo, ["occ_1"]);
  expect(item!.history).toMatchObject([
    { verdict: "REFUTED" },
    { verdict: "INCONCLUSIVE", terminalStatus: "TERMINATED" },
  ]);
});

test("a missing receipt cannot turn a paid replacement into a fresh submission", async () => {
  await using dir = await scopedTemporaryDirectory("saved-tenzai-");
  const { deps, args, findings } = await savedValidation(dir.path, "tenzai");
  using provider = mockTenzai(
    assessment("occ_2", { provider: "tenzai", unavailable: "missing receipt" }),
  );
  const { stderr } = await expectCliExit(
    1,
    [...args, approval, "--json"],
    deps,
  );
  const [items, context] = provider.mock.calls[0]!;
  expect(items).toEqual([findings[1]!]);
  expect(context.selectedOccurrences?.get("occ_2")).toBe(testId);
  expect(stderr).toContain(tenzai.target_url);
  expect(stderr).toContain("paid");
  expect(stderr).not.toContain("validate --scan");
});

test("Tenzai checks live triage and the selected seal before each new test", async () => {
  await using dir = await scopedTemporaryDirectory("saved-tenzai-");
  const { deps, args, scan } = await savedValidation(dir.path, "tenzai");
  using provider = mockTenzai();
  await expectCliExit(0, [...args, "occ_2"], deps);
  const triage = { status: "open" };
  Object.assign(scan.findings[1]!, { triage });
  const check = provider.mock.calls[0]![1].checkOccurrence!;
  await check(undefined, "occ_2");
  triage.status = "closed";
  await expect(check(undefined, "occ_2")).rejects.toThrow("no longer open");
  await expectCliExit(2, [...args, approval], deps);
  triage.status = "open";
  scan.sealManifestDigest = "sha256:" + "b".repeat(64);
  await expect(check(undefined, "occ_2")).rejects.toThrow("same sealed scan");
  expect(provider).toHaveBeenCalledTimes(1);
});

test("saved validation rejects a stopped scan and limits retry guidance to the pending occurrence", async () => {
  await using dir = await scopedTemporaryDirectory("saved-validation-");
  const { findings, scan, deps, args } = await savedValidation(
    dir.path,
    "continuum",
  );
  scan.progress.status = "failed";
  const selected = [...args, "occ_2"];
  const pending = assessment("occ_2", {
    findingId: "accepted",
    unavailable: "pending",
  });
  using provider = mockContinuum(pending);
  const stopped = await expectCliExit(2, selected, deps);
  expect(stopped.stderr).toContain("requires a completed scan");
  expect(provider).not.toHaveBeenCalled();
  scan.progress.status = "complete";
  const retry = await expectCliExit(1, [...selected, "--json"], deps);
  expect(provider.mock.calls[0]?.[0]).toEqual([findings[1]!]);
  expect(JSON.parse(retry.stdout)).toMatchObject({
    status: "incomplete",
    items: [pending.record],
  });
  expect(retry.stderr).toContain("including any secrets");
  expect(retry.stderr).toContain("environment-1");
  expect(retry.stderr).toContain("Submitting or polling 1 selected finding.");
  expect(retry.stderr).toMatch(/validate --scan scan -c .*occ_2/);
  expect(retry.stderr).not.toContain("occ_1");
  provider.mockResolvedValue([
    assessment("occ_2", { terminalStatus: "PARTIAL", findingId: "accepted" }),
  ]);
  const partial = await expectCliExit(0, selected, deps);
  expect(partial.stdout).toContain("incomplete (1 finding)");
  expect(partial.stdout).toContain("occ_2 — deferred");
  expect(partial.stderr).not.toContain("To retry");
});

test.each([
  [
    "--validate=true",
    "continuum",
    { verdict: "UNCERTAIN", terminalStatus: "FAILED" },
  ],
  ["--validate=continuum", "unknown", { unavailable: "Try again" }],
] as const)(
  "%s writes both available and pending findings",
  async (flag, configured, failed) => {
    await using dir = await scopedTemporaryDirectory("scan-validation-");
    const scanDir = join(dir.path, "scan");
    const repository = join(dir.path, "repository");
    await mkdir(scanDir);
    await mkdir(repository);
    const file = await configuration(dir.path, configured);
    const result = scanResult(scanDir);
    const deps = dependencies({ currentDirectory: repository, result });
    const items = [
      assessment("occ_1", {
        providerSeverity: "critical",
        reasons: [{ basis: "GRAPH", reason: "Exposed deployment" }],
      }),
      assessment("occ_2", failed),
    ];
    using provider = mockContinuum(...items);
    const args = [".", "-c", file, "--json"];
    if (configured === "unknown") {
      const rejected = await expectCliExit(
        2,
        ["scan", "--validate", ...args],
        deps,
      );
      expect(rejected.stderr).toContain("Unknown validation provider: unknown");
    }
    const cli = await expectCliExit(0, ["scan", flag, ...args], deps);
    expect(provider.mock.calls[0]?.[0]).toEqual(result.findings.findings);
    expect(provider.mock.calls[0]?.[1]).toMatchObject({
      repositoryPath: repository,
      checkSubmissionTarget: expect.any(Function),
    });
    const recordsPath = join(scanDir, "validation.json");
    expect(JSON.parse(cli.stdout).validation).toMatchObject({
      status: "incomplete",
      recordsPath,
    });
    expect(await readJson(recordsPath)).toEqual({
      schemaVersion: 1,
      items: items.map((i) => i.record),
    });
    expect(await readFile(join(scanDir, "validation.md"), "utf8")).toContain(
      "Report for occ_1",
    );
    if (configured === "unknown") {
      expect(cli.stderr).toContain("--provider continuum");
      expect(cli.stderr).toContain("validate --scan");
    }
  },
);

test("explicit false suppresses a configured provider and local validation", async () => {
  await using dir = await scopedTemporaryDirectory("disabled-validation-");
  const file = await configuration(dir.path, "unknown");
  const result = scanResult(dir.path);
  const deps = dependencies({
    currentDirectory: dir.path,
    result,
    onValidate: () => {
      throw new Error("Unexpected local validation");
    },
  });
  const cli = await expectCliExit(
    0,
    ["scan", "--validate=false", ".", "-c", file, "--json"],
    deps,
  );
  expect(JSON.parse(cli.stdout).validation).toBeUndefined();
});
