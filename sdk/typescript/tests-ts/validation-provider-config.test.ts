import { expect, test, spyOn } from "bun:test";
import { mkdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { ContinuumValidationProvider } from "../src/continuum-validation-provider.js";
import { TenzaiValidationProvider } from "../src/tenzai-validation-provider.js";
import { ScanResult } from "../src/index.js";
import { resolveProjectConfig } from "../src/project-config.js";
import type {
  ValidationItemRecord,
  ValidationProviderAssessment,
} from "../src/validation-provider.js";
import { main } from "../src/cli.js";
import { dependencies, fakeResult } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";
import { readJson, writeJson } from "./support/json.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

async function configuration(dir: string, provider = "continuum") {
  const file = join(dir, "config.json");
  await writeJson(file, {
    scan: {
      validation: {
        provider,
        continuum: {
          environment_id: "environment-1",
          include_local_validation: true,
        },
      },
    },
  });
  return file;
}

function assessment(
  itemId: string,
  fields: Partial<ValidationItemRecord>,
): ValidationProviderAssessment {
  return {
    record: {
      itemId,
      provider: "continuum",
      severityBefore: "high",
      severityAfter: "high",
      verdict: "EXPLOITABLE",
      reasons: [],
      claimMatch: "unknown",
      freshness: { stale: false, reasons: [] },
      ...fields,
    },
    report: "Report for " + itemId,
    unavailable: fields.unavailable,
    disposition:
      fields.unavailable || fields.terminalStatus ? "deferred" : "reportable",
    provenance: { provider: "continuum", providerVersion: "1" },
  };
}

function scanResult(scanDir: string) {
  const result = new ScanResult({ ...fakeResult(["high", "high"]), scanDir });
  for (const [i, finding] of result.findings.findings.entries()) {
    finding.occurrenceId = "occ_" + i;
    finding.findingId = "csf_" + i;
  }
  return result;
}

test("project settings preserve the configured Continuum AWS profile", () => {
  const profile = "synthetic-profile";
  const validation = {
    provider: "continuum",
    continuum: { environment_id: "environment-1", aws_profile: profile },
  };
  const { options } = resolveProjectConfig({ scan: { validation } });
  expect(options.validationProvider?.continuum?.aws_profile).toBe(profile);
});

function savedValidation(directory: string) {
  const findings = scanResult(directory).findings.findings;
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
    readSavedFindings: async () => findings,
  });
  return { scan, findings, deps };
}

const testId = "00000000-0000-4000-8000-000000000001";
const approval = `occ_1@${testId}`;

async function tenzaiConfig(directory: string) {
  const file = join(directory, "config.json");
  const tenzai = { target_url: "https://example.test", application_id: testId };
  await writeJson(file, {
    scan: { validation: { provider: "tenzai", tenzai } },
  });
  const saved = savedValidation(directory);
  const args = ["validate", "--scan", "scan", "-c", file, "--json"];
  return { ...saved, file, args };
}

const mockTenzai = () =>
  spyOn(TenzaiValidationProvider.prototype, "validateBatch").mockResolvedValue(
    [],
  );

test("paid validation requires an explicit file and unambiguous occurrences", async () => {
  await using dir = await scopedTemporaryDirectory("saved-tenzai-");
  const { deps, args, file } = await tenzaiConfig(dir.path);
  using provider = mockTenzai();
  const ambient = {
    ...deps,
    environment: { ...deps.environment, CODEX_SECURITY_PROJECT_CONFIG: file },
  };
  const refused = createCliTest(main);
  expect(
    await refused.runCli(["validate", "--scan", "scan", "occ_1"], ambient),
  ).toBe(2);
  expect(refused.stderr.text()).toContain("-c FILE");
  for (const invalid of [
    [],
    ["csf_1"],
    ["occ_1@bad"],
    [approval + "@extra"],
    ["occ_1", approval],
  ])
    expect(await createCliTest(main).runCli([...args, ...invalid], deps)).toBe(
      2,
    );
  const automatic = createCliTest(main);
  expect(
    await automatic.runCli(["scan", ".", "-c", file, "--validate"], deps),
  ).toBe(2);
  expect(automatic.stderr.text()).toContain("validate --scan");
  expect(provider).not.toHaveBeenCalled();
});

test("a missing receipt cannot turn a paid replacement into a fresh submission", async () => {
  await using dir = await scopedTemporaryDirectory("saved-tenzai-");
  const { deps, args, findings } = await tenzaiConfig(dir.path);
  using provider = mockTenzai().mockResolvedValue([
    assessment("occ_1", { provider: "tenzai", unavailable: "missing receipt" }),
  ]);
  const cli = createCliTest(main);
  expect(await cli.runCli([...args, approval], deps)).toBe(1);
  const [items, context] = provider.mock.calls[0]!;
  expect(items).toEqual([findings[1]!]);
  expect(context.selectedOccurrences?.get("occ_1")).toBe(testId);
  expect(cli.stderr.text()).toContain("https://example.test");
  expect(cli.stderr.text()).toContain("paid");
  expect(cli.stderr.text()).not.toContain("validate --scan");
});

test("Tenzai checks live triage and the selected seal before each new test", async () => {
  await using dir = await scopedTemporaryDirectory("saved-tenzai-");
  const { deps, args, scan } = await tenzaiConfig(dir.path);
  using provider = mockTenzai();
  await createCliTest(main).runCli([...args, "occ_1"], deps);
  const triage = { status: "open" };
  Object.assign(scan.findings[1]!, { triage });
  const check = provider.mock.calls[0]![1].checkOccurrence!;
  await check(undefined, "occ_1");
  triage.status = "closed";
  await expect(check(undefined, "occ_1")).rejects.toThrow("no longer open");
  expect(await createCliTest(main).runCli([...args, approval], deps)).toBe(2);
  triage.status = "open";
  scan.sealManifestDigest = "sha256:" + "b".repeat(64);
  await expect(check(undefined, "occ_1")).rejects.toThrow("same sealed scan");
  expect(provider).toHaveBeenCalledTimes(1);
});

test("saved validation rejects a stopped scan and limits retry guidance to the pending occurrence", async () => {
  await using dir = await scopedTemporaryDirectory("saved-validation-");
  const file = await configuration(dir.path);
  const { findings, scan, deps } = savedValidation(dir.path);
  scan.progress.status = "failed";
  const args = ["validate", "--scan", "scan", "-c", file, "occ_1"];
  const pending = assessment("occ_1", {
    findingId: "accepted",
    verdict: "UNAVAILABLE",
    unavailable: "pending",
  });
  using provider = spyOn(
    ContinuumValidationProvider.prototype,
    "validateBatch",
  ).mockResolvedValue([pending]);
  const stopped = createCliTest(main);
  expect(await stopped.runCli(args, deps)).toBe(2);
  expect(stopped.stderr.text()).toContain("requires a completed scan");
  expect(provider).not.toHaveBeenCalled();
  scan.progress.status = "complete";
  const retry = createCliTest(main);
  expect(await retry.runCli([...args, "--json"], deps)).toBe(1);
  expect(provider.mock.calls[0]?.[0]).toEqual([findings[1]!]);
  expect(JSON.parse(retry.stdout.text())).toMatchObject({
    status: "incomplete",
    items: [pending.record],
  });
  expect(retry.stderr.text()).toContain("including any secrets");
  expect(retry.stderr.text()).toContain("environment-1");
  expect(retry.stderr.text()).toContain(
    "Submitting or polling 1 selected finding.",
  );
  expect(retry.stderr.text()).toMatch(/validate --scan scan -c .*occ_1/);
  expect(retry.stderr.text()).not.toContain("occ_0");
  provider.mockResolvedValue([
    assessment("occ_1", { terminalStatus: "PARTIAL", findingId: "accepted" }),
  ]);
  const partial = createCliTest(main);
  expect(await partial.runCli(args, deps)).toBe(0);
  expect(partial.stdout.text()).toContain("incomplete (1 finding)");
  expect(partial.stdout.text()).toContain("occ_1 — deferred");
  expect(partial.stderr.text()).not.toContain("To retry");
});

test.each([
  [
    "--validate=true",
    "continuum",
    { verdict: "UNCERTAIN", terminalStatus: "FAILED" },
  ],
  [
    "--validate=continuum",
    "unknown",
    { verdict: "UNAVAILABLE", unavailable: "Try again" },
  ],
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
      assessment("occ_0", {
        providerSeverity: "critical",
        reasons: [{ basis: "GRAPH", reason: "Exposed deployment" }],
      }),
      assessment("occ_1", failed),
    ];
    using provider = spyOn(
      ContinuumValidationProvider.prototype,
      "validateBatch",
    ).mockResolvedValue(items);
    const cli = createCliTest(main);
    const args = [".", "-c", file, "--json"];
    if (configured === "unknown") {
      const rejected = createCliTest(main);
      expect(await rejected.runCli(["scan", "--validate", ...args], deps)).toBe(
        2,
      );
      expect(rejected.stderr.text()).toContain(
        "Unknown validation provider: unknown",
      );
    }
    expect(
      await cli.runCli(["scan", flag, ...args], deps),
      cli.stderr.text(),
    ).toBe(0);
    expect(provider.mock.calls[0]?.[0]).toEqual(result.findings.findings);
    expect(provider.mock.calls[0]?.[1]).toMatchObject({
      repositoryPath: repository,
      checkSubmissionTarget: expect.any(Function),
    });
    const recordsPath = join(scanDir, "validation.json");
    expect(JSON.parse(cli.stdout.text()).validation).toMatchObject({
      status: "incomplete",
      recordsPath,
    });
    expect(await readJson(recordsPath)).toEqual({
      schemaVersion: 1,
      items: items.map((i) => i.record),
    });
    expect(await readFile(join(scanDir, "validation.md"), "utf8")).toContain(
      "Report for occ_0",
    );
    if (configured === "unknown") {
      expect(cli.stderr.text()).toContain(
        "scan.validation.provider to continuum",
      );
      expect(cli.stderr.text()).toContain("validate --scan");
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
  const cli = createCliTest(main);
  expect(
    await cli.runCli(
      ["scan", "--validate=false", ".", "-c", file, "--json"],
      deps,
    ),
  ).toBe(0);
  expect(JSON.parse(cli.stdout.text()).validation).toBeUndefined();
});
