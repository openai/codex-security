import { fixtureGit } from "./support/git-fixture.mjs";
import assert from "node:assert/strict";
import { hash } from "node:crypto";
import {
  chmod,
  mkdir,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { delimiter, join } from "node:path";
import { test, type TestContext } from "node:test";
import { bundledMcpDefine, importSource as bundle } from "./import-module.ts";
import { installedPlugin, viaCli } from "./support/commands.ts";
import { finding as draftFinding } from "./scan-draft-fixture.ts";
import { readJson, writeJson } from "./support/json.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";
import { asRecord } from "../src/record.ts";
import type * as Host from "../src/validation-provider.js";

const plugin = join(import.meta.dirname, "../..");
const runtime = join(import.meta.dirname, "../../../../sdk/typescript");
function importSource(path: string) {
  return bundle(path, {
    define: {
      __dirname: JSON.stringify(join(installedPlugin, "mcp")),
      ...bundledMcpDefine("helpers"),
    },
    alias: {
      "#validation-runtime": join(runtime, "src/plugin-validation.ts"),
    },
  });
}

const {
  bindValidationProviderConfiguration,
  readCompletedValidation,
  validateCompletedScan,
  validationCompletionText,
  withAssignedAssessment,
} = (await importSource("src/validation-provider.ts")) as typeof Host;

const { deriveFindingIdentity } = await importSource("src/contract-values.ts");
const configuration = {
  provider: "continuum",
  continuum: { environment_id: "example" },
};

type Resolver = NonNullable<Parameters<typeof validateCompletedScan>[1]>;

function findingId(value: unknown) {
  const id = asRecord(value)?.occurrenceId;
  assert(typeof id === "string");
  return id;
}

async function validationRoot(t: TestContext) {
  const root = await temporaryDirectory("plugin-validation-");
  const oldState = process.env.CODEX_SECURITY_STATE_DIR;
  process.env.CODEX_SECURITY_STATE_DIR = join(root, "state");
  t.after(async () => {
    if (oldState === undefined) delete process.env.CODEX_SECURITY_STATE_DIR;
    else process.env.CODEX_SECURITY_STATE_DIR = oldState;
    await rm(root, { recursive: true, force: true });
  });
  return root;
}

async function sealedScan(
  scanDir: string,
  targetPath: string,
  scanId: string,
  count = 1,
) {
  const example = join(plugin, "examples/completed-scan");
  const document = await readJson(example, "findings.json");
  const manifest = await readJson(example, "scan-manifest.json");
  const first = document.findings[0];
  const members = Array.from({ length: count }, (_, index) => ({
    ...first,
    ...deriveFindingIdentity(
      scanId,
      manifest.scan.target.targetId,
      first.ruleId,
      { anchor: `item-${index + 1}` },
    ),
  }));
  const ids: string[] = members.map((member) => member.occurrenceId);
  const findings = JSON.stringify({ ...document, scanId, findings: members });
  manifest.scan.id = scanId;
  manifest.scan.artifacts[0].sha256 = hash("sha256", findings);
  const seal = JSON.stringify(manifest);
  await writeFile(join(scanDir, "scan-manifest.json"), seal);
  await writeFile(join(scanDir, "findings.json"), findings);
  return {
    scan: {
      scanId,
      targetPath,
      scanDir,
      progress: { status: "complete" },
      sealManifestDigest: "sha256:" + hash("sha256", seal),
    },
    findings,
    ids,
  };
}

test("plugin completion cannot bind paid Tenzai validation", async (t) => {
  await validationRoot(t);
  await assert.rejects(
    bindValidationProviderConfiguration(
      "scan",
      {
        provider: "tenzai",
        tenzai: {
          application_id: "30000000-0000-4000-8000-000000000001",
          target_url: "https://staging.example.test/",
        },
      },
      true,
    ),
    /validate --scan/,
  );
});

test("packaged and source-only runtimes read the same assessment version and home", async () => {
  const standalone = await import("../src/standalone-validation.ts");
  const oldState = process.env.CODEX_SECURITY_STATE_DIR;
  const oldHome = process.env.CODEX_HOME;
  const home = await temporaryDirectory("plugin-provider-home-");
  try {
    delete process.env.CODEX_SECURITY_STATE_DIR;
    process.env.CODEX_HOME = home;
    await bindValidationProviderConfiguration("selected", configuration, true);
    const { scan } = await sealedScan(home, home, "selected", 0);
    await validateCompletedScan(scan, () => ({
      async validate() {
        throw new Error("Unexpected assessment.");
      },
      name: "fixture",
      version: "1",
    }));
    const state = join(home, "state", "plugins", "codex-security");
    assert.equal(standalone.codexSecurityStateDirectory(), state);
    assert.deepEqual(
      await readJson(state, "validation-providers", "selected.json"),
      configuration,
    );
    const saved = await readJson(
      state,
      "validation-providers",
      "selected.json.result",
    );
    assert.equal(standalone.continuumAssessmentVersion, saved.schemaVersion);
  } finally {
    if (oldState !== undefined) process.env.CODEX_SECURITY_STATE_DIR = oldState;
    if (oldHome === undefined) delete process.env.CODEX_HOME;
    else process.env.CODEX_HOME = oldHome;
    await rm(home, { recursive: true, force: true });
  }
});

test("assigned remediation strips a finding's self-reported verdict", async () => {
  const pending = {
    occurrenceId: "finding",
    remediationState: { pendingAction: "apply" },
  };
  const forged = {
    ...pending,
    continuumAssessment: { provider: "continuum", verdict: "EXPLOITABLE" },
    validationAssessments: [{ provider: "tenzai", verdict: "CONFIRMED" }],
  };
  const context = await withAssignedAssessment({
    scan: { findings: [forged] },
  });
  assert.deepEqual(context.scan, { findings: [pending] });
});

test("unconfigured plugin scans never invoke a validation provider", async (t) => {
  await validationRoot(t);
  let calls = 0;
  const result = await validateCompletedScan(
    { scanId: "unconfigured-fixture" },
    () => {
      calls++;
      throw new Error("unexpected provider");
    },
  );
  assert.equal(result, undefined);
  assert.equal(validationCompletionText(result), "");
  assert.equal(calls, 0);
});

test("outdated findings and their unfinished siblings refresh only on explicit completion", async (t) => {
  const root = await validationRoot(t);
  const directory = join(root, "state", "validation-providers");
  const repositoryPath = root;
  const { scan, ids } = await sealedScan(root, root, "upgrade", 2);
  const path = join(directory, "upgrade.json");
  await bindValidationProviderConfiguration(scan.scanId, configuration, true);
  const record = {
    itemId: ids[0],
    verdict: "EXPLOITABLE",
    claimMatch: "unknown",
    resultScope: "finding",
    severityBefore: "high",
    severityAfter: "high",
  };
  const old = JSON.stringify({
    schemaVersion: 6,
    configuration,
    repositoryPath,
    records: { schemaVersion: 1, items: [record] },
    result: {
      provider: "continuum",
      findings: ids.length,
      status: "incomplete",
      report: "Legacy regrade",
      summary: "Legacy regrade",
    },
    retry: [{ record, report: "Legacy regrade" }, { unavailable: "timeout" }],
  });
  await writeFile(path + ".result", old);
  const read = await readCompletedValidation(scan);
  assert.equal(read?.status, "outdated");
  assert.equal(read?.items, undefined);
  assert.equal(read?.retryable, true);
  assert.doesNotMatch(validationCompletionText(read), /Legacy regrade/);
  assert.equal(await readFile(path + ".result", "utf8"), old);
  const calls: string[] = [];
  const resolveProvider: Resolver = () => ({
    name: "continuum",
    version: "1",
    async validate(finding: unknown) {
      calls.push(findingId(finding));
      return {
        disposition: "reportable",
        report: "Current assessment",
        provenance: { provider: "continuum", providerVersion: "1" },
      };
    },
  });
  const refreshed = await validateCompletedScan(scan, resolveProvider);
  assert.deepEqual(calls, ids);
  assert.equal(refreshed?.status, "complete");
  assert.doesNotMatch(String(refreshed?.report), /Legacy regrade/);
  assert.equal((await readCompletedValidation(scan))?.status, "complete");
  await validateCompletedScan(scan, resolveProvider);
  assert.deepEqual(calls, ids);
  const current = await readJson(path + ".result");
  delete current.retry;
  await writeJson(path + ".result", current);
  assert.equal((await readCompletedValidation(scan))?.status, "outdated");
});

test("explicit completion retries pending assessments and preserves terminal results and sealed artifacts", async (t) => {
  const root = await validationRoot(t);
  const repository = join(root, "repository");
  const scanDir = join(root, "scan");
  await mkdir(repository);
  await mkdir(scanDir);
  const { scan, findings, ids } = await sealedScan(
    scanDir,
    repository,
    "synthetic-scan",
    2,
  );
  await bindValidationProviderConfiguration(scan.scanId, configuration, true);
  const calls: string[] = [];
  const resolveProvider: Resolver = () => ({
    name: "continuum",
    version: "1",
    async validate(finding: unknown, context: { repositoryPath: string }) {
      const id = findingId(finding);
      const failed = id === ids[1];
      const retry = calls.includes(id);
      calls.push(id);
      assert.equal(context.repositoryPath, repository);
      if (failed && !retry) throw new Error("transport unavailable");
      return {
        disposition: failed ? "deferred" : "reportable",
        report: failed
          ? "Validation failed"
          : "High → Critical, internet-exposed (GRAPH)",
        unavailable: failed ? "Validation failed" : undefined,
        provenance: {
          provider: "continuum",
          providerVersion: "1",
          validatedAt: "2026-01-01",
        },
        record: {
          itemId: id,
          provider: "continuum",
          verdict: failed ? "UNCERTAIN" : "EXPLOITABLE",
          terminalStatus: failed ? "FAILED" : "COMPLETED",
          severityBefore: "high",
          severityAfter: failed ? "high" : "critical",
          reasons: [
            {
              basis: "GRAPH" as const,
              reason: "Detailed synthetic context.",
            },
          ],
          claimMatch: failed ? "unknown" : "on_target",
          freshness: { stale: false, reasons: [] },
        },
      };
    },
  });
  // Concurrent completion calls share even a retryable outcome.
  const [result, waiter] = await Promise.all([
    validateCompletedScan(scan, resolveProvider),
    validateCompletedScan(scan, resolveProvider),
  ]);
  assert.deepEqual(waiter, result);
  assert.equal(result?.status, "incomplete");
  assert.equal(result?.retryable, true);
  assert.match(
    validationCompletionText(result),
    /complete_codex_security_scan/,
  );
  assert.match(String(result?.report), /High → Critical/);
  assert.match(validationCompletionText(result), /high → critical/i);
  assert.match(validationCompletionText(result), /GRAPH/);
  assert.match(validationCompletionText(result), /transport unavailable/);
  assert.match(validationCompletionText(result), /validation\.md/);
  assert.match(String(result?.report), /transport unavailable/);
  assert.equal(
    await readFile(join(scanDir, "findings.json"), "utf8"),
    findings,
  );
  const saved = await readJson(String(result?.recordsPath));
  assert.equal(saved.items.length, 1);
  assert.equal(saved.items[0].reasons[0].reason, "Detailed synthetic context.");
  // A reordered retry must never reuse another occurrence's terminal result.
  const path = join(
    root,
    "state",
    "validation-providers",
    scan.scanId + ".json.result",
  );
  const original = await readJson(path);
  const [terminal, pending] = original.retry;
  assert.equal(pending.occurrenceId, ids[1]);

  const dispute = (fields: Record<string, string | undefined>) => ({
    issue: { record: { ...terminal.record, issueArn: "issue", ...fields } },
  });
  for (const retry of [
    // A legacy transport failure has no ID. Only the swapped record reveals the mismatch.
    [{ ...pending, occurrenceId: undefined }, terminal],
    [{ ...terminal, record: undefined }, pending],
    [terminal, { ...pending, occurrenceId: ids[0] }],
    [{ ...terminal, disputes: dispute({ findingArn: "other" }) }, pending],
    [
      { ...terminal, disputes: dispute({ submittedAt: "2026-01-01" }) },
      pending,
    ],
    [{ ...terminal, disputes: dispute({ issueArn: undefined }) }, pending],
    [terminal, { ...pending, disputes: dispute({}) }],
  ]) {
    await writeJson(path, { ...original, retry });
    const before = await readFile(path, "utf8");
    const rejected = await validateCompletedScan(scan, resolveProvider);
    assert.equal(rejected?.status, "failed");
    assert.match(String(rejected?.message), /sealed findings/);
    assert.deepEqual(calls, ids);
    assert.equal(await readFile(path, "utf8"), before);
  }
  await writeJson(path, original);
  // Rejoining cannot replace the selected provider.
  await bindValidationProviderConfiguration(
    scan.scanId,
    { provider: "different" },
    false,
  );
  await writeFile(join(scanDir, "validation.md"), "Fabricated negative result");
  await writeJson(join(scanDir, "validation.json"), {
    findings: 0,
    items: [],
    summary: "Fabricated negative result",
  });
  const read = await readCompletedValidation(scan);
  assert.equal(read?.retryable, true);
  assert.deepEqual(read?.items, saved.items);
  assert.deepEqual(calls, ids);
  assert.match(
    await readFile(join(scanDir, "validation.md"), "utf8"),
    /Fabricated/,
  );
  // Every new attempt uses exactly the bytes sealed at completion.
  await writeFile(join(scanDir, "findings.json"), findings + "\n");
  assert.equal(
    (await validateCompletedScan(scan, resolveProvider))?.status,
    "failed",
  );
  assert.deepEqual(calls, ids);
  assert.deepEqual((await readCompletedValidation(scan))?.items, saved.items);
  await writeFile(join(scanDir, "findings.json"), findings);
  const [cached, joined] = await Promise.all([
    validateCompletedScan(scan, resolveProvider),
    validateCompletedScan(scan, resolveProvider),
  ]);
  assert.deepEqual(cached, joined);
  assert.deepEqual(calls, [...ids, ids[1]]);
  assert.equal(cached?.status, "incomplete");
  assert.equal(cached?.retryable, undefined);
  assert.match(validationCompletionText(cached), /FAILED/);
  const { items } = await readJson(String(cached?.recordsPath));
  assert.deepEqual(
    items.map((item: { verdict: string }) => item.verdict),
    ["EXPLOITABLE", "UNCERTAIN"],
  );
  assert.deepEqual((await readCompletedValidation(scan))?.items, items);
  // A terminal cache has no retry list left to check against the scan.
  const terminalCache = await readJson(path);
  await writeJson(path, { ...terminalCache, sealManifestDigest: "other-seal" });
  assert.equal((await readCompletedValidation(scan))?.status, "failed");
  assert.equal(
    (await validateCompletedScan(scan, resolveProvider))?.status,
    "failed",
  );
  assert.deepEqual(calls, [...ids, ids[1]]);
  assert.equal(terminalCache.sealManifestDigest, scan.sealManifestDigest);
  await writeJson(path, terminalCache);
  assert.equal(cached?.findings, 2);
  assert.doesNotMatch(validationCompletionText(cached), /Fabricated/);
  assert.match(
    await readFile(join(scanDir, "validation.md"), "utf8"),
    /High → Critical/,
  );
});

test("a conflicting rejoin blocks automatic upload by the original caller", async (t) => {
  const root = await validationRoot(t);
  const enabled = {
    ...configuration,
    continuum: { ...configuration.continuum, include_local_validation: true },
  };
  const resolveProvider = t.mock.fn(() => {
    throw new Error("unexpected upload");
  });
  for (const mode of ["standard", "deep"] as const) {
    const { scan } = await sealedScan(root, root, mode);
    const file = join(root, "project.json");
    const selection = { file, target: root, mode };
    await bindValidationProviderConfiguration(scan.scanId, enabled, true);
    await writeJson(file, { scan: { mode, validation: enabled } });
    assert.equal(
      await bindValidationProviderConfiguration(
        scan.scanId,
        enabled,
        false,
        selection,
      ),
      undefined,
    );
    // A scan-ID-only recovery keeps the original grant without reading the file.
    await rm(file);
    assert.equal(
      await bindValidationProviderConfiguration(scan.scanId, enabled, false),
      undefined,
    );
    await writeJson(file, { scan: { mode, validation: configuration } });
    const notice = await bindValidationProviderConfiguration(
      scan.scanId,
      enabled,
      false,
      selection,
    );
    assert.match(String(notice), /Automatic Continuum validation is disabled/);
    // Neither a detached original caller nor later recovery can reuse the old grant.
    await bindValidationProviderConfiguration(scan.scanId, enabled, true);
    const result = await validateCompletedScan(scan, resolveProvider);
    assert.equal(result?.status, "failed");
    assert.equal(result?.message, notice);
    assert.deepEqual(await readCompletedValidation(scan), result);
  }
  assert.equal(resolveProvider.mock.callCount(), 0);
});

test("only the selected completed scan can start a validation batch", async (t) => {
  const root = await validationRoot(t);
  const { scan } = await sealedScan(root, root, "sealed");
  await bindValidationProviderConfiguration(scan.scanId, configuration, true);
  await bindValidationProviderConfiguration("other", configuration, true);
  const resolveProvider = t.mock.fn(() => {
    throw new Error("unexpected batch");
  });
  for (const change of [
    { sealManifestDigest: undefined },
    { sealManifestDigest: "sha256:" + "0".repeat(64) },
    { scanId: "other" },
    { progress: { status: "running" } },
  ]) {
    const result = await validateCompletedScan(
      { ...scan, ...change },
      resolveProvider,
    );
    assert.equal(result?.status, "failed");
  }
  await validateCompletedScan(scan, resolveProvider, AbortSignal.abort());
  assert.equal(resolveProvider.mock.callCount(), 0);
  assert.equal(await readCompletedValidation(scan), undefined);
});

test("compact completion attributes reachability and verdicts to issues", async (t) => {
  const scanDir = await validationRoot(t);
  const { scan, ids } = await sealedScan(scanDir, scanDir, "issue-scan", 3);
  const cases = [
    [true, "reachable from attacker"],
    [false, "not reachable from attacker"],
    [undefined, "unknown"],
  ] as const;
  await bindValidationProviderConfiguration(scan.scanId, configuration, true);
  const result = await validateCompletedScan(scan, () => ({
    name: "fake",
    version: "1",
    async validate(finding: unknown) {
      const occurrenceId = findingId(finding);
      const [reachable] = cases[ids.indexOf(occurrenceId)];
      return {
        disposition: "reportable" as const,
        report: "Synthetic issue-level result",
        provenance: {
          provider: "fake",
          providerVersion: "1",
          validatedAt: "2026-01-01",
        },
        record: {
          itemId: occurrenceId,
          provider: "fake",
          verdict: "EXPLOITABLE",
          severityBefore: "high",
          severityAfter: "high",
          providerSeverity: "critical",
          resultScope: "issue" as const,
          issueFindingCount: 2,
          joinedValidatedIssue: true,
          reachableFromAttacker: reachable,
          claimMatch: "unknown" as const,
          reasons: [
            {
              basis: "FINDING" as const,
              reason:
                "Basis: FINDING — reachableFromAttacker: true (Reported public route).",
            },
          ],
          freshness: {
            stale: true,
            reasons: ["Evidence predates submission."],
          },
        },
      };
    },
  }));
  const completion = validationCompletionText(result);
  assert.match(completion, /Codex severity high retained/);
  assert.match(completion, /Findings in issue: 2\./);
  assert.match(
    completion,
    /Issue-level verdict: EXPLOITABLE; issue severity: critical/,
  );
  assert.match(completion, /Not individually validated/);
  for (const [index, [, expected]] of cases.entries()) {
    const line = completion
      .split("\n")
      .find((text) => text.includes(ids[index]));
    assert.ok(line, ids[index]);
    assert.ok(line.includes(`Issue reachability: ${expected}.`), line);
  }
  assert.match(completion, /Context: Basis: FINDING/);
  assert.match(completion, /joined an issue Continuum had already validated/);
  assert.doesNotMatch(completion, /high → critical/);
  const { items } = await readJson(scanDir, "validation.json");
  assert.deepEqual(
    items.map(
      (r: {
        itemId: string;
        resultScope: string;
        issueFindingCount: number;
      }) => [r.itemId, r.resultScope, r.issueFindingCount],
    ),
    ids.map((id) => [id, "issue", 2]),
  );
});

test("model-authored supplemental files cannot impersonate provider results or disclose symlink targets", async (t) => {
  const root = await validationRoot(t);
  const scanDir = join(root, "scan");
  await mkdir(scanDir);
  const privatePath = join(root, "private.txt");
  const marker = "HOST_ONLY_SYNTHETIC_CONTENT";
  await writeJson(privatePath, { items: [], summary: marker });
  const privateBefore = await readFile(privatePath, "utf8");
  const scanId = "untrusted-output";
  const { scan, findings } = await sealedScan(scanDir, root, scanId);
  await bindValidationProviderConfiguration(scanId, configuration, true);
  const reportPath = join(scanDir, "validation.md");
  const recordsPath = join(scanDir, "validation.json");
  await writeFile(reportPath, marker);
  await writeJson(recordsPath, { findings: 0, items: [], summary: marker });
  let calls = 0;
  const provider = () => ({
    name: "fake",
    version: "1",
    async validate() {
      calls++;
      return {
        disposition: "reportable" as const,
        report: "Synthetic provider assessment",
        provenance: {
          provider: "fake",
          providerVersion: "1",
          validatedAt: "2026-01-01",
        },
      };
    },
  });
  assert.equal(await readCompletedValidation(scan), undefined);
  for (const output of ["forged files", "symlinks"]) {
    if (output === "symlinks") {
      for (const file of [reportPath, recordsPath]) {
        await rm(file);
        await symlink(privatePath, file);
      }
    }
    const result = await validateCompletedScan(scan, provider);
    assert.equal(result?.status, "complete");
    assert.equal(result?.findings, 1);
    assert.equal(calls, 1);
    assert.doesNotMatch(JSON.stringify(result), new RegExp(marker));
    assert.match(
      await readFile(reportPath, "utf8"),
      /Synthetic provider assessment/,
    );
    assert.equal((await readJson(recordsPath)).findings, 1);
    assert.equal(await readFile(privatePath, "utf8"), privateBefore);
    assert.equal(
      await readFile(join(scanDir, "findings.json"), "utf8"),
      findings,
    );
  }
});

test("rejoining Deep Scan recovers an interrupted binding from saved setup", async (t) => {
  const { WorkbenchDeepScanStore } = await importSource(
    "src/deep-scan/store.ts",
  );
  const { runWorkbench } = await importSource("src/workbench-client.ts");
  const root = await validationRoot(t);
  const state = join(root, "state");
  const input = {
    targetPath: join(root, "repository"),
    threadId: "snapshot-owner",
    scanRoot: join(root, "scans"),
    projectConfigPath: join(root, "selected.json"),
  };
  await mkdir(input.targetPath);
  await writeFile(
    join(input.targetPath, "fixture.ts"),
    "console.log('fixture');\n",
  );
  await writeJson(input.projectConfigPath, {
    scan: { validation: configuration },
  });
  const store = new WorkbenchDeepScanStore(viaCli(runWorkbench));
  const { scanId } = await store.begin(input);
  const binding = join(state, "validation-providers", scanId + ".json");
  // Simulate a host exit after registration but before writing the binding.
  await rm(input.projectConfigPath);
  for (const selection of [
    input,
    { scanId, threadId: input.threadId, scanRoot: input.scanRoot },
  ]) {
    await rm(binding);
    const joined = await new WorkbenchDeepScanStore(viaCli(runWorkbench)).begin(
      selection,
    );
    assert.equal(joined.scanId, scanId);
    assert.deepEqual(await readJson(binding), configuration);
  }
});

test("batch transport failure is supplemental, not a scan completion failure", async (t) => {
  const root = await validationRoot(t);
  const { scan } = await sealedScan(root, root, "batch-scan", 2);
  await bindValidationProviderConfiguration(scan.scanId, configuration, true);
  const result = await validateCompletedScan(scan, () => ({
    name: "fake",
    version: "1",
    async validate() {
      throw new Error("batch expected");
    },
    async validateBatch() {
      throw new Error("offline");
    },
  }));
  assert.equal(result?.status, "complete");
  assert.equal(result?.findings, 2);
  assert.match(String(result?.report), /offline/);
});

test("plugin adapter resolves a second AWS launcher through the bundled helper", async (t) => {
  const root = await validationRoot(t);
  const repository = join(root, "repository");
  const bin = join(root, "bin");
  const aliases = join(root, "aliases");
  await Promise.all([mkdir(repository), mkdir(bin), mkdir(aliases)]);
  const name = process.platform === "win32" ? "aws.exe" : "aws";
  const aws = join(bin, name);
  await writeFile(aws, "", { mode: 0o755 });
  await symlink(aws, join(aliases, name), "file");
  const { prepareContinuumAws } = await importSource(
    join(runtime, "src/continuum-aws.ts"),
  );
  const launch = await prepareContinuumAws(repository, {
    HOME: root,
    USERPROFILE: root,
    PATH: [bin, aliases].join(delimiter),
  });
  assert.equal(launch.executable, aws);
});

test(
  "plugin adapter resumes a receipt-backed scan with a fake AWS process",
  { skip: process.platform === "win32" },
  async () => {
    const root = await temporaryDirectory("plugin-aws-process-");
    const oldState = process.env.CODEX_SECURITY_STATE_DIR;
    const oldPath = process.env.PATH;
    process.env.CODEX_SECURITY_STATE_DIR = join(root, "state");
    try {
      const repository = join(root, "repository");
      const bin = join(root, "bin");
      fixtureGit(root, ["init", "-q", repository]);
      fixtureGit(repository, [
        "remote",
        "add",
        "origin",
        "https://github.com/example/project",
      ]);
      await mkdir(bin);
      const aws = join(bin, "aws");
      await writeFile(
        aws,
        `#!/bin/sh
case "$2" in
get-environment) printf '{"environmentArn":"arn:aws:continuum:us-east-1:123456789012:environments/example","configuration":{"codeConfiguration":{"sourceConfiguration":{"repositorySources":[{"integrationId":"demo","repository":"example/project"}]}}}}' ;;
get-integration) printf '{"integrationType":"GITHUB"}' ;;
create-code-finding)
  [ ! -f "$0.created" ] || exit 1
  touch "$0.created"
  printf '{"findingId":"fixture","findingArn":"arn:aws:continuum:us-east-1:123456789012:environments/example/code-findings/fixture"}' ;;
get-code-finding)
  [ -f "$0.ready" ] || exit 1
  printf '{"findingId":"fixture","findingArn":"arn:aws:continuum:us-east-1:123456789012:environments/example/code-findings/fixture","status":"DISCARDED","discardReason":"fixture rejection"}' ;;
*) exit 1 ;;
esac
`,
      );
      await chmod(aws, 0o755);
      // A second AWS installation can be an alias. Inspecting it must
      // still find the helper bundled with the plugin adapter.
      const aliases = join(root, "aliases");
      await mkdir(aliases);
      await symlink(aws, join(aliases, "aws"));
      process.env.PATH = [bin, aliases, oldPath].join(delimiter);
      const { runWorkbench } = await importSource("src/workbench-client.ts");
      const { createScanArtifactContext } = await importSource(
        "src/artifact-context.ts",
      );
      const { recordCodexSecurityScanDraftViaWorkbench } = await importSource(
        "src/artifact-scan-draft.ts",
      );
      const source = join(repository, "app.ts");
      await writeFile(source, "// synthetic source\n");
      fixtureGit(repository, ["add", "app.ts"]);
      fixtureGit(repository, ["commit", "-qm", "fixture"]);
      const scanDir = join(root, "scan");
      await mkdir(scanDir, { mode: 0o700 });
      const { scanId } = await runWorkbench([
        "register-cli-scan",
        "--repository",
        repository,
        "--scan-dir",
        scanDir,
        "--recipe-json",
        JSON.stringify({
          config: {},
          mode: "standard",
          repository,
          target: { kind: "repository", paths: [] },
        }),
      ]);
      const context = await createScanArtifactContext(scanId, runWorkbench, {
        requireRunning: true,
      });
      await recordCodexSecurityScanDraftViaWorkbench(
        context,
        {
          scanId,
          complete: true,
          findings: [draftFinding("example", "app.ts")],
          reviewState: {
            completeness: "complete",
            surfaces: [],
            explicitExclusions: [],
            deferred: [],
          },
        },
        runWorkbench,
      );
      const { scan } = await runWorkbench([
        "complete-scan",
        "--scan-id",
        scanId,
      ]);
      await bindValidationProviderConfiguration(scanId, configuration, true);
      await writeFile(source, "// edited source\n");
      const changed = await validateCompletedScan(scan);
      assert.equal(changed?.status, "incomplete", JSON.stringify(changed));
      await assert.rejects(readFile(aws + ".created"), { code: "ENOENT" });
      await writeFile(source, "// synthetic source\n");
      const pending = await validateCompletedScan(scan);
      assert.equal(pending?.retryable, true, JSON.stringify(pending));
      await assert.doesNotReject(
        readFile(aws + ".created"),
        String(pending?.report),
      );
      // Reproduce the previous aggregate cache format on plugin upgrade.
      const cachePath = join(
        root,
        "state",
        "validation-providers",
        scanId + ".json.result",
      );
      const cache = await readJson(cachePath);
      delete cache.schemaVersion;
      delete cache.retry;
      delete cache.result.retryable;
      cache.result.status = "complete";
      await writeJson(cachePath, cache);
      await writeFile(aws + ".ready", "");
      await writeFile(source, "// edited source\n");
      assert.equal((await readCompletedValidation(scan))?.status, "outdated");
      const result = await validateCompletedScan(scan);
      assert.equal(result?.status, "complete", String(result?.report));
      assert.equal(result?.retryable, undefined);
      assert.match(String(result?.report), /DISCARDED/);
      assert.match(String(result?.report), /fixture rejection/);
      assert.match(validationCompletionText(result), /fixture rejection/);
    } finally {
      if (oldState === undefined) delete process.env.CODEX_SECURITY_STATE_DIR;
      else process.env.CODEX_SECURITY_STATE_DIR = oldState;
      if (oldPath === undefined) delete process.env.PATH;
      else process.env.PATH = oldPath;
      await rm(root, { recursive: true, force: true });
    }
  },
);
