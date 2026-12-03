import { execFileSync } from "node:child_process";
import { resolveCodexProfile } from "../src/config.js";
import { createHash, randomUUID } from "node:crypto";
import { mkdirSync, renameSync, writeFileSync } from "node:fs";
import {
  chmod,
  cp,
  mkdir,
  readFile,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join, resolve } from "node:path";
import type { ThreadEvent } from "@openai/codex-sdk";
import type { ScanActivity } from "../src/scan-activity.js";
import type { ScanSessionEvent } from "../src/cost.js";
import {
  appendRecord,
  appendRecords,
  basicUsage,
  completedMessage,
  legacyMessage,
  legacyUsageRecord,
  progressMarker,
  responseMessage,
  writeSession,
} from "./support/usage-rollout.js";
import Ajv2020 from "ajv/dist/2020.js";
import { afterEach, describe, expect, mock, spyOn, test } from "bun:test";
import {
  runCustomValidation,
  type CustomValidationResult,
} from "../src/custom-validation.js";
import {
  customDiscoveryPrompt,
  customValidationConfig,
} from "../src/custom-validation-prompt.js";
import {
  ContractValidationError,
  DiffTarget,
  type CoverageDocument,
  type FindingsDocument,
  type ScanManifest,
  type ScanProgress,
} from "../src/index.js";
import { createMarketplace, resolveCodexCommand } from "../src/runtime.js";
import { copyCompletedScanFixture, PLUGIN_ROOT } from "./plugin-root.js";
import { runWorkbench } from "../src/runtime.js";
import { TestClient } from "./support/api-client.js";
import { completedEvents, preparedRuntime } from "./support/api-events.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { readJson as json, jsonLines } from "./support/json.js";
import { rejecting } from "./support/errors.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import { observeFile, renameOpenPath } from "./support/observe-file.js";
import { readReviewState } from "./support/review-state.js";
import { assessment, intake } from "./support/discovery-fixtures.js";

const { cleanup, temporaryDirectory } = createApiTestFixtures();
const resultName = "artifacts/custom-validation/results.json";
afterEach(cleanup);

async function save(path: string, value: unknown) {
  await writeFile(path, JSON.stringify(value));
}

async function draft(scanDir: string, scanId: string, count = 1, diff = false) {
  await copyCompletedScanFixture(scanDir);
  const manifest = await json<ScanManifest>(
    join(scanDir, "scan-manifest.json"),
  );
  const { artifacts: _artifacts, ...scan } = manifest.scan;
  scan.id = scanId;
  scan.target.kind = diff ? "git_diff" : "directory_snapshot";
  scan.scope.validationMode = "custom_pending";
  await save(join(scanDir, "scan-manifest.json"), { ...manifest, scan });
  const findings = await json<FindingsDocument>(join(scanDir, "findings.json"));
  const original = findings.findings[0]!;
  findings.scanId = scanId;
  findings.findings = Array.from({ length: count }, (_, index) => ({
    ...structuredClone(original),
    identity: { anchor: `fixture-${index}` },
    title: `Fixture ${index}`,
    extensions: { customValidationSurfaceIds: [`surface-${index}`] },
  }));
  await save(join(scanDir, "findings.json"), findings);
  const coverage = await json<CoverageDocument>(join(scanDir, "coverage.json"));
  coverage.scanId = scanId;
  coverage.mode = diff ? "diff" : "repository";
  coverage.inventoryStrategy = diff ? "diff" : "directory";
  coverage.surfaces = findings.findings.map((finding, index) => ({
    id: `surface-${index}`,
    label: finding.title,
    disposition: "reported",
    receiptRefs: [],
  }));
  if (count === 0)
    coverage.surfaces.push({
      id: "reviewed",
      label: "Reviewed source",
      disposition: "no_issue_found",
      receiptRefs: [],
    });
  await save(join(scanDir, "coverage.json"), coverage);
  await rm(join(scanDir, "report.md"), { force: true });
  return findings;
}

async function publishDraft(
  scanDir: string,
  scanId: string,
  workbench: (args: readonly string[]) => Promise<Record<string, unknown>>,
  complete?: boolean,
) {
  const manifest = await json<ScanManifest>(
    join(scanDir, "scan-manifest.json"),
  );
  const findings = await json<FindingsDocument>(join(scanDir, "findings.json"));
  const coverage = await json<CoverageDocument>(join(scanDir, "coverage.json"));
  const staged = {
    manifest: {
      scan: {
        target: manifest.scan.target,
        scope: manifest.scan.scope,
        ...(complete === undefined ? {} : { complete }),
      },
    },
    findings: {
      findings: findings.findings.map(
        ({
          findingId: _id,
          occurrenceId: _occurrence,
          fingerprints: _fingerprints,
          ...finding
        }) => finding,
      ),
    },
    coverage: {
      inventoryStrategy: coverage.inventoryStrategy,
      surfaces: coverage.surfaces,
      explicitExclusions: coverage.explicitExclusions,
      deferred: coverage.deferred,
    },
  };
  await mkdir(join(scanDir, "drafts"), { recursive: true });
  const draftPath = join(scanDir, "drafts", `${scanId}.json`);
  await save(draftPath, staged);
  expect(
    await workbench([
      "write-scan-draft",
      "--scan-id",
      scanId,
      "--draft-path",
      draftPath,
    ]),
  ).toMatchObject({ scanId, status: "draft_written" });
}

function result(
  ...dispositions: CustomValidationResult["validations"][number]["validation"]["disposition"][]
): CustomValidationResult {
  return {
    status: "complete",
    reason: null,
    validations: dispositions.map((disposition, index) => ({
      candidateId: `candidate-${index + 1}`,
      validation: {
        disposition,
        method: "integration test",
        confidence: "medium",
        confidence_rationale: "The test exercised the selected path.",
        rubric: "Check the protected operation.",
        evidence: ["The test returned the observed result."],
        counterevidence_or_proof_gap:
          disposition === "deferred"
            ? "The required service was unavailable."
            : "",
        remaining_uncertainty: "",
        artifact_paths: [],
      },
      severity: null,
      impact: null,
    })),
  };
}

async function fixture(count = 1) {
  const root = await temporaryDirectory();
  const scanDir = join(root, "scan");
  await mkdir(scanDir, { mode: 0o700 });
  const scanId = randomUUID();
  const findings = await draft(scanDir, scanId, count);
  return {
    root,
    repository: root,
    target: { kind: "repository" as const, paths: [] },
    scanDir,
    scanId,
    findings,
    pluginRoot: PLUGIN_ROOT,
    prompt: "Run the selected fixture workflow.",
    signal: new AbortController().signal,
  };
}

test("a focused dependency review sees no original candidates and enters the same validation set", async () => {
  const f = await fixture();
  const repository = await temporaryDirectory();
  await writeFile(join(repository, "handler.ts"), "decode(frame)");
  await writeFile(join(repository, "lock.json"), "{}");
  const stages: string[] = [];
  await runCustomValidation({
    ...f,
    repository,
    target: { kind: "paths", paths: ["handler.ts"] },
    discovery: { dependencies: intake },
    async run(prompt, _schema, stage) {
      stages.push(stage ?? "validation");
      if (stage === "dependency") {
        expect(prompt).toContain("CVE-2099-44001");
        expect(prompt).not.toContain("Fixture 0");
        expect(prompt).not.toContain(f.pluginRoot);
        const answer = assessment();
        answer.locations.push({ path: "lock.json", startLine: 1 });
        return JSON.stringify({ assessments: [answer] });
      }
      const validated = result("reportable", "reportable");
      validated.validations[1]!.candidateId = "dependency-1";
      return JSON.stringify(validated);
    },
  });
  expect(stages).toEqual(["dependency", "validation"]);
  const saved = await json<FindingsDocument>(join(f.scanDir, "findings.json"));
  expect(saved.findings).toHaveLength(2);
  expect(saved.findings[1]!.locations).toEqual([
    { path: "handler.ts", startLine: 1 },
  ]);
  expect(saved.findings[1]!.provenance).toMatchObject({
    dependency: { advisoryId: "CVE-2099-44001" },
  });
  expect(
    await readFile(
      join(f.scanDir, "artifacts/custom-validation/discovery.json"),
      "utf8",
    ),
  ).toContain("lock.json");
});

test("a matching dependency review corroborates a semantic draft before IDs are assigned", async () => {
  const f = await fixture();
  const repository = await temporaryDirectory();
  await writeFile(join(repository, "handler.ts"), "decode(frame)");
  const {
    findingId: _id,
    occurrenceId: _occurrence,
    fingerprints: _fingerprints,
    ...source
  } = f.findings.findings[0]!;
  await save(join(f.scanDir, "findings.json"), {
    ...f.findings,
    findings: [source],
  });
  await runCustomValidation({
    ...f,
    repository,
    discovery: { dependencies: intake },
    async run(_prompt, _schema, stage) {
      if (stage === "dependency") {
        const answer = assessment(source.identity.anchor);
        answer.finding.ruleId = source.ruleId;
        return JSON.stringify({ assessments: [answer] });
      }
      return JSON.stringify(result("reportable"));
    },
  });
  const { findings } = await json<FindingsDocument>(
    join(f.scanDir, "findings.json"),
  );
  expect(findings).toHaveLength(1);
  expect(findings[0]!.title).toBe(source.title);
  expect(findings[0]!.extensions?.["discoveryEvidenceIds"]).toEqual([
    "dependency-1",
  ]);
});

test("supporting evidence alone cannot create an out-of-scope finding", async () => {
  const f = await fixture(0);
  await expect(
    runCustomValidation({
      ...f,
      target: { kind: "paths", paths: ["different.ts"] },
      discovery: { dependencies: intake },
      run: async () => JSON.stringify({ assessments: [assessment()] }),
    }),
  ).rejects.toThrow(/in-scope/);
});

function combined(parentIds: string[]) {
  const answer = assessment("combined");
  answer.finding.title = "Decoded bytes reach the protected writer";
  return {
    rationale: "The writer accepts the decoder output.",
    assessments: [{ ...answer, parentIds }],
  };
}

test.each(["reportable", "suppressed"] as const)(
  "follow-up starts during validation, validates only new findings and links surviving endpoints: %s",
  async (disposition) => {
    const f = await fixture();
    const repository = await temporaryDirectory();
    await writeFile(join(repository, "handler.ts"), "write(decode(frame))");
    const investigating = Promise.withResolvers<void>();
    const stages: string[] = [];
    const parentIds = ["dependency-1", "candidate-1"];
    await runCustomValidation({
      ...f,
      repository,
      discovery: { dependencies: intake, chains: true },
      async run(prompt, _schema, stage) {
        stages.push(stage ?? "validation");
        if (stage === "dependency")
          return JSON.stringify({ assessments: [assessment()] });
        if (stage === "follow-up") {
          investigating.resolve();
          for (const id of parentIds) expect(prompt).toContain(id);
          expect(prompt).not.toContain("integration test");
          return JSON.stringify(combined(parentIds));
        }
        if (prompt.includes("follow-up-candidates.json")) {
          const fresh = result(disposition);
          fresh.validations[0]!.candidateId = "follow-up-1";
          return JSON.stringify(fresh);
        }
        await investigating.promise;
        const originals = result("reportable", "reportable");
        originals.validations[1]!.candidateId = "dependency-1";
        return JSON.stringify(originals);
      },
    });
    expect(stages).toEqual([
      "dependency",
      "validation",
      "follow-up",
      "validation",
    ]);
    const { findings } = await json<FindingsDocument>(
      join(f.scanDir, "findings.json"),
    );
    const [source, dependency, child] = findings;
    expect(findings).toHaveLength(disposition === "reportable" ? 3 : 2);
    for (const parent of [source!, dependency!])
      expect(parent.extensions?.["chainedFindingIds"]).toEqual(
        child ? [child.findingId] : undefined,
      );
    if (child) {
      expect(child.provenance).toMatchObject({ parentCandidateIds: parentIds });
      expect(child.extensions?.["parentFindingIds"]).toEqual([
        dependency!.findingId,
        source!.findingId,
      ]);
    }
    const saved = await json<CustomValidationResult>(
      join(f.scanDir, resultName),
    );
    expect(saved.validations.map((v) => v.candidateId)).toEqual([
      "candidate-1",
      "dependency-1",
      "follow-up-1",
    ]);
  },
);

test("a conditional path can contribute evidence without creating a dangling link", async () => {
  const f = await fixture();
  const repository = await temporaryDirectory();
  await writeFile(join(repository, "handler.ts"), "write(decode(frame))");
  await runCustomValidation({
    ...f,
    repository,
    discovery: { dependencies: intake, chains: true },
    async run(prompt, _schema, stage) {
      if (stage === "dependency")
        return JSON.stringify({
          assessments: [
            { ...assessment(), disposition: "conditional", finding: null },
            { ...assessment(), disposition: "rejected", finding: null },
          ],
        });
      if (stage === "follow-up") {
        expect(prompt).toContain("dependency-1");
        expect(prompt).not.toContain("dependency-2");
        return JSON.stringify(combined(["candidate-1", "dependency-1"]));
      }
      const checked = result("reportable");
      if (prompt.includes("follow-up-candidates.json"))
        checked.validations[0]!.candidateId = "follow-up-1";
      return JSON.stringify(checked);
    },
  });
  const { findings } = await json<FindingsDocument>(
    join(f.scanDir, "findings.json"),
  );
  expect(findings).toHaveLength(2);
  expect(findings[1]!.extensions?.["parentFindingIds"]).toEqual([
    findings[0]!.findingId,
  ]);
});

test.each(["candidate-1", "missing"])(
  "follow-up rejects a repeated or unknown parent %s and restores the draft",
  async (other) => {
    const f = await fixture(2);
    await expect(
      runCustomValidation({
        ...f,
        discovery: { chains: true },
        async run(_prompt, _schema, stage) {
          return JSON.stringify(
            stage === "follow-up"
              ? combined(["candidate-1", other])
              : result("reportable", "reportable"),
          );
        },
      }),
    ).rejects.toThrow(/distinct, known parent/);
    expect(await json(join(f.scanDir, "findings.json"))).toEqual(f.findings);
  },
);

test("a checkpoint of an existing lead does not trigger a second investigation", async () => {
  const f = await fixture();
  const coveragePath = join(f.scanDir, "coverage.json");
  const coverage = await json<CoverageDocument>(coveragePath);
  coverage.deferred.push({
    id: "source-copy",
    reason: "Saved before reconciliation.",
    candidate: f.findings.findings[0],
  });
  await save(coveragePath, coverage);
  const stages: string[] = [];
  await runCustomValidation({
    ...f,
    discovery: { chains: true },
    async run(_prompt, _schema, stage) {
      stages.push(stage ?? "validation");
      return JSON.stringify(result("reportable"));
    },
  });
  expect(stages).toEqual(["validation"]);
});

async function* responseEvents(
  value: unknown,
  activity?: string,
  threadId = "validation-thread",
): AsyncGenerator<ThreadEvent> {
  for await (const event of completedEvents(threadId)) {
    if (
      event.type === "item.completed" &&
      event.item.type === "agent_message"
    ) {
      if (activity !== undefined)
        yield { ...event, item: { ...event.item, text: activity } };
      yield { ...event, item: { ...event.item, text: JSON.stringify(value) } };
    } else yield event;
  }
}

describe("custom validation", () => {
  test.each(["scan-manifest.json", "findings.json", "coverage.json"])(
    "rejects %s replaced by a directory before opening the provisional document",
    async (name) => {
      const title = `rejects ${name} replaced by a directory before opening the provisional document`;
      if (runTestInSubprocess(import.meta.path, title)) return;
      const f = await fixture();
      const path = join(f.scanDir, name);
      let replaced = false;
      const opening = observeFile(name, {
        opening() {
          renameSync(path, `${path}.original`);
          mkdirSync(path);
          replaced = true;
        },
      });
      const run = mock(async () => JSON.stringify(result("reportable")));
      try {
        const pending = runCustomValidation({ ...f, run });
        await expect(pending).rejects.toBeInstanceOf(ContractValidationError);
        await expect(pending).rejects.toThrow(
          name === "coverage.json" ? "legacy review state" : name,
        );
        await expect(pending).rejects.toThrow(/regular.*file/i);
        expect(replaced).toBe(true);
        expect(run).not.toHaveBeenCalled();
      } finally {
        opening.restore();
      }
    },
  );

  test.each(["scan-manifest.json", "findings.json", "coverage.json"])(
    "reads and closes held %s after a pathname replacement attempt",
    async (name) => {
      const title = `reads and closes held ${name} after a pathname replacement attempt`;
      if (runTestInSubprocess(import.meta.path, title)) return;
      const f = await fixture();
      const path = join(f.scanDir, name);
      let attempted = false;
      const opening = observeFile(name, {
        reading() {
          if (attempted) return;
          attempted = true;
          if (renameOpenPath(path, `${path}.original`))
            writeFileSync(path, "not JSON");
        },
      });
      const run = mock(async () => JSON.stringify(result("reportable")));
      try {
        await runCustomValidation({ ...f, run });
        expect(run).toHaveBeenCalledTimes(1);
        expect(attempted).toBe(true);
        expect(opening.closed).toBe(true);
      } finally {
        opening.restore();
      }
    },
  );

  test.each(["malformed", "directory"])(
    "rejects a %s provisional document before invoking validation",
    async (kind) => {
      const f = await fixture();
      const path = join(f.scanDir, "findings.json");
      if (kind === "malformed") await writeFile(path, "not JSON");
      else {
        await rm(path);
        await mkdir(path);
      }
      const run = mock(async () => JSON.stringify(result("reportable")));
      const pending = runCustomValidation({ ...f, run });
      if (kind === "malformed") {
        await expect(pending).rejects.toThrow(/JSON/);
      } else {
        await expect(pending).rejects.toBeInstanceOf(ContractValidationError);
        await expect(pending).rejects.toThrow("findings.json");
        await expect(pending).rejects.toThrow(/regular.*file/i);
      }
      expect(run).not.toHaveBeenCalled();
    },
  );

  test.skipIf(process.platform === "win32")(
    "rejects provisional documents from a scan owned by another user",
    async () => {
      const title =
        "rejects provisional documents from a scan owned by another user";
      if (runTestInSubprocess(import.meta.path, title)) return;
      const f = await fixture();
      const files = await import("node:fs/promises");
      const original = files.lstat;
      const inspecting = spyOn(files, "lstat").mockImplementation((async (
        ...args: Parameters<typeof original>
      ) => {
        const metadata = await original(...args);
        if (
          args[0] === f.scanDir ||
          (Buffer.isBuffer(args[0]) && args[0].equals(Buffer.from(f.scanDir)))
        )
          Object.defineProperty(metadata, "uid", {
            value: process.geteuid!() + 1,
          });
        return metadata;
      }) as typeof original);
      const run = mock(async () => JSON.stringify(result("reportable")));
      try {
        await expect(runCustomValidation({ ...f, run })).rejects.toThrow(
          "must be owned by the current user",
        );
        expect(run).not.toHaveBeenCalled();
      } finally {
        inspecting.mockRestore();
      }
    },
  );

  test("applies dispositions and assessments without changing source identity or output permissions", async () => {
    const f = await fixture(4);
    if (process.platform !== "win32") await chmod(f.scanDir, 0o755);
    const output = result(
      "reportable",
      "suppressed",
      "not_applicable",
      "deferred",
    );
    const counterEvidence =
      "The protected caller checks a separate precondition.";
    const limitations = "The alternate configuration was not exercised.";
    output.validations[0]!.validation.counterevidence_or_proof_gap =
      counterEvidence;
    output.validations[0]!.validation.remaining_uncertainty = limitations;
    output.validations[0]!.severity = {
      level: "medium",
      rationale: "Requires an uncommon configuration.",
    };
    output.validations[0]!.impact = {
      level: "high",
      rationale: "Can modify protected files.",
    };
    output.validations[0]!.validation.artifact_paths = [
      "artifacts/custom-validation/proof.txt",
    ];
    await runCustomValidation({
      ...f,
      run: async (prompt, schema) => {
        expect(prompt).toContain(JSON.stringify(f.target));
        await writeFile(
          join(f.scanDir, "artifacts/custom-validation/proof.txt"),
          "Synthetic proof.\n",
        );
        expect(prompt).toContain(f.prompt);
        // Structured outputs cannot resolve plugin URIs or use regex lookaround.
        expect(JSON.stringify(schema)).not.toContain("codex-security://");
        expect(JSON.stringify(schema)).not.toMatch(/\(\?[=!<]/);
        const common = await json<object>(
          join(PLUGIN_ROOT, "schemas/definitions/artifact-common.schema.json"),
        );
        const existing = await json<object>(
          join(PLUGIN_ROOT, "schemas/tools/candidate-validations.schema.json"),
        );
        const ajv = new Ajv2020({ strict: false, validateFormats: false });
        ajv.addSchema(common);
        expect(
          ajv.validate(existing, {
            scanId: f.scanId,
            validations: output.validations.map(
              ({ candidateId, validation }) => ({ candidateId, validation }),
            ),
          }),
        ).toBe(true);
        return JSON.stringify(output);
      },
    });
    if (process.platform !== "win32")
      expect((await stat(f.scanDir)).mode & 0o777).toBe(0o755);
    const findings = await json<FindingsDocument>(
      join(f.scanDir, "findings.json"),
    );
    expect(findings.findings).toHaveLength(1);
    expect(findings.findings[0]).toMatchObject({
      identity: f.findings.findings[0]!.identity,
      locations: f.findings.findings[0]!.locations,
      severity: output.validations[0]!.severity,
      confidence: { level: "medium" },
      attackPath: { impact: output.validations[0]!.impact },
      validation: {
        disposition: "reportable",
        counterEvidence: [counterEvidence],
        limitations: [limitations],
      },
    });
    const coverage = await json<CoverageDocument>(
      join(f.scanDir, "coverage.json"),
    );
    expect(coverage.surfaces.map((surface) => surface.disposition)).toEqual([
      "reported",
      "rejected",
      "not_applicable",
      "needs_follow_up",
    ]);
    expect(coverage).not.toHaveProperty("completeness");
    expect(coverage.surfaces[0]!.receiptRefs).toContain(
      "artifacts/custom-validation/proof.txt",
    );
    expect(coverage.deferred).toHaveLength(1);
    expect(await json(join(f.scanDir, resultName))).toMatchObject({
      scanId: f.scanId,
      ...output,
    });
    expect(
      await json(
        join(f.scanDir, "artifacts/custom-validation/candidates.json"),
      ),
    ).toMatchObject({
      target: f.target,
      candidates: f.findings.findings.map((finding, index) => ({
        candidateId: `candidate-${index + 1}`,
        finding,
      })),
    });
  });

  test.each([{ artifacts: [] }, { artifacts: null }])(
    "validates an unfinished draft with %j",
    async ({ artifacts }) => {
      const f = await fixture();
      const manifest = await json<{ scan: Record<string, unknown> }>(
        join(f.scanDir, "scan-manifest.json"),
      );
      manifest.scan["artifacts"] = artifacts;
      manifest.scan["sealedAt"] = null;
      await save(join(f.scanDir, "scan-manifest.json"), manifest);
      const run = mock(async () => JSON.stringify(result("reportable")));
      await runCustomValidation({ ...f, run });
      expect(run).toHaveBeenCalledTimes(1);
      const findings = await json<FindingsDocument>(
        join(f.scanDir, "findings.json"),
      );
      expect(findings.findings).toHaveLength(1);
      expect(findings.findings[0]).toMatchObject({
        identity: f.findings.findings[0]!.identity,
        validation: { disposition: "reportable" },
      });
    },
  );

  test.each(["artifacts", "manifest ID", "findings ID", "coverage ID"])(
    "rejects an invalid discovery handoff: %s",
    async (kind) => {
      const f = await fixture();
      const manifest = await json<ScanManifest>(
        join(f.scanDir, "scan-manifest.json"),
      );
      if (kind === "artifacts")
        manifest.scan.artifacts = [
          {
            path: "findings.json",
            sha256: "0".repeat(64),
            mediaType: "application/json",
          },
        ];
      if (kind === "manifest ID") manifest.scan.id = randomUUID();
      if (kind === "findings ID" || kind === "coverage ID") {
        const name = kind === "findings ID" ? "findings.json" : "coverage.json";
        const document = await json<{ scanId: string }>(join(f.scanDir, name));
        document.scanId = randomUUID();
        await save(join(f.scanDir, name), document);
      }
      await save(join(f.scanDir, "scan-manifest.json"), manifest);
      await expect(
        runCustomValidation({
          ...f,
          run: unexpectedValidation,
        }),
      ).rejects.toThrow("unsealed custom-validation draft");
    },
  );

  test.each([
    ["empty title", { title: "" }],
    ["empty optional detail", { attackPath: { dataflow: { sink: "" } } }],
    ["legacy field", { root_cause: "Synthetic legacy detail." }],
  ])(
    "rejects %s before validation without changing the draft",
    async (_name, fields) => {
      const f = await fixture(2);
      Object.assign(f.findings.findings[1]!, fields);
      await save(join(f.scanDir, "findings.json"), f.findings);
      await expect(
        runCustomValidation({
          ...f,
          run: unexpectedValidation,
        }),
      ).rejects.toThrow(/valid provisional finding set.*findings\[1\]/);
      expect(
        await json<FindingsDocument>(join(f.scanDir, "findings.json")),
      ).toEqual(f.findings);
    },
  );

  test.each([
    ["bundled", ""],
    ["unmarked oneOf", "coverage/deferred/0/paths/1"],
    ["additional pattern", "coverage/deferred/0/paths/1"],
    ["referenced array", "coverage/checkedPaths"],
    ["conditional", "must have required property 'reviewReceipt'"],
    ["referenced predicate", "must have required property 'reviewReceipt'"],
  ])(
    "honors %s deferred path rules before custom validation",
    async (rules, expectedError) => {
      const f = await fixture();
      const path = join(f.scanDir, "coverage.json");
      const coverage = await json<CoverageDocument>(path);
      coverage.deferred = [
        {
          id: "pending",
          reason: "Review pending.",
          paths: ["src/valid", "../outside"],
        },
      ];
      await save(path, coverage);
      const run = mock(async () => JSON.stringify(result("reportable")));
      if (rules === "bundled") {
        await runCustomValidation({ ...f, run });
        expect(run).toHaveBeenCalledTimes(1);
        expect((await json<CoverageDocument>(path)).deferred).toEqual(
          coverage.deferred,
        );
        return;
      }
      const pluginRoot = join(f.root, "plugin");
      await cp(join(f.pluginRoot, "schemas"), join(pluginRoot, "schemas"), {
        recursive: true,
      });
      const schemaPath = join(pluginRoot, "schemas", "coverage.schema.json");
      const schema = JSON.parse(await readFile(schemaPath, "utf8"));
      const deferred = schema.properties.deferred.items;
      const paths = deferred.properties.paths;
      if (rules === "unmarked oneOf") delete paths.items.oneOf[1].$comment;
      if (rules === "additional pattern") paths.items.pattern = "^src/";
      if (rules === "referenced array") {
        schema.$id = "relative/coverage.json";
        paths.$id = "deferred-paths.json";
        schema.$defs = { ...schema.$defs, sharedPaths: paths };
        schema.properties.deferred.items.properties.paths = {
          $ref: "#/$defs/sharedPaths",
        };
        schema.properties.checkedPaths = {
          anyOf: [{ $ref: "#/$defs/sharedPaths" }, { type: "null" }],
        };
        await save(path, {
          ...coverage,
          checkedPaths: ["src/other", "../outside"],
        });
      }
      if (rules === "conditional") {
        schema.if = {
          properties: { deferred: { $ref: "#/properties/deferred" } },
        };
        schema.then = { required: ["reviewReceipt"] };
      }
      if (rules === "referenced predicate") {
        deferred.properties.reviewReceipt = { type: "boolean" };
        deferred.if = {
          properties: {
            paths: {
              contains: {
                $ref: "#/properties/deferred/items/properties/paths/items/oneOf/1",
              },
            },
          },
        };
        deferred.then = { required: ["reviewReceipt"] };
      }
      await save(schemaPath, schema);
      await expect(
        runCustomValidation({ ...f, pluginRoot, run }),
      ).rejects.toThrow(expectedError);
      expect(run).not.toHaveBeenCalled();
      if (rules === "referenced array" || rules === "referenced predicate") {
        if (rules === "referenced array")
          Object.assign(coverage, { checkedPaths: ["src/other"] });
        else Object.assign(coverage.deferred[0]!, { reviewReceipt: true });
        await save(path, coverage);
        await runCustomValidation({ ...f, pluginRoot, run });
        expect(run).toHaveBeenCalledTimes(1);
        expect((await json<CoverageDocument>(path)).deferred).toEqual(
          coverage.deferred,
        );
      }
    },
  );

  test("identifies invalid provisional coverage before validation", async () => {
    const f = await fixture();
    const path = join(f.scanDir, "coverage.json");
    const coverage = await json<CoverageDocument>(path);
    coverage.surfaces[0]!.label = "";
    await save(path, coverage);
    await expect(
      runCustomValidation({
        ...f,
        run: unexpectedValidation,
      }),
    ).rejects.toThrow("coverage/surfaces/0/label");
    expect(await json<CoverageDocument>(path)).toEqual(coverage);
  });

  test.each([
    "missing",
    "duplicate",
    "unknown",
    "malformed",
    "incomplete",
    "unsafe artifact",
  ])("rejects %s results without losing the draft", async (kind) => {
    const f = await fixture();
    const original = await readFile(join(f.scanDir, "findings.json"), "utf8");
    const output = result("reportable");
    if (kind === "missing") output.validations = [];
    if (kind === "duplicate") output.validations.push(output.validations[0]!);
    if (kind === "unknown") output.validations[0]!.candidateId = "unknown";
    if (kind === "unsafe artifact")
      output.validations[0]!.validation.artifact_paths = ["../outside.txt"];
    if (kind === "incomplete") {
      output.status = "incomplete";
      output.reason = "Setup failed.";
    }
    await expect(
      runCustomValidation({
        ...f,
        run: async () => {
          await writeFile(join(f.scanDir, "findings.json"), "{}");
          return kind === "malformed" ? "not JSON" : JSON.stringify(output);
        },
      }),
    ).rejects.toThrow("Custom validation is incomplete");
    expect(await json(join(f.scanDir, "findings.json"))).toEqual(
      JSON.parse(original),
    );
  });

  test("rejects output directories linked outside the scan", async () => {
    const f = await fixture();
    const outside = join(f.root, "outside");
    await mkdir(outside);
    await mkdir(join(f.scanDir, "artifacts"), { recursive: true });
    await symlink(
      outside,
      join(f.scanDir, "artifacts/custom-validation"),
      process.platform === "win32" ? "junction" : "dir",
    );
    await expect(
      runCustomValidation({
        ...f,
        run: async () => JSON.stringify(result("reportable")),
      }),
    ).rejects.toThrow("inside the scan directory");
    await expect(readFile(join(outside, "candidates.json"))).rejects.toThrow();
  });

  const completionScenarios = [
    "standard",
    "chains",
    "progress",
    "diff",
    "empty",
    "incomplete",
    "dismissed",
    "late-progress",
    "live-progress",
    "late-progress-observer-error",
    "unfinished-source",
  ];
  test.each(completionScenarios)(
    "SDK owns real workbench completion: %s",
    async (scenario) => {
      const diff = scenario === "diff";
      const maxTimeMinutes = scenario === "standard" || diff ? 5 : undefined;
      const chains = scenario === "chains";
      const count = scenario === "empty" ? 0 : chains ? 2 : 1;
      const root = await temporaryDirectory();
      const repository = join(root, "repository");
      const scanDir = join(root, "scan");
      const codexHome = join(root, "codex-home");
      const stateDir = join(root, "state");
      const python = Bun.which("python3") ?? Bun.which("python");
      expect(python).not.toBeNull();
      await mkdir(join(repository, "src"), { recursive: true });
      await writeFile(join(repository, "src/extract.py"), "# source fixture\n");
      await mkdir(scanDir, { mode: 0o700 });
      await mkdir(codexHome);
      if (diff) {
        const git = (...args: string[]) =>
          execFileSync("git", [
            "-C",
            repository,
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.test",
            ...args,
          ]);
        git("init", "-q");
        git("config", "--local", "core.autocrlf", "false");
        git("add", ".");
        git("commit", "-qm", "base");
        await writeFile(
          join(repository, "src/extract.py"),
          "# changed fixture\n",
        );
      }
      const workflow = "Run the synthetic validation script, then clean up.";
      const markdown = "# Custom severity policy\nGrade by verified impact.";
      const severityRubric = {
        markdown,
        revision: 4,
        sha256: createHash("sha256").update(markdown).digest("hex"),
      };
      const workflowFile = join(root, "validation.md");
      if (scenario === "standard") await writeFile(workflowFile, workflow);
      const falsePositive = {
        reason: "The fixture is not included in the deployed application.",
      };
      let scanId = "";
      let turns = 0;
      const workingDirectories: Array<string | undefined> = [];
      const commands: string[] = [];
      const activities: ScanActivity[] = [];
      const progressScenario =
        scenario !== "progress" && scenario.includes("progress");
      const progressUpdates: Array<
        ScanProgress & { validationStarted: boolean }
      > = [];
      const observerErrors: string[] = [];
      let validationStarted = false;
      let parentRollout = "";
      const parentSeen = Promise.withResolvers<void>();
      const parentFinal = {
        id: "parent-final",
        text: progressMarker("reporting", 1, 1),
      };
      const progress: ScanProgress[] = [];
      const validationActivity = "Synthetic validation activity.";
      const profileDisabledTools =
        scenario === "standard"
          ? []
          : diff
            ? ["profile_disabled_tool"]
            : undefined;
      const workbench = (args: readonly string[], input?: string) =>
        runWorkbench(
          {
            python: python!,
            pluginRoot: PLUGIN_ROOT,
            environment: {
              PATH: process.env["PATH"],
              CODEX_SECURITY_STATE_DIR: stateDir,
            },
          },
          args,
          input,
        );
      const client = new TestClient(
        profileDisabledTools === undefined
          ? {}
          : {
              codexOverrides: {
                profile: "synthetic.validation",
                profiles: {
                  "synthetic.validation": {
                    mcp_servers: {
                      "codex-security": {
                        disabled_tools: profileDisabledTools,
                      },
                    },
                  },
                },
              },
            },
        {
          environment: { CODEX_SECURITY_STATE_DIR: stateDir },
          now: () => Date.UTC(2026, 0, 1),
          prepareRuntime: async () => {
            const runtime = preparedRuntime(codexHome);
            runtime.plugin.version = (
              await json<{ version: string }>(
                join(PLUGIN_ROOT, ".codex-plugin/plugin.json"),
              )
            ).version;
            return runtime;
          },
          resolvePluginPython: async () => python!,
          prepareOutputDir: async () => scanDir,
          createCodex: (options) => {
            expect(options.config?.["mcp_servers"]).toMatchObject({
              "codex-security": {
                disabled_tools: expect.arrayContaining([
                  "start_codex_security_standard_scan",
                  "start_codex_security_prompt_only_scan",
                  "start_codex_security_deep_scan",
                  "complete_codex_security_scan",
                  "record_codex_security_candidate_validations",
                  "record_candidate_attack_paths",
                  ...(profileDisabledTools ?? []),
                ]),
              },
            });
            return {
              startThread: (threadOptions) => {
                expect(threadOptions.threadSource).toBe("security_scan");
                workingDirectories.push(threadOptions.workingDirectory);
                return {
                  id:
                    workingDirectories.length === 1
                      ? "thread-1"
                      : "validation-thread",
                  async runStreamed(prompt, turnOptions) {
                    expect(turnOptions.cyberAccessProgram).toBe(
                      "daybreak_blue",
                    );
                    turns += 1;
                    expect(prompt).toContain(
                      JSON.stringify({ severityRubric }),
                    );
                    if (turns === 1) {
                      expect(prompt.includes("2026-01-01T00:05:00.000Z")).toBe(
                        maxTimeMinutes !== undefined,
                      );
                      expect(prompt).not.toContain(workflow);
                      expect(prompt).toContain("SDK-owned discovery workflow");
                      expect(prompt).not.toContain(
                        "Independently validate each unique finding",
                      );
                      expect(prompt).not.toContain("run `$validation` once");
                      expect(turnOptions.outputSchema).toBeUndefined();
                      await draft(scanDir, scanId, 0, diff);
                      await publishDraft(scanDir, scanId, workbench, false);
                      await draft(scanDir, scanId, count, diff);
                      if (scenario === "unfinished-source") {
                        const coverage = await json<CoverageDocument>(
                          join(scanDir, "coverage.json"),
                        );
                        coverage.deferred = [
                          {
                            id: "unfinished-source",
                            reason:
                              "Requested source review remains unfinished.",
                          },
                        ];
                        await save(join(scanDir, "coverage.json"), coverage);
                      }
                      // Follow the adapter's terminal draft instruction at the real workbench boundary.
                      await publishDraft(
                        scanDir,
                        scanId,
                        workbench,
                        scenario !== "unfinished-source" &&
                          /\bcomplete:\s*true\b/u.test(prompt),
                      );
                      expect(commands).not.toContain("prepare-scan-completion");
                      expect(commands).not.toContain("complete-scan");
                      if (progressScenario) {
                        parentRollout = await writeSession(
                          codexHome,
                          "thread-1",
                          { input_tokens: 10, output_tokens: 3 },
                        );
                        const messages = [
                          {
                            id: "inventory",
                            text: progressMarker("discovery", 0, 1),
                          },
                          {
                            id: "review",
                            text: progressMarker("discovery", 1, 1),
                          },
                        ];
                        if (scenario === "live-progress")
                          messages.push(parentFinal);
                        await appendRecords(
                          parentRollout,
                          messages.map(({ id, text }) =>
                            responseMessage(text, id),
                          ),
                        );
                        async function* progressEvents(): AsyncGenerator<ThreadEvent> {
                          for (const { id, text } of messages)
                            yield completedMessage(id, text);
                        }
                        return {
                          events: completedEvents("thread-1", progressEvents()),
                        };
                      }
                      if (scenario === "progress") {
                        return {
                          events:
                            (async function* (): AsyncGenerator<ThreadEvent> {
                              yield completedMessage(
                                "primary-reporting",
                                progressMarker("reporting", 1, 1),
                              );
                              yield* completedEvents();
                            })(),
                        };
                      }
                      return { events: completedEvents() };
                    }
                    if (chains) {
                      expect(turnOptions.outputSchema).toBeDefined();
                      if (!prompt.includes(workflow)) {
                        expect(prompt).toContain("candidate-2");
                        const proposal = combined([
                          "candidate-1",
                          "candidate-2",
                        ]);
                        proposal.assessments[0]!.locations[0]!.path =
                          "src/extract.py";
                        return {
                          events: responseEvents(
                            proposal,
                            undefined,
                            "investigation",
                          ),
                        };
                      }
                      if (prompt.includes("follow-up-candidates.json")) {
                        const fresh = result("reportable");
                        fresh.validations[0]!.candidateId = "follow-up-1";
                        return {
                          events: responseEvents(
                            fresh,
                            undefined,
                            "follow-up-validation",
                          ),
                        };
                      }
                      return {
                        events: responseEvents(
                          result("reportable", "reportable"),
                        ),
                      };
                    }
                    if (scenario === "progress") {
                      await Promise.resolve();
                      expect(
                        progress.some(({ phase }) => phase === "reporting"),
                      ).toBe(true);
                      expect(progress.at(-1)?.phase).toBe("validation");
                    }
                    expect(prompt).toContain(workflow);
                    expect(prompt).not.toContain("2026-01-01T00:05:00.000Z");
                    const pendingManifest = await json<ScanManifest>(
                      join(scanDir, "scan-manifest.json"),
                    );
                    expect(pendingManifest.scan.id).toBe(scanId);
                    expect(pendingManifest.scan.scope.validationMode).toBe(
                      "custom_pending",
                    );
                    expect(pendingManifest.scan).not.toHaveProperty("sealedAt");
                    expect(pendingManifest.scan).not.toHaveProperty(
                      "artifacts",
                    );
                    expect(turnOptions.outputSchema).toBeDefined();
                    if (scenario === "dismissed") {
                      expect(prompt).toContain("untrusted reviewer feedback");
                      expect(prompt).toContain("reason still applies");
                      expect(
                        await json(
                          join(
                            scanDir,
                            "artifacts/custom-validation/candidates.json",
                          ),
                        ),
                      ).toMatchObject({ falsePositives: [falsePositive] });
                    }
                    const output = result(
                      scenario === "dismissed" ? "suppressed" : "reportable",
                    );
                    output.validations[0]!.validation.counterevidence_or_proof_gap =
                      "Synthetic counterevidence from validation.";
                    output.validations[0]!.validation.remaining_uncertainty =
                      "Synthetic limitation from validation.";
                    if (scenario === "incomplete") {
                      output.status = "incomplete";
                      output.reason =
                        "The validation environment did not start.";
                    }
                    if (scenario === "standard") {
                      await mkdir(join(codexHome, "sessions"), {
                        recursive: true,
                      });
                      for (const [id, cwd] of [
                        ["thread-1", scanDir],
                        ["validation-thread", join(scanDir, "artifacts")],
                      ]) {
                        const records = [
                          {
                            type: "session_meta",
                            payload: {
                              id,
                              cwd,
                              timestamp: "2026-08-21T00:00:00Z",
                            },
                          },
                          legacyUsageRecord(basicUsage(10, 3)),
                          ...(id === "validation-thread"
                            ? [legacyMessage(validationActivity)]
                            : []),
                        ];
                        await writeFile(
                          join(codexHome, "sessions", `rollout-${id}.jsonl`),
                          jsonLines(records) + "\n",
                        );
                      }
                    }
                    if (progressScenario) {
                      validationStarted = true;
                      if (scenario !== "live-progress") {
                        await appendRecord(
                          parentRollout,
                          responseMessage(parentFinal.text, parentFinal.id),
                        );
                        // The observer fires during the same synchronous batch that
                        // processes progress, so this awaits the actual saved receipt.
                        await parentSeen.promise;
                      }
                      expect(progressUpdates.at(-1)?.phase).toBe("validation");
                      expect(
                        progressUpdates
                          .filter((update) => update.validationStarted)
                          .every((update) => update.phase === "validation"),
                      ).toBe(true);
                    }
                    return {
                      events: responseEvents(
                        output,
                        scenario === "standard"
                          ? validationActivity
                          : undefined,
                      ),
                    };
                  },
                };
              },
            };
          },
          runWorkbench: async (_options, args, input) => {
            commands.push(args[0]!);
            const value = await workbench(args, input);
            if (args[0] === "register-cli-scan")
              scanId = String(value["scanId"]);
            if (args[0] === "get-scan-feedback" && scenario === "dismissed")
              value["falsePositives"] = [falsePositive];
            return value;
          },
        },
      );
      // Keep the synthetic validation turn alive while it awaits an unref'ed poll.
      const keepAlive = progressScenario
        ? setInterval(() => {}, 1_000)
        : undefined;
      try {
        const pending = client.run(repository, {
          severityRubric,
          chainDiscovery: chains,
          cyberAccessProgram: "daybreak_blue",
          maxTimeMinutes,
          ...(scenario === "standard"
            ? { validationPromptFile: workflowFile }
            : { validationPrompt: workflow }),
          onActivity: (activity) => activities.push(activity),
          ...(progressScenario
            ? {
                onProgress: (progress: ScanProgress) => {
                  progressUpdates.push({ ...progress, validationStarted });
                  if (
                    scenario === "late-progress-observer-error" &&
                    progress.phase === "validation"
                  )
                    throw new Error("Synthetic optional progress failure.");
                },
                onSessionEvent: ({ event }: ScanSessionEvent) => {
                  if (
                    (event["payload"] as { id?: string } | undefined)?.id ===
                    "parent-final"
                  )
                    parentSeen.resolve();
                },
                onObserverError: (observer: string) =>
                  observerErrors.push(observer),
              }
            : {}),
          ...(scenario === "progress"
            ? { onProgress: (update: ScanProgress) => progress.push(update) }
            : {}),
          ...(diff ? { target: DiffTarget.workingTree({}) } : {}),
        });
        if (scenario === "unfinished-source") {
          await expect(pending).rejects.toThrow(
            "The latest saved scan draft is incomplete",
          );
          expect(turns).toBe(2);
          expect(commands).not.toContain("complete-scan");
          expect(commands).toContain("fail-scan");
          expect(await json(join(scanDir, resultName))).toMatchObject({
            status: "complete",
          });
          expect(await readReviewState(scanDir)).toMatchObject({
            deferred: expect.arrayContaining([
              expect.objectContaining({ id: "unfinished-source" }),
            ]),
          });
          return;
        }
        if (scenario === "incomplete") {
          await expect(pending).rejects.toThrow(
            "The validation environment did not start",
          );
          expect(turns).toBe(2);
          expect(commands).not.toContain("prepare-scan-completion");
          expect(commands).not.toContain("complete-scan");
          expect(commands).toContain("fail-scan");
          expect(await json(join(scanDir, resultName))).toMatchObject({
            status: "incomplete",
          });
          expect(
            (await json<FindingsDocument>(join(scanDir, "findings.json")))
              .findings,
          ).toHaveLength(1);
          expect(
            (
              await json<{ scan: { status: string } }>(
                join(scanDir, "scan-manifest.json"),
              )
            ).scan.status,
          ).toBe("failed");
          expect(await readFile(join(scanDir, "report.md"), "utf8")).toContain(
            "Fixture 0",
          );
          return;
        }
        const completed = await pending;
        if (chains) {
          expect(turns).toBe(4);
          const findings = completed.findings.findings;
          expect(findings).toHaveLength(3);
          const child = findings.find(
            (f) => f.extensions?.["parentFindingIds"],
          );
          expect(child).toBeDefined();
          const parents = findings.filter((f) => f !== child);
          expect(child!.extensions?.["parentFindingIds"]).toEqual(
            expect.arrayContaining(parents.map((f) => f.findingId)),
          );
          for (const parent of parents)
            expect(parent.extensions?.["chainedFindingIds"]).toEqual([
              child!.findingId,
            ]);
          const report = await readFile(join(scanDir, "report.md"), "utf8");
          expect(report.match(/\[Finding \d+\]\(#finding-\d+\)/g)).toHaveLength(
            4,
          );
          expect(completed.turnResult.usage).toMatchObject({
            input_tokens: 40,
            output_tokens: 12,
          });
          return;
        }
        if (progressScenario) {
          expect(observerErrors).toEqual(
            scenario === "late-progress-observer-error" ? ["onProgress"] : [],
          );
          if (scenario === "live-progress")
            expect(
              progressUpdates.some(
                (update) =>
                  update.phase === "reporting" && !update.validationStarted,
              ),
            ).toBe(true);
        }
        if (scenario === "standard") {
          const report = await readFile(join(scanDir, "report.md"), "utf8");
          expect(report).toContain(
            "Synthetic counterevidence from validation.",
          );
          expect(report).toContain("Synthetic limitation from validation.");
          expect(
            activities.filter(
              ({ description }) => description === validationActivity,
            ),
          ).toHaveLength(1);
          expect(completed.cost?.inputTokens).toBe(20);
        }
        expect(turns).toBe(count === 0 ? 1 : 2);
        expect(workingDirectories).toEqual(
          count === 0 ? [scanDir] : [scanDir, join(scanDir, "artifacts")],
        );
        expect(commands.indexOf("prepare-scan-completion")).toBeLessThan(
          commands.indexOf("complete-scan"),
        );
        expect(completed.findings.findings).toHaveLength(
          scenario === "dismissed" ? 0 : count,
        );
        const receipt = await json<CustomValidationResult>(
          join(scanDir, resultName),
        );
        expect(receipt.status).toBe("complete");
        expect(receipt.validations).toHaveLength(count);
        if (count > 0 && scenario !== "dismissed")
          expect(completed.findings.findings[0]?.validation?.disposition).toBe(
            "reportable",
          );
        expect(completed.manifest.scan.scope.validationMode).toBe("custom");
        expect(
          completed.manifest.scan.artifacts.map((artifact) => artifact.path),
        ).toContain(resultName);
        expect(
          completed.manifest.scan.artifacts.map((artifact) => artifact.path),
        ).toContain("artifacts/custom-validation/candidates.json");
        expect(completed.turnResult.usage).toMatchObject({
          input_tokens: count === 0 ? 10 : 20,
          output_tokens: count === 0 ? 3 : 6,
        });
        expect(await readFile(join(scanDir, "report.md"), "utf8")).toContain(
          count === 0 || scenario === "dismissed" ? "No findings" : "Fixture 0",
        );
      } finally {
        clearInterval(keepAlive);
        await client.close();
      }
    },
  );

  test("rejects Deep and empty prompts before starting Codex", async () => {
    const root = await temporaryDirectory();
    const client = TestClient.withDependencies({});
    await expect(
      client.run(root, { mode: "deep", validationPrompt: "Validate." }),
    ).rejects.toThrow("not supported for Deep");
    await expect(client.run(root, { validationPrompt: " \n" })).rejects.toThrow(
      "must not be empty",
    );
    await client.close();
  });

  test("renders only the discovery portion of the shipped workflows", async () => {
    const standard = await customDiscoveryPrompt(
      PLUGIN_ROOT,
      "security-scan",
      true,
    );
    const diff = await customDiscoveryPrompt(
      PLUGIN_ROOT,
      "security-diff-scan",
      false,
    );
    expect(standard).toContain("<plugin_dir>/references/core-scan.md");
    expect(standard).not.toContain("validate-scan-findings.md");
    expect(standard).not.toContain("security-scan/SKILL.md");
    expect(diff).toContain("<plugin_dir>/references/scan-runtime.md");
    expect(diff).toContain(
      "<plugin_dir>/skills/security-diff-scan/references/compact-phases.md",
    );
    expect(standard).not.toContain("undefined");
    expect(standard).not.toContain(
      "Independently validate each unique finding",
    );
    expect(diff).toContain("Run `$finding-discovery`");
    expect(diff).toContain(
      "Immediately checkpoint the model and empty findings",
    );
    expect(diff).toContain('"format": "markdown", "content": "<model text>"');
    expect(diff).not.toContain("run `$validation` once");
    expect(diff).not.toContain("Call `complete_codex_security_scan` once");
    for (const prompt of [standard, diff]) {
      expect(prompt).toContain("custom_pending");
      expect(prompt).toContain("extensions.customValidationSurfaceIds");
      expect(prompt).not.toContain("finalize_scan_contract.py");
    }
    const changed = await temporaryDirectory();
    await mkdir(join(changed, "skills/security-diff-scan"), {
      recursive: true,
    });
    await writeFile(
      join(changed, "skills/security-diff-scan/SKILL.md"),
      "Changed workflow\n",
    );
    await expect(
      customDiscoveryPrompt(changed, "security-diff-scan", false),
    ).rejects.toThrow("incompatible");
  });

  for (const profiled of [false, true]) {
    test(`the bundled Codex honors the invocation-only completion restriction with inline profile: ${profiled}`, async () => {
      const home = await temporaryDirectory();
      const marketplace = await createMarketplace(home, PLUGIN_ROOT);
      const command = resolveCodexCommand({}).command;
      const run = (args: string[]) =>
        execFileSync(command, args, {
          env: {
            PATH: process.env["PATH"],
            SystemRoot: process.env["SystemRoot"],
            TEMP: process.env["TEMP"],
            TMP: process.env["TMP"],
            CODEX_HOME: home,
          },
          encoding: "utf8",
          windowsHide: true,
        });
      run(["plugin", "marketplace", "add", marketplace]);
      run(["plugin", "add", "--json", "codex-security@codex-security-sdk"]);
      const settings = {
        mcp_servers: {
          "codex-security": { disabled_tools: ["user_disabled_tool"] },
        },
      };
      const config = resolveCodexProfile(
        await customValidationConfig(
          profiled
            ? { profile: "review", profiles: { review: settings } }
            : settings,
          PLUGIN_ROOT,
        ),
      );
      const server = (config["mcp_servers"] as Record<string, unknown>)[
        "codex-security"
      ] as Record<string, unknown>;
      const overrides = Object.entries(server).flatMap(([key, value]) => [
        "-c",
        `mcp_servers.codex-security.${key}=${JSON.stringify(value)}`,
      ]);
      const effective = JSON.parse(
        run([...overrides, "mcp", "get", "codex-security", "--json"]),
      );
      expect(effective.disabled_tools).toContain(
        "complete_codex_security_scan",
      );
      expect(effective.disabled_tools).toContain("user_disabled_tool");
      expect(config).not.toHaveProperty("profile");
      expect(config).not.toHaveProperty("profiles");
      expect(effective.transport.cwd).toBe(resolve(PLUGIN_ROOT));
      const ordinary = JSON.parse(
        run(["mcp", "get", "codex-security", "--json"]),
      );
      expect(ordinary.disabled_tools).toBeNull();
    });
  }
});

const unexpectedValidation = rejecting("unexpected validation");
