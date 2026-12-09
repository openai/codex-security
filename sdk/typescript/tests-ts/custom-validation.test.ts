import { execFileSync } from "node:child_process";
import { resolveCodexProfile } from "../src/config.js";
import { git } from "./git-fixture.js";
import { sha256 } from "./support/finding-identity.js";
import type { ScanOptions } from "../src/api.js";
import { randomUUID } from "node:crypto";
import { writeFileSync } from "node:fs";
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
import {
  appendRecord,
  basicUsage,
  completedMessage,
  legacyMessage,
  progressMarker,
  responseMessage,
  writeSession,
} from "./support/usage-rollout.js";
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
  type ScanUsageMeasurement,
  ScanResult,
} from "../src/index.js";
import { createMarketplace, resolveCodexCommand } from "../src/runtime.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { runWorkbench } from "../src/runtime.js";
import { TestClient } from "./support/api-client.js";
import {
  completedEvents,
  completedTurn,
  preparedRuntime,
} from "./support/api-events.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import {
  readJson as json,
  writeJson as save,
  jsonLines,
} from "./support/json.js";
import { rejecting } from "./support/errors.js";
import { observeFile, renameOpenPath } from "./support/observe-file.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import { readReviewState } from "./support/review-state.js";

const { cleanup, temporaryDirectory } = createApiTestFixtures();
const resultName = "artifacts/custom-validation/results.json";
afterEach(cleanup);

async function loadResult(scanDir: string, stateDir?: string) {
  const manifest = await json<ScanManifest>(
    join(scanDir, "scan-manifest.json"),
  );
  const reviewState = await readReviewState(scanDir, stateDir);
  const result = new ScanResult({
    manifest,
    findings: await json<FindingsDocument>(join(scanDir, "findings.json")),
    ...(manifest.scan.coverageRef
      ? {
          coverage: await json<CoverageDocument>(
            join(scanDir, "coverage.json"),
          ),
        }
      : {}),
    scanDir,
    threadId: "synthetic-custom-validation",
    turnResult: {},
    sarifPath: null,
  });
  return Object.assign(result, { reviewState });
}

async function draft(
  scanId: string,
  count = 1,
  diff = false,
  unfinished = false,
) {
  const example = join(PLUGIN_ROOT, "examples", "legacy-completed-scan");
  const manifest = await json<ScanManifest>(
    join(example, "scan-manifest.json"),
  );
  const { artifacts: _artifacts, ...scan } = manifest.scan;
  scan.id = scanId;
  scan.target.kind = diff ? "git_diff" : "directory_snapshot";
  scan.scope.validationMode = "custom_pending";
  const findings = await json<FindingsDocument>(join(example, "findings.json"));
  const original = findings.findings[0]!;
  findings.scanId = scanId;
  findings.findings = Array.from({ length: count }, (_, index) => ({
    ...structuredClone(original),
    identity: { anchor: `fixture-${index}` },
    title: `Fixture ${index}`,
    extensions: { customValidationSurfaceIds: [`surface-${index}`] },
  }));
  const coverage = await json<CoverageDocument>(join(example, "coverage.json"));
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
  if (unfinished)
    coverage.deferred = [
      {
        id: "unfinished-source",
        reason: "Requested source review remains unfinished.",
      },
    ];
  return { manifest: { ...manifest, scan }, findings, coverage };
}

async function publishDraft(
  scanDir: string,
  scanId: string,
  workbench: (args: readonly string[]) => Promise<Record<string, unknown>>,
  complete: boolean,
  { manifest: { scan }, findings, coverage }: Awaited<ReturnType<typeof draft>>,
) {
  const staged = {
    manifest: {
      scan: {
        target: scan.target,
        scope: scan.scope,
        complete,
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

async function fixture(count = 1, artifacts?: null | []) {
  const root = await temporaryDirectory();
  const scanDir = join(root, "scan");
  await mkdir(scanDir, { mode: 0o700 });
  const scanId = randomUUID();
  const { manifest, findings, coverage } = await draft(scanId, count);
  if (artifacts !== undefined) Object.assign(manifest.scan, { artifacts });
  await Promise.all([
    save(join(scanDir, "scan-manifest.json"), manifest),
    save(join(scanDir, "findings.json"), findings),
    save(join(scanDir, "coverage.json"), coverage),
  ]);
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

async function candidateFixture(candidateId: string, sourceWorkerId?: string) {
  const f = await fixture();
  const { provenance } = f.findings.findings[0]!;
  provenance["candidateId"] = candidateId;
  if (sourceWorkerId !== undefined)
    provenance["sourceWorkerId"] = sourceWorkerId;
  await save(join(f.scanDir, "findings.json"), f.findings);
  const coverage = await json<CoverageDocument>(
    join(f.scanDir, "coverage.json"),
  );
  return { f, coverage };
}

async function validateCoverage(
  f: Awaited<ReturnType<typeof fixture>>,
  coverage: CoverageDocument,
  validation: CustomValidationResult,
) {
  await save(join(f.scanDir, "coverage.json"), coverage);
  await runCustomValidation({
    ...f,
    run: async () => JSON.stringify(validation),
  });
  return loadResult(f.scanDir);
}

const dispositions = [
  "reportable",
  "deferred",
  "suppressed",
  "not_applicable",
] as const;
const surfaceDisposition = {
  reportable: "reported",
  deferred: "needs_follow_up",
  suppressed: "rejected",
  not_applicable: "not_applicable",
} as const;

async function* responseEvents(value: unknown, activity?: string) {
  yield { type: "thread.started", thread_id: "validation-thread" } as const;
  yield { type: "turn.started" } as const;
  if (activity) yield completedMessage("activity", activity);
  yield completedMessage("validation", JSON.stringify(value));
  yield completedTurn(basicUsage(25, 8));
}

for (const section of ["surfaces", "explicitExclusions"] as const) {
  for (const disposition of ["rejected", "not_applicable"] as const) {
    for (const sameOwner of [false, true]) {
      test.each(["sourceWorkerId", "workerId"])(
        `current custom validation replaces ${section}/${disposition}/${sameOwner ? "same" : "other"} owner decisions (%s)`,
        async (ownerField) => {
          const { f, coverage } = await candidateFixture(
            "validated-candidate",
            "worker-current",
          );
          const previous = {
            id: "older-decision",
            candidateId: "validated-candidate",
            [ownerField]: sameOwner ? "worker-current" : "worker-other",
            label: "Older review",
            pattern: "src/older.ts",
            reason: "Older authored rationale.",
            disposition,
            notes: "Older authored evidence.",
            receiptRefs: [],
          };
          coverage[section].push(previous);
          const saved = await validateCoverage(f, coverage, result("deferred"));
          expect(saved.unresolvedCandidates).toHaveLength(1);
          expect(saved.unresolvedCandidates[0]!.candidateId).toBe(
            "validated-candidate",
          );
          if (sameOwner) {
            expect(saved.reviewState[section]).not.toContainEqual(previous);
            expect(saved.unresolvedCandidates[0]!.candidate).toMatchObject({
              provenance: {
                originalCandidates: expect.arrayContaining([previous]),
              },
            });
          } else expect(saved.reviewState[section]).toContainEqual(previous);
        },
      );
    }
  }
}

for (const disposition of dispositions) {
  test(`independent shared surface candidate survives custom ${disposition}`, async () => {
    const { f, coverage } = await candidateFixture("validated-b", "worker-b");
    coverage.surfaces[0]!.candidateId = "independent-a";
    coverage.surfaces[0]!["sourceWorkerId"] = "worker-a";
    const independent = {
      id: "independent-review",
      candidateId: "independent-a",
      sourceWorkerId: "worker-a",
      reason: "A still requires validation.",
      surfaceIds: ["surface-0"],
    };
    coverage["completeness"] = "partial";
    coverage.deferred = [independent];
    const saved = await validateCoverage(f, coverage, result(disposition));
    expect(saved.unresolvedCandidates).toContainEqual(independent);
  });

  test(`saved custom validation evidence survives ${disposition}`, async () => {
    const { f, coverage } = await candidateFixture("saved-candidate");
    const previous = [1, 2].map((index) => ({
      id: `saved-review-${index}`,
      candidateId: "saved-candidate",
      reason: `Saved proof gap ${index}.`,
      annotation: `Saved annotation ${index}.`,
      candidate: {
        title: `Original candidate ${index}`,
        evidence: `Original source evidence ${index}.`,
      },
      finding: {
        ...structuredClone(f.findings.findings[0]!),
        title: `Earlier finding ${index}`,
      },
    }));
    coverage["completeness"] = "partial";
    coverage.deferred = previous;
    const saved = await validateCoverage(f, coverage, result(disposition));
    const current =
      disposition === "reportable"
        ? saved.findings.findings[0]
        : disposition === "deferred"
          ? saved.reviewState.deferred[0]?.candidate
          : saved.reviewState.surfaces.find(
              (row) => row.candidateId === "saved-candidate",
            )?.["finding"];
    expect(current).toMatchObject({
      provenance: { originalCandidates: expect.arrayContaining(previous) },
    });
  });
}

describe("custom validation", () => {
  test.each(["provenance", "candidateId", "reportId", "ledgerRowId"])(
    "keeps deferred candidates distinct from confirmed findings using %s identity",
    async (field) => {
      const f = await fixture(2);
      for (const [index, finding] of f.findings.findings.entries()) {
        const source =
          field === "provenance" ? finding.provenance : finding.extensions!;
        source[field === "provenance" ? "candidateId" : field] =
          `candidate-${2 - index}`;
        if (field === "provenance")
          finding.extensions!.candidateId = `candidate-${index + 1}`;
      }
      await save(join(f.scanDir, "findings.json"), f.findings);
      await runCustomValidation({
        ...f,
        run: async () => JSON.stringify(result("reportable", "deferred")),
      });
      const saved = await loadResult(f.scanDir);
      expect(saved.unresolvedCandidateCount).toBe(1);
      expect(saved.unresolvedCandidates[0]).toMatchObject({
        candidateId: "candidate-1",
        candidate: f.findings.findings[1],
      });
    },
  );

  test.each([
    {},
    { sourceWorkerId: "worker-current" },
    { workerId: "worker-current" },
    {
      candidateId: "worker-current-attempt-1-candidate-digest",
      provenance: {
        workerId: "worker-current",
        attempt: 1,
        candidateId: "candidate-shared",
      },
    },
  ])(
    "replaces superseded candidate rows while preserving other owners (%s)",
    async (owner) => {
      const sourceWorkerId = Object.keys(owner).length
        ? "worker-current"
        : undefined;
      const f = await fixture();
      const finding = f.findings.findings[0]!;
      finding.provenance["candidateId"] = "candidate-shared";
      if (sourceWorkerId !== undefined)
        finding.provenance["sourceWorkerId"] = sourceWorkerId;
      await save(join(f.scanDir, "findings.json"), f.findings);
      const coverage = await json<CoverageDocument>(
        join(f.scanDir, "coverage.json"),
      );
      const old = {
        id: "previous-candidate",
        candidateId: "candidate-shared",
        ...owner,
        reason: "Obsolete checkpoint proof gap.",
        candidate: { title: "Older candidate payload" },
      };
      const unrelated = [
        { id: "general-review", reason: "Unrelated review remains." },
        {
          id: "other-worker",
          candidateId: "candidate-shared",
          sourceWorkerId: "worker-other",
          reason: "Independent worker review remains.",
        },
      ];
      coverage["completeness"] = "partial";
      coverage.deferred = [
        old,
        { ...old, id: "duplicate-checkpoint" },
        ...unrelated,
      ];
      const saved = await validateCoverage(f, coverage, result("deferred"));
      expect(saved.unresolvedCandidateCount).toBe(2);
      expect(saved.reviewState.deferred).toEqual([
        ...unrelated,
        {
          ...old,
          ...(sourceWorkerId === undefined ? {} : { sourceWorkerId }),
          candidate: {
            ...finding,
            provenance: {
              ...finding.provenance,
              originalCandidates: [old, { ...old, id: "duplicate-checkpoint" }],
            },
          },
          reason: "The required service was unavailable.",
          paths: finding.locations.map((location) => location.path),
          surfaceIds: ["surface-0"],
        },
      ]);
      expect(saved.unresolvedCandidates).toContainEqual(
        saved.reviewState.deferred[2]!,
      );
    },
  );

  test.each([
    { disposition: "suppressed", shared: false },
    { disposition: "not_applicable", shared: false },
    { disposition: "suppressed", shared: true },
    { disposition: "not_applicable", shared: true },
  ] as const)(
    "retains terminal candidate evidence for $disposition (shared surface: $shared)",
    async ({ disposition, shared }) => {
      const f = await fixture(shared ? 2 : 1);
      const finding = f.findings.findings[0]!;
      finding.provenance["candidateId"] = "source-terminal";
      finding.provenance["sourceWorkerId"] = "worker-current";
      if (shared) {
        const reported = f.findings.findings[1]!;
        reported.provenance["candidateId"] = "source-reported";
        reported.extensions!["customValidationSurfaceIds"] = ["surface-0"];
      }
      await save(join(f.scanDir, "findings.json"), f.findings);
      const coverage = await json<CoverageDocument>(
        join(f.scanDir, "coverage.json"),
      );
      coverage.surfaces = [coverage.surfaces[0]!];
      const previous = {
        id: "previous-candidate",
        candidateId: "source-terminal",
        sourceWorkerId: "worker-current",
        candidate: {
          summary: "Saved candidate",
          evidence: "Saved source evidence.",
        },
        reason: "Obsolete checkpoint proof gap.",
        surfaceIds: ["surface-0"],
      };
      const unrelated = {
        ...previous,
        id: "other-owner",
        sourceWorkerId: "worker-other",
      };
      coverage["completeness"] = "partial";
      coverage.deferred = [previous, unrelated];
      const saved = await validateCoverage(
        f,
        coverage,
        shared ? result(disposition, "reportable") : result(disposition),
      );
      expect(saved.findings.findings).toHaveLength(shared ? 1 : 0);
      expect(saved.reviewState.deferred).toEqual([unrelated]);
      expect(saved.unresolvedCandidateCount).toBe(1);
      const terminal = saved.reviewState.surfaces.find(
        (surface) =>
          surface.candidateId === previous.candidateId &&
          surface["sourceWorkerId"] === previous["sourceWorkerId"],
      );
      expect(terminal).toMatchObject({
        candidateId: previous.candidateId,
        sourceWorkerId: previous["sourceWorkerId"],
        candidate: previous.candidate,
        finding: {
          ...finding,
          provenance: {
            ...finding.provenance,
            originalCandidates: [previous],
          },
        },
        disposition:
          disposition === "suppressed" ? "rejected" : "not_applicable",
        notes: "The test returned the observed result.",
        receiptRefs: [resultName],
      });
      expect(terminal!.id).not.toBe("surface-0");
      expect(saved.reviewState.surfaces[0]!.disposition).toBe(
        shared ? "reported" : terminal!.disposition,
      );
      expect(saved.reviewState.surfaces[0]).not.toHaveProperty("candidateId");
    },
  );

  test.each(["suppressed", "not_applicable"] as const)(
    "retains terminal sibling evidence without saved candidate history: %s",
    async (disposition) => {
      const f = await fixture(2);
      for (const finding of f.findings.findings) {
        finding.provenance["candidateId"] = "shared-candidate";
        finding.provenance["sourceWorkerId"] = "worker-current";
      }
      await save(join(f.scanDir, "findings.json"), f.findings);
      await runCustomValidation({
        ...f,
        run: async () => JSON.stringify(result(disposition, disposition)),
      });
      const saved = await loadResult(f.scanDir);
      const decisions = saved.reviewState.surfaces.filter(
        (row) => row.candidateId,
      );
      expect(decisions).toHaveLength(2);
      expect(new Set(decisions.map((row) => row.candidateId)).size).toBe(2);
      for (const [index, finding] of f.findings.findings.entries())
        expect(decisions[index]).toMatchObject({
          finding,
          sourceWorkerId: "worker-current",
          disposition:
            disposition === "suppressed" ? "rejected" : "not_applicable",
          receiptRefs: [resultName],
        });
    },
  );

  for (const disposition of [
    "reportable",
    "suppressed",
    "not_applicable",
  ] as const) {
    test.each(["none", "deferred", "surface", "authored-partial"] as const)(
      `drops retired completeness metadata after ${disposition}: %s`,
      async (remaining) => {
        const f = await fixture();
        const finding = f.findings.findings[0]!;
        finding.provenance["candidateId"] = "reopened-candidate";
        finding.provenance["candidateReopened"] = true;
        await save(join(f.scanDir, "findings.json"), f.findings);
        const coverage = await json<CoverageDocument>(
          join(f.scanDir, "coverage.json"),
        );
        coverage["completeness"] = "partial";
        if (remaining !== "authored-partial")
          coverage["completenessBeforeCandidates"] = "complete";
        coverage.deferred = [
          {
            id: "candidate-gap",
            candidateId: "reopened-candidate",
            reason: "Reopened candidate evidence needs validation.",
            surfaceIds: ["surface-0"],
          },
        ];
        coverage.surfaces[0]!.disposition = "needs_follow_up";
        if (remaining === "deferred")
          coverage.deferred.push({
            id: "other-review",
            reason: "Other review remains.",
          });
        if (remaining === "surface")
          coverage.surfaces.push({
            id: "other-review",
            label: "Other review",
            disposition: "needs_follow_up",
            receiptRefs: [],
          });
        const saved = await validateCoverage(f, coverage, result(disposition));
        expect(saved.unresolvedCandidateCount).toBe(0);
        expect(saved.reviewState["completeness"]).toBe(undefined);
        expect(saved.reviewState["completenessBeforeCandidates"]).toBe(
          undefined,
        );
      },
    );
  }

  test("retains a deferred candidate when another finding reports their shared surface", async () => {
    const f = await fixture(2);
    for (const [index, finding] of f.findings.findings.entries()) {
      finding.provenance["candidateId"] = `source-${index}`;
      finding.extensions!["customValidationSurfaceIds"] = ["surface-0"];
    }
    await save(join(f.scanDir, "findings.json"), f.findings);
    const coverage = await json<CoverageDocument>(
      join(f.scanDir, "coverage.json"),
    );
    coverage.surfaces = [{ ...coverage.surfaces[0]!, candidateId: "source-0" }];
    const saved = await validateCoverage(
      f,
      coverage,
      result("deferred", "reportable"),
    );
    expect(saved.findings.findings).toHaveLength(1);
    expect(saved.reviewState.surfaces[0]!.disposition).toBe("reported");
    expect(saved.unresolvedCandidateCount).toBe(1);
    expect(saved.unresolvedCandidates[0]).toMatchObject({
      candidateId: "source-0",
      candidate: f.findings.findings[0],
    });
  });

  test("allocates fallback identities outside existing finding and coverage IDs", async () => {
    const f = await fixture(4);
    f.findings.findings[0]!.provenance["candidateId"] =
      "custom-validation-candidate-4";
    f.findings.findings[1]!.extensions!.reportId =
      "custom-validation-candidate-4-2";
    f.findings.findings[2]!.extensions!.ledgerRowId =
      "custom-validation-candidate-4-3";
    f.findings.findings[3]!.provenance["sourceWorkerId"] = "reviewer";
    await save(join(f.scanDir, "findings.json"), f.findings);
    const coverage = await json<CoverageDocument>(
      join(f.scanDir, "coverage.json"),
    );
    coverage["completeness"] = "partial";
    coverage.deferred.push({
      id: "custom-validation-candidate-4-4",
      reason: "Unrelated source review remains unfinished.",
    });
    const priorId = "custom-validation-candidate-4-5";
    coverage.explicitExclusions.push({
      pattern: "src/prior.ts",
      reason: "Separate prior candidate was rejected.",
      disposition: "rejected",
      candidateId: `reviewer-attempt-1-candidate-${new Bun.CryptoHasher("sha256").update(priorId).digest("hex")}`,
      provenance: { workerId: "reviewer", attempt: 1, candidateId: priorId },
    });
    const saved = await validateCoverage(
      f,
      coverage,
      result("reportable", "reportable", "reportable", "deferred"),
    );
    expect(saved.unresolvedCandidateCount).toBe(1);
    expect(saved.unresolvedCandidates[0]).toMatchObject({
      id: "custom-validation-candidate-4-6",
      candidateId: "custom-validation-candidate-4-6",
      candidate: f.findings.findings[3],
    });
    expect(saved.reviewState.deferred).toHaveLength(2);
  });
  test.each(["scan-manifest.json", "findings.json", "coverage.json"])(
    "rejects a directory at the provisional %s before validation",
    async (name) => {
      const f = await fixture();
      const path = join(f.scanDir, name);
      await rm(path);
      await mkdir(path);
      const pending = runCustomValidation({ ...f, run: unexpectedValidation });
      await expect(pending).rejects.toBeInstanceOf(ContractValidationError);
      await expect(pending).rejects.toThrow(
        name === "coverage.json" ? "legacy review state" : name,
      );
      await expect(pending).rejects.toThrow(/regular.*file/i);
    },
  );

  const replacementTest =
    "validates the held finding across a pathname replacement";
  test(replacementTest, async () => {
    if (runTestInSubprocess(import.meta.path, replacementTest)) return;
    const f = await fixture(1, null);
    const path = join(f.scanDir, "findings.json");
    let attempted = false;
    const opening = observeFile("findings.json", {
      reading() {
        if (attempted) return;
        attempted = true;
        if (renameOpenPath(path, path + ".original")) {
          const replacement = structuredClone(f.findings);
          replacement.findings[0]!.title = "Swapped finding";
          writeFileSync(path, JSON.stringify(replacement));
        }
      },
    });
    try {
      await runCustomValidation({
        ...f,
        run: async () => JSON.stringify(result("reportable")),
      });
      expect(attempted).toBe(true);
      expect(opening.closed).toBe(true);
    } finally {
      opening.restore();
    }
    expect((await json<FindingsDocument>(path)).findings[0]?.title).toBe(
      "Fixture 0",
    );
  });

  test.skipIf(process.platform === "win32")(
    "rejects provisional documents from a scan owned by another user",
    async () => {
      const f = await fixture();
      const files = await import("node:fs/promises");
      const original = files.lstat;
      using _inspecting = spyOn(files, "lstat").mockImplementation((async (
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
      await expect(runCustomValidation({ ...f, run })).rejects.toThrow(
        "must be owned by the current user",
      );
      expect(run).not.toHaveBeenCalled();
    },
  );

  test("applies dispositions and assessments without changing source identity or output permissions", async () => {
    const f = await fixture(4, []);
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
    expect(coverage.deferred[0]).toMatchObject({
      id: "custom-validation-candidate-4",
      candidateId: "custom-validation-candidate-4",
      candidate: f.findings.findings[3],
    });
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

  test.each([
    [
      "scan-manifest.json",
      {
        artifacts: [
          {
            path: "findings.json",
            sha256: "0".repeat(64),
            mediaType: "application/json",
          },
        ],
      },
    ],
    ["scan-manifest.json", { id: "other" }],
    ["findings.json", { scanId: "other" }],
    ["coverage.json", { scanId: "other" }],
  ] as const)(
    "rejects sealed or mismatched %s metadata %j",
    async (name, changes) => {
      const f = await fixture();
      const path = join(f.scanDir, name);
      const document = await json<{ scan?: object }>(path);
      Object.assign(document.scan ?? document, changes);
      await save(path, document);
      await expect(
        runCustomValidation({ ...f, run: unexpectedValidation }),
      ).rejects.toThrow("unsealed custom-validation draft");
    },
  );

  test.each([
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
    ["missing", "omitted one or more candidates"],
    ["duplicate", "unknown or duplicate candidate"],
    ["unknown", "unknown or duplicate candidate"],
    ["malformed", "Custom validation is incomplete"],
    ["incomplete", "Setup failed."],
    ["unsafe artifact", "artifacts directory"],
  ] as const)(
    "rejects %s results without losing the draft",
    async (kind, reason) => {
      const f = await fixture(2);
      const output = result("reportable", "suppressed");
      if (kind === "missing") output.validations = [];
      if (kind === "duplicate")
        output.validations[1]!.candidateId = "candidate-1";
      if (kind === "unknown") output.validations[0]!.candidateId = "unknown";
      if (kind === "unsafe artifact")
        output.validations[0]!.validation.artifact_paths = ["report.md"];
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
      ).rejects.toThrow(reason);
      expect(await json(join(f.scanDir, "findings.json"))).toEqual(f.findings);
    },
  );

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

  function assertDiscovery(prompt: string) {
    expect(prompt).toContain("custom_pending");
    expect(prompt).toContain("extensions.customValidationSurfaceIds");
    expect(prompt).not.toContain("finalize_scan_contract.py");
  }
  const workflow = "Run the synthetic validation script, then clean up.";
  const candidatesPath = "artifacts/custom-validation/candidates.json";
  type Turn = {
    prompt: string;
    cwd?: string;
    source?: string;
    program?: string;
    schema?: unknown;
    servers?: unknown;
  };

  async function validationScan({
    diff = false,
    count = 1,
    unfinished = false,
    validationThreadId = "validation-thread",
    stopAfterValidation = false,
    feedback = [],
  }: {
    diff?: boolean;
    count?: number;
    unfinished?: boolean;
    validationThreadId?: string | null;
    stopAfterValidation?: boolean;
    feedback?: { reason: string }[];
  } = {}) {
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
      git(repository, "init", "-q");
      git(repository, "config", "--local", "core.autocrlf", "false");
      git(repository, "add", ".");
      git(repository, "commit", "-qm", "base");
      await writeFile(
        join(repository, "src/extract.py"),
        "# changed fixture\n",
      );
    }
    const turns: Turn[] = [];
    const commands: string[] = [];
    let scanId = "";
    const stages = {
      prepare: async (_documents: Awaited<ReturnType<typeof draft>>) => {},
      discover: async (): Promise<AsyncGenerator<ThreadEvent>> =>
        completedEvents(),
      validate: async (): Promise<AsyncGenerator<ThreadEvent>> =>
        responseEvents(result("reportable")),
    };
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
      {
        codexOverrides: {
          profile: "synthetic.validation",
          profiles: {
            "synthetic.validation": {
              mcp_servers: {
                "codex-security": {
                  disabled_tools: diff ? ["profile_disabled_tool"] : [],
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
        createCodex: (options) => ({
          startThread: (thread) => {
            const discovery = !turns.length;
            return {
              id: discovery ? "thread-1" : validationThreadId,
              async runStreamed(prompt, optionsForTurn) {
                turns.push({
                  prompt,
                  cwd: thread.workingDirectory,
                  source: thread.threadSource,
                  program: optionsForTurn.cyberAccessProgram,
                  schema: optionsForTurn.outputSchema,
                  servers: structuredClone(options.config?.["mcp_servers"]),
                });
                if (discovery) {
                  const documents = await draft(
                    scanId,
                    count,
                    diff,
                    unfinished,
                  );
                  await stages.prepare(documents);
                  await publishDraft(
                    scanDir,
                    scanId,
                    workbench,
                    !unfinished && /\bcomplete:\s*true\b/u.test(prompt),
                    documents,
                  );
                  return { events: await stages.discover() };
                }
                return { events: await stages.validate() };
              },
            };
          },
        }),
        runWorkbench: async (_options, args, input) => {
          commands.push(args[0]!);
          if (stopAfterValidation && args[0] === "prepare-scan-completion")
            throw new Error("Synthetic interruption after custom validation.");
          const value = await workbench(args, input);
          if (args[0] === "register-cli-scan") scanId = String(value["scanId"]);
          if (args[0] === "get-scan-feedback")
            value["falsePositives"] = feedback;
          return value;
        },
      },
    );
    return {
      stateDir,
      workbench,
      get scanId() {
        return scanId;
      },
      stages,
      root,
      scanDir,
      codexHome,
      turns,
      commands,
      run: (options: ScanOptions = {}) =>
        client.run(repository, {
          ...(options.validationPromptFile
            ? {}
            : { validationPrompt: workflow }),
          ...(diff ? { target: DiffTarget.workingTree({}) } : {}),
          ...options,
        }),
      report: () => readFile(join(scanDir, "report.md"), "utf8"),
      receipt: () => json<CustomValidationResult>(join(scanDir, resultName)),
      finishCommands: () =>
        commands.filter((command) =>
          ["prepare-scan-completion", "complete-scan", "fail-scan"].includes(
            command,
          ),
        ),
      [Symbol.asyncDispose]: () => client.close(),
    };
  }

  const completionScenarios: Array<{
    scenario: string;
    dispositions: Parameters<typeof result>;
    siblings?: boolean;
    staleDeferred?: boolean;
    semanticIdentity?: string;
    stopAfterValidation?: boolean;
  }> = [
    {
      scenario: "semantic-candidate-identity",
      dispositions: ["deferred"],
      semanticIdentity: "review/auth",
    },
    {
      scenario: "diff",
      dispositions: ["reportable"],
      semanticIdentity: "candidate-synthetic",
    },
    ...(["suppressed", "not_applicable"] as const).flatMap((disposition) =>
      [false, true].map((stopAfterValidation) => ({
        scenario: `diff-${disposition}-${stopAfterValidation ? "stopped" : "completed"}`,
        dispositions: [disposition] as Parameters<typeof result>,
        semanticIdentity: "candidate-synthetic",
        stopAfterValidation,
      })),
    ),
    {
      scenario: "existing-deferred",
      dispositions: ["deferred"],
      staleDeferred: true,
    },
    {
      scenario: "existing-suppressed",
      dispositions: ["suppressed"],
      staleDeferred: true,
    },
    {
      scenario: "existing-not-applicable",
      dispositions: ["not_applicable"],
      staleDeferred: true,
    },
    {
      scenario: "siblings-mixed",
      dispositions: ["reportable", "deferred"],
      siblings: true,
      staleDeferred: true,
    },
    {
      scenario: "siblings-deferred",
      dispositions: ["deferred", "deferred"],
      siblings: true,
      staleDeferred: true,
    },
    {
      scenario: "siblings-reportable-suppressed",
      dispositions: ["reportable", "suppressed"],
      siblings: true,
      staleDeferred: true,
    },
    {
      scenario: "siblings-reportable-not-applicable",
      dispositions: ["reportable", "not_applicable"],
      siblings: true,
      staleDeferred: true,
    },
    {
      scenario: "siblings-terminal",
      dispositions: ["suppressed", "not_applicable"],
      siblings: true,
      staleDeferred: true,
    },
  ];
  test.each(completionScenarios)(
    "SDK owns real workbench completion: $scenario",
    async ({
      scenario,
      dispositions,
      siblings = false,
      staleDeferred = false,
      semanticIdentity,
      stopAfterValidation = false,
    }) => {
      const diff = scenario.startsWith("diff");
      const maxTimeMinutes = diff ? 5 : undefined;
      const count = dispositions.length;
      const expectedReported = dispositions.filter(
        (value) => value === "reportable",
      ).length;
      await using f = await validationScan({
        diff,
        count,
        stopAfterValidation,
      });
      const { scanDir, stateDir, workbench, commands } = f;
      f.stages.prepare = async ({ findings: provisional, coverage }) => {
        if (semanticIdentity !== undefined) {
          provisional.findings[0]!.provenance["candidateId"] = semanticIdentity;
          if (diff) {
            const discovery = join(scanDir, "artifacts/02_discovery");
            await mkdir(discovery, { recursive: true });
            await writeFile(
              join(discovery, "candidate_ledger.jsonl"),
              jsonLines([
                {
                  candidate_id: semanticIdentity,
                  summary: "Synthetic candidate requiring review.",
                  evidence: "Synthetic source review evidence.",
                  cwe_ids: [],
                  locations: [
                    {
                      path: "src/extract.py",
                      start_line: 1,
                      end_line: 1,
                      role: "evidence",
                    },
                  ],
                },
              ]) + "\n",
            );
          }
        }
        if (siblings) {
          for (const [index, finding] of provisional.findings.entries()) {
            finding.identity = {
              anchor: "shared-candidate",
              instance: `report-${index + 1}`,
            };
            finding.extensions = {
              ...finding.extensions,
              candidateId: "candidate-shared",
              reportId: `report-${index + 1}`,
            };
          }
        }
        if (staleDeferred) {
          for (const finding of provisional.findings)
            finding.provenance["candidateId"] = "candidate-shared";
          coverage["completeness"] = "partial";
          coverage.deferred.push({
            id: "previous-candidate",
            candidateId: "candidate-shared",
            candidate: { title: "Older candidate payload" },
            reason: "Obsolete checkpoint proof gap.",
          });
        }
      };
      f.stages.validate = async () => {
        const output = result(...dispositions);
        if (output.validations[0]!.validation.disposition !== "deferred") {
          output.validations[0]!.validation.counterevidence_or_proof_gap =
            "Synthetic counterevidence from validation.";
          output.validations[0]!.validation.remaining_uncertainty =
            "Synthetic limitation from validation.";
        }
        return responseEvents(output);
      };
      const pending = f.run({ maxTimeMinutes });
      if (stopAfterValidation) {
        await expect(pending).rejects.toThrow(
          "Synthetic interruption after custom validation.",
        );
        expect(commands).toContain("fail-scan");
        const assertRetainedDecision = async () => {
          const saved = await loadResult(scanDir, stateDir);
          expect(saved.findings.findings).toHaveLength(0);
          expect(saved.unresolvedCandidateCount).toBe(0);
          expect(saved.reviewState.surfaces).toContainEqual(
            expect.objectContaining({
              candidateId: semanticIdentity,
              disposition:
                dispositions[0] === "suppressed"
                  ? "rejected"
                  : "not_applicable",
              finding: expect.objectContaining({ title: "Fixture 0" }),
              receiptRefs: [resultName],
            }),
          );
        };
        await assertRetainedDecision();
        const scanId = f.scanId;
        const checkpoint = JSON.stringify({
          scanId,
          complete: false,
          findings: [],
          coverage: {
            completeness: "partial",
            surfaces: [],
            explicitExclusions: [],
            deferred: [
              { id: "late-review", reason: "Independent saved review." },
            ],
          },
        });
        await writeFile(
          join(scanDir, "checkpoints", `${sha256(checkpoint)}.json`),
          checkpoint,
        );
        await workbench(["recover-scan-results", "--scan-id", scanId]);
        await assertRetainedDecision();
        expect(
          (await loadResult(scanDir, stateDir)).reviewState.deferred,
        ).toContainEqual(expect.objectContaining({ id: "late-review" }));
        return;
      }
      const completed = await pending;
      const completedState = await readReviewState(scanDir, stateDir);
      expect(f.turns.map((turn) => turn.cwd)).toEqual([
        scanDir,
        join(scanDir, "artifacts"),
      ]);
      expect(commands.indexOf("prepare-scan-completion")).toBeLessThan(
        commands.indexOf("complete-scan"),
      );
      expect(completed.findings.findings).toHaveLength(expectedReported);
      if (semanticIdentity !== undefined) {
        if (dispositions[0] === "deferred") {
          expect(completed.unresolvedCandidates).toHaveLength(1);
          expect(completed.unresolvedCandidates[0]!.candidateId).toBe(
            semanticIdentity,
          );
          expect(completedState["completeness"]).toBe(undefined);
        } else {
          expect(completed.unresolvedCandidateCount).toBe(0);
          if (dispositions[0] !== "reportable")
            expect(completedState.surfaces).toContainEqual(
              expect.objectContaining({
                candidateId: semanticIdentity,
                disposition:
                  dispositions[0] === "suppressed"
                    ? "rejected"
                    : "not_applicable",
                finding: expect.objectContaining({ title: "Fixture 0" }),
                receiptRefs: [resultName],
              }),
            );
        }
      }
      if (staleDeferred) {
        const expectedPending = dispositions.filter(
          (value) => value === "deferred",
        ).length;
        expect(completed.unresolvedCandidateCount).toBe(expectedPending);
        expect(completedState.deferred).toHaveLength(expectedPending);
        expect(
          completed.unresolvedCandidates.every(
            (candidate) =>
              candidate.reason === "The required service was unavailable.",
          ),
        ).toBe(true);
        const report = await readFile(completed.reportPath, "utf8");
        expect(report).not.toContain("Obsolete checkpoint proof gap.");
        expect(report).not.toContain("Older candidate payload");
        if (expectedPending > 0)
          expect(report).toContain("The required service was unavailable.");
        else if (!siblings)
          expect(completedState.surfaces).toContainEqual(
            expect.objectContaining({
              candidateId: "candidate-shared",
              candidate: { title: "Older candidate payload" },
              finding: expect.objectContaining({ title: "Fixture 0" }),
              disposition:
                dispositions[0] === "suppressed"
                  ? "rejected"
                  : "not_applicable",
            }),
          );
        else
          expect(completedState.surfaces).not.toContainEqual(
            expect.objectContaining({
              candidateId: "candidate-shared",
              candidate: { title: "Older candidate payload" },
            }),
          );
        for (const [index, disposition] of dispositions.entries()) {
          if (disposition === "deferred")
            expect(report).toContain(`Fixture ${index}`);
        }
      }
      if (siblings) {
        const expectedPending = dispositions.filter(
          (value) => value === "deferred",
        ).length;
        expect(completed.unresolvedCandidateCount).toBe(expectedPending);
        expect(completedState.deferred).toHaveLength(expectedPending);
        if (expectedPending > 0)
          expect(completedState["completeness"]).toBe(undefined);
        expect(
          new Set(
            completed.unresolvedCandidates.map((item) => item.candidateId),
          ).size,
        ).toBe(expectedPending);
        for (const [index, disposition] of dispositions.entries()) {
          if (disposition !== "deferred") continue;
          expect(completed.unresolvedCandidates).toContainEqual(
            expect.objectContaining({
              candidateId: `custom-validation-candidate-${index + 1}`,
              candidate: expect.objectContaining({
                identity: {
                  anchor: "shared-candidate",
                  instance: `report-${index + 1}`,
                },
                extensions: expect.objectContaining({
                  candidateId: "candidate-shared",
                  reportId: `report-${index + 1}`,
                }),
              }),
            }),
          );
        }
      }
      const receipt = await json<CustomValidationResult>(
        join(scanDir, resultName),
      );
      expect(receipt.status).toBe("complete");
      expect(receipt.validations).toHaveLength(count);
      if (expectedReported > 0)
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
        input_tokens: 35,
        output_tokens: 11,
      });
      expect(await readFile(join(scanDir, "report.md"), "utf8")).toContain(
        expectedReported === 0 ? "No findings" : "Fixture 0",
      );
    },
  );

  test("seals a standard scan after a separate validation turn and accounts for both", async () => {
    await using f = await validationScan();
    const { root, turns, scanDir, codexHome } = f;
    const policy = "# Custom severity policy\nGrade by verified impact.";
    const severityRubric = {
      markdown: policy,
      revision: 4,
      sha256: sha256(policy),
    };
    const file = join(root, "validation.md");
    await writeFile(file, workflow);
    const note = "Synthetic validation activity.";
    const output = result("reportable");
    const validation = output.validations[0]!.validation;
    validation.counterevidence_or_proof_gap =
      "Synthetic counterevidence from validation.";
    validation.remaining_uncertainty = "Synthetic limitation from validation.";
    const activities: ScanActivity[] = [];
    const phases: string[] = [];
    const parentSeen = Promise.withResolvers<void>();
    const errors: string[] = [];
    let parentRollout = "";
    const parent = {
      id: "parent-final",
      text: progressMarker("reporting", 0, 1),
    };
    f.stages.discover = async () => {
      parentRollout = await writeSession(
        codexHome,
        "thread-1",
        basicUsage(10, 3),
        {
          cwd: scanDir,
        },
      );
      await appendRecord(
        parentRollout,
        responseMessage(parent.text, parent.id),
      );
      async function* report() {
        yield completedMessage(
          "primary-inventory",
          progressMarker("discovery", 0, 1),
        );
        yield completedMessage(parent.id, parent.text);
      }
      return completedEvents("thread-1", report());
    };
    f.stages.validate = async () => {
      expect(phases).toContain("reporting");
      // A late reporting marker from the discovery session must not overwrite validation.
      const start = phases.length;
      await appendRecord(
        parentRollout,
        responseMessage(progressMarker("reporting", 1, 1), "late-parent"),
      );
      const timeout = setTimeout(
        () => parentSeen.reject(new Error("No discovery receipt")),
        10_000,
      );
      try {
        await parentSeen.promise;
      } finally {
        clearTimeout(timeout);
      }
      expect(phases.at(-1)).toBe("validation");
      for (const phase of phases.slice(start)) expect(phase).toBe("validation");
      const pending = await json<ScanManifest>(
        join(scanDir, "scan-manifest.json"),
      );
      expect(pending.scan.scope.validationMode).toBe("custom_pending");
      expect(pending.scan).not.toHaveProperty("sealedAt");
      expect(pending.scan).not.toHaveProperty("artifacts");
      expect(f.finishCommands()).toEqual([]);
      // The completed turn includes tokens beyond the latest saved usage.
      const rollout = await writeSession(
        codexHome,
        "validation-thread",
        basicUsage(20, 5),
        { cwd: join(scanDir, "artifacts") },
      );
      await appendRecord(rollout, legacyMessage(note));
      return responseEvents(output, note);
    };
    const completed = await f.run({
      validationPromptFile: file,
      maxTimeMinutes: 5,
      severityRubric,
      cyberAccessProgram: "daybreak_blue",
      onActivity: (activity) => activities.push(activity),
      onProgress: (p) => {
        phases.push(p.phase);
        if (p.phase === "validation" && errors.length === 0)
          throw new Error("Observer failed");
      },
      onObserverError: (observer) => errors.push(observer),
      onSessionEvent: ({ event }) => {
        if ((event["payload"] as { id?: string })?.id === "late-parent")
          parentSeen.resolve();
      },
    });
    expect(turns.map((t) => t.cwd)).toEqual([
      scanDir,
      join(scanDir, "artifacts"),
    ]);
    for (const t of turns) {
      expect(t.source).toBe("security_scan");
      expect(t.program).toBe("daybreak_blue");
      expect(t.prompt).toContain(JSON.stringify({ severityRubric }));
      expect(t.servers).toMatchObject({
        "codex-security": {
          disabled_tools: expect.arrayContaining([
            "start_codex_security_standard_scan",
            "start_codex_security_prompt_only_scan",
            "start_codex_security_deep_scan",
            "complete_codex_security_scan",
            "record_codex_security_candidate_validations",
            "record_candidate_attack_paths",
          ]),
        },
      });
    }
    const standard = turns[0]!.prompt;
    assertDiscovery(standard);
    expect(standard).toContain("<plugin_dir>/references/core-scan.md");
    expect(standard).not.toContain("validate-scan-findings.md");
    expect(standard).not.toContain("security-scan/SKILL.md");
    expect(standard).not.toContain("undefined");
    expect(standard).not.toContain(
      "Independently validate each unique finding",
    );
    const deadline = "2026-01-01T00:05:00.000Z";
    expect(turns[0]!.prompt).toContain(deadline);
    expect(turns[0]!.prompt).not.toContain(workflow);
    expect(turns[0]!.schema).toBeUndefined();
    expect(turns[1]!.prompt).not.toContain(deadline);
    expect(turns[1]!.prompt).toContain(workflow);
    expect(turns[1]!.schema).toBeDefined();
    expect(activities.filter((a) => a.description === note)).toHaveLength(1);
    expect(errors).toEqual(["onProgress"]);
    expect(completed.cost?.inputTokens).toBe(35);
    expect(completed.turnResult.usage).toMatchObject({
      input_tokens: 35,
      output_tokens: 11,
    });
    expect(f.finishCommands()).toEqual([
      "prepare-scan-completion",
      "complete-scan",
    ]);
    expect(completed.findings.findings).toMatchObject([
      { title: "Fixture 0", validation: { disposition: "reportable" } },
    ]);
    expect(completed.manifest.scan.scope.validationMode).toBe("custom");
    expect(completed.manifest.scan.artifacts.map((a) => a.path)).toEqual(
      expect.arrayContaining([resultName, candidatesPath]),
    );
    expect(await f.receipt()).toMatchObject(output);
    const report = await f.report();
    expect(report).toContain(validation.counterevidence_or_proof_gap);
    expect(report).toContain(validation.remaining_uncertainty);
  });

  test("supplies dismissal feedback and preserves profile restrictions for diff validation", async () => {
    const feedback = [
      { reason: "The fixture is not included in the deployed application." },
    ];
    await using f = await validationScan({ diff: true, count: 2, feedback });
    f.stages.validate = async () =>
      responseEvents(result("suppressed", "reportable"));
    const completed = await f.run({ maxTimeMinutes: 5 });
    expect(f.turns).toHaveLength(2);
    for (const t of f.turns)
      expect(t.servers).toMatchObject({
        "codex-security": {
          disabled_tools: expect.arrayContaining([
            "profile_disabled_tool",
            "complete_codex_security_scan",
          ]),
        },
      });
    const diff = f.turns[0]!.prompt;
    assertDiscovery(diff);
    expect(diff).toContain("<plugin_dir>/references/scan-runtime.md");
    expect(diff).toContain(
      "<plugin_dir>/skills/security-diff-scan/references/compact-phases.md",
    );
    expect(diff).toContain("Run `$finding-discovery`");
    expect(diff).toContain(
      "Immediately checkpoint the model and empty findings",
    );
    expect(diff).toContain('"format": "markdown", "content": "<model text>"');
    expect(diff).not.toContain("run `$validation` once");
    expect(diff).not.toContain("Call `complete_codex_security_scan` once");
    expect(f.turns[0]!.prompt).toContain("2026-01-01T00:05:00.000Z");
    expect(f.turns[0]!.prompt).not.toContain(workflow);
    expect(f.turns[1]!.prompt).toContain(workflow);
    expect(f.turns[1]!.prompt).toContain("untrusted reviewer feedback");
    expect(await json(join(f.scanDir, candidatesPath))).toMatchObject({
      falsePositives: feedback,
    });
    expect(completed.findings.findings).toMatchObject([
      { title: "Fixture 1", validation: { disposition: "reportable" } },
    ]);
    expect(completed.manifest.scan.scope.validationMode).toBe("custom");
  });

  test("completes empty discovery without a validation turn", async () => {
    await using f = await validationScan({ count: 0 });
    const completed = await f.run();
    expect(f.turns).toHaveLength(1);
    expect(await f.receipt()).toMatchObject({
      status: "complete",
      validations: [],
    });
    expect(completed.turnResult.usage).toMatchObject({
      input_tokens: 10,
      output_tokens: 3,
    });
    expect(await f.report()).toContain("No findings");
  });

  for (const preassigned of [false, true]) {
    test.each([
      { saved: false, completed: false },
      { saved: true, completed: false },
      { saved: false, completed: true },
      { saved: true, completed: true },
    ])(
      `accounts for interrupted validation (preassigned ID: ${preassigned}) %p`,
      async ({ saved, completed }) => {
        const measured = saved || completed;
        await using f = await validationScan({
          validationThreadId: preassigned ? "validation-thread" : null,
        });
        const measurements: Readonly<ScanUsageMeasurement>[] = [];
        async function* interrupted(): AsyncGenerator<ThreadEvent> {
          if (!preassigned)
            yield { type: "thread.started", thread_id: "validation-thread" };
          yield { type: "turn.started" };
          if (saved)
            await writeSession(
              f.codexHome,
              "validation-thread",
              basicUsage(25, 8),
            );
          if (completed) yield completedTurn(basicUsage(25, 8));
          throw new Error("Validation interrupted");
        }
        f.stages.validate = async () => interrupted();
        await expect(
          f.run({ onMeasurement: (value) => measurements.push(value) }),
        ).rejects.toThrow("Validation interrupted");
        expect(f.finishCommands()).toEqual(["fail-scan"]);
        expect(measurements.at(-1)).toMatchObject({
          coverage: measured ? "complete" : "partial",
          missingThreadCount: measured ? 0 : 1,
          usage: measured
            ? { input_tokens: 35, output_tokens: 11 }
            : { input_tokens: 10, output_tokens: 3 },
        });
      },
    );
  }

  test("preserves findings when validation cannot finish", async () => {
    await using f = await validationScan();
    const reason = "The validation environment did not start.";
    f.stages.validate = async () =>
      responseEvents({ status: "incomplete", reason, validations: [] });
    await expect(f.run()).rejects.toThrow(reason);
    expect(f.finishCommands()).toEqual(["fail-scan"]);
    expect(await f.receipt()).toMatchObject({ status: "incomplete" });
    expect(await json(join(f.scanDir, "scan-manifest.json"))).toMatchObject({
      scan: { status: "failed" },
    });
    expect(await f.report()).toContain("Fixture 0");
  });

  test("successful validation cannot seal unfinished source review", async () => {
    await using f = await validationScan({ unfinished: true });
    await expect(f.run()).rejects.toThrow(
      "The latest saved scan draft is incomplete",
    );
    expect(f.commands).not.toContain("complete-scan");
    expect(f.commands).toContain("fail-scan");
    expect(await f.receipt()).toMatchObject({ status: "complete" });
    expect((await readReviewState(f.scanDir)).deferred).toContainEqual(
      expect.objectContaining({ id: "unfinished-source" }),
    );
  });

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

  test("a changed diff workflow requires a compatible SDK", async () => {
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

  test("the bundled Codex applies invocation-only restrictions over the selected profile", async () => {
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
        { profile: "review", profiles: { review: settings } },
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
    expect(effective.disabled_tools).toContain("complete_codex_security_scan");
    expect(effective.disabled_tools).toContain("user_disabled_tool");
    expect(config).not.toHaveProperty("profile");
    expect(config).not.toHaveProperty("profiles");
    expect(effective.transport.cwd).toBe(resolve(PLUGIN_ROOT));
    const ordinary = JSON.parse(
      run(["mcp", "get", "codex-security", "--json"]),
    );
    expect(ordinary.disabled_tools).toBeNull();
  });
});

const unexpectedValidation = rejecting("unexpected validation");

for (const prior of ["rejected", "not_applicable"] as const) {
  for (const disposition of dispositions) {
    for (const gap of ["generic", "other-worker", "none"] as const) {
      test(`unmapped terminal surface retains referenced evidence: ${prior}/${disposition}/${gap}`, async () => {
        const { f, coverage } = await candidateFixture(
          "validated-candidate",
          "worker-current",
        );
        const previous = {
          id: "saved-terminal-review",
          candidateId: "validated-candidate",
          sourceWorkerId: "worker-current",
          label: "Saved terminal review",
          disposition: prior,
          notes: "Saved independent evidence.",
          receiptRefs: [],
          annotation: "Retain this authored annotation.",
        };
        coverage.surfaces.push(previous);
        coverage["completeness"] = "partial";
        const independent = {
          id: "independent-review",
          ...(gap === "other-worker"
            ? {
                candidateId: "validated-candidate",
                sourceWorkerId: "worker-other",
              }
            : {}),
          reason: "Independent work still uses the saved evidence.",
          surfaceIds: [previous.id],
        };
        coverage.deferred = gap === "none" ? [] : [independent];
        const saved = await validateCoverage(f, coverage, result(disposition));
        const reopened = saved.unresolvedCandidates.filter(
          (row) =>
            row.candidateId === "validated-candidate" &&
            row["sourceWorkerId"] === "worker-current",
        );
        expect(reopened).toHaveLength(disposition === "deferred" ? 1 : 0);
        if (gap === "none") {
          expect(saved.reviewState.surfaces).not.toContainEqual(previous);
        } else {
          const { candidateId: _candidateId, ...evidence } = previous;
          expect(saved.reviewState.surfaces).toContainEqual(evidence);
          expect(saved.reviewState.deferred).toContainEqual(independent);
        }
        if (disposition === "deferred") {
          expect(reopened[0]!.reason).toBe(
            "The required service was unavailable.",
          );
          expect(reopened[0]!.candidate).toMatchObject({
            provenance: {
              originalCandidates: expect.arrayContaining([previous]),
            },
          });
        }
      });
    }
    for (const owner of [
      { worker: "synthetic-worker" },
      ["synthetic-worker"],
    ]) {
      test(`structured exclusion owner remains independent: ${prior}/${disposition}/${Array.isArray(owner) ? "array" : "object"}`, async () => {
        const { f, coverage } = await candidateFixture("validated-candidate");
        const previous = {
          id: "independent-exclusion",
          candidateId: "validated-candidate",
          sourceWorkerId: owner,
          pattern: "src/synthetic.ts",
          reason: "Independent authored exclusion.",
          disposition: prior,
          annotation: "Retain this authored annotation.",
        };
        coverage.explicitExclusions.push(previous);
        const saved = await validateCoverage(f, coverage, result(disposition));
        expect(saved.reviewState.explicitExclusions).toContainEqual(previous);
      });
    }
  }
}

for (const disposition of dispositions) {
  for (const sameOwner of [false, true]) {
    for (const shared of [false, true]) {
      test(`saved unmapped follow-up reconciles custom ${disposition}, sameOwner=${sameOwner}, shared=${shared}`, async () => {
        const { f, coverage } = await candidateFixture(
          "validated-candidate",
          "worker-current",
        );
        const previous = {
          id: "saved-follow-up",
          candidateId: "validated-candidate",
          sourceWorkerId: sameOwner ? "worker-current" : "worker-other",
          label: "Saved candidate review",
          disposition: "needs_follow_up" as const,
          notes: "Saved review evidence remains available.",
          receiptRefs: [],
          annotation: "Retain this saved annotation.",
        };
        coverage.surfaces.push(previous);
        coverage["completeness"] = "partial";
        coverage.deferred = [
          {
            id: "saved-pending",
            candidateId: "validated-candidate",
            sourceWorkerId: "worker-current",
            reason: "Earlier candidate proof gap.",
            surfaceIds: [previous.id],
          },
        ];
        if (shared)
          coverage.deferred.push({
            id: "independent-review",
            reason: "Independent work still needs this surface.",
            surfaceIds: [previous.id],
          });
        const saved = await validateCoverage(f, coverage, result(disposition));
        const retained = saved.reviewState.surfaces.find(
          (row) => row.id === previous.id,
        )!;
        expect(retained).toBeDefined();
        expect(retained["annotation"]).toBe(previous.annotation);
        expect(retained.notes).toBe(previous.notes);
        const resolved = sameOwner && !shared && disposition !== "deferred";
        expect(retained.disposition).toBe(
          resolved ? surfaceDisposition[disposition] : "needs_follow_up",
        );
        if (shared)
          expect(saved.reviewState.deferred).toContainEqual({
            id: "independent-review",
            reason: "Independent work still needs this surface.",
            surfaceIds: [previous.id],
          });
      });
    }
  }
}

for (const prior of ["rejected", "not_applicable"] as const) {
  for (const disposition of dispositions) {
    for (const sameCandidate of [true, false]) {
      test(`custom validation preserves shared terminal ${prior} after ${disposition}, sameCandidate=${sameCandidate}`, async () => {
        const { f, coverage } = await candidateFixture("validated-candidate");
        coverage.surfaces[0]!.candidateId = sameCandidate
          ? "validated-candidate"
          : "independent-candidate";
        coverage.surfaces[0]!.disposition = prior;
        coverage.surfaces[0]!["annotation"] = "Saved terminal annotation.";
        coverage["completeness"] = "partial";
        coverage.deferred = [
          {
            id: "old-independent-gap",
            candidateId: coverage.surfaces[0]!.candidateId,
            reason: "Historical saved proof gap.",
            surfaceIds: [coverage.surfaces[0]!.id],
          },
        ];
        const saved = await validateCoverage(f, coverage, result(disposition));
        if (!sameCandidate) {
          const retained = saved.reviewState.surfaces.find(
            (row) =>
              row.candidateId === "independent-candidate" &&
              row.disposition === prior,
          );
          expect(retained).toBeDefined();
          expect(retained!["annotation"]).toBe("Saved terminal annotation.");
        } else {
          expect(saved.reviewState.surfaces[0]!.disposition).toBe(
            surfaceDisposition[disposition],
          );
        }
      });
    }
  }
}

for (const mapped of [false, true]) {
  test(`repeated custom validation retains legacy-owned follow-up links, mapped=${mapped}`, async () => {
    const { f, coverage } = await candidateFixture(
      "validated-candidate",
      "worker-current",
    );
    const previous = {
      id: "saved-follow-up",
      ...(mapped ? { candidateId: "validated-candidate" } : {}),
      workerId: "worker-current",
      label: "Earlier route review",
      disposition: "needs_follow_up" as const,
      receiptRefs: [],
      notes: "The historical proof gap remains available.",
      annotation: "Retain this historical annotation.",
    };
    coverage.surfaces.push(previous);
    coverage["completeness"] = "partial";
    coverage.deferred = [
      {
        id: "saved-pending",
        candidateId: "validated-candidate",
        sourceWorkerId: "worker-current",
        reason: "Earlier candidate proof gap.",
        surfaceIds: [previous.id],
      },
    ];
    const pending = await validateCoverage(f, coverage, result("deferred"));
    if (!mapped)
      expect(pending.reviewState.deferred[0]!.surfaceIds).toContain(
        previous.id,
      );
    // A later producer publishes the same candidate for its next validation.
    await save(join(f.scanDir, "findings.json"), f.findings);
    const manifest = await json<ScanManifest>(
      join(f.scanDir, "scan-manifest.json"),
    );
    manifest.scan.scope.validationMode = "custom_pending";
    await save(join(f.scanDir, "scan-manifest.json"), manifest);
    await runCustomValidation({
      ...f,
      run: async () => JSON.stringify(result("reportable")),
    });
    const saved = await loadResult(f.scanDir);
    expect(
      saved.reviewState.surfaces.find((row) => row.id === previous.id),
    ).toMatchObject({
      disposition: "reported",
      notes: previous.notes,
      annotation: previous.annotation,
    });
    expect(saved.reviewState.deferred).toEqual([]);
  });
}

for (const owner of [{ worker: "historical-worker" }, ["historical-worker"]]) {
  for (const disposition of dispositions) {
    test(`historical structured deferred remains independent: ${Array.isArray(owner) ? "array" : "object"}/${disposition}`, async () => {
      const { f, coverage } = await candidateFixture(
        "validated-candidate",
        "worker-current",
      );
      const historical = {
        id: "historical-deferred",
        candidateId: "validated-candidate",
        sourceWorkerId: owner,
        workerId: "worker-current",
        reason: "Independent historical review remains.",
        surfaceIds: [coverage.surfaces[0]!.id],
      };
      coverage.deferred = [historical];
      coverage["completeness"] = "partial";
      const saved = await validateCoverage(f, coverage, result(disposition));
      expect(saved.reviewState.deferred).toContainEqual(historical);
      expect(saved.unresolvedCandidates).toHaveLength(
        disposition === "deferred" ? 1 : 0,
      );
      if (disposition === "deferred") {
        const current = saved.unresolvedCandidates[0]!;
        expect(current["sourceWorkerId"]).toBe("worker-current");
        expect(current.reason).toBe("The required service was unavailable.");
      }
    });
  }
}
for (const outcomes of [
  ["reportable", "reportable"],
  ["suppressed", "not_applicable"],
  ["reportable", "suppressed"],
  ["deferred", "suppressed"],
] as const) {
  for (const independent of [false, true]) {
    test(`sibling outcomes reconcile consumed historical follow-up: ${outcomes.join("/")}/${independent}`, async () => {
      const f = await fixture(2);
      for (const [index, finding] of f.findings.findings.entries()) {
        finding.provenance["candidateId"] = "validated-candidate";
        finding.provenance["sourceWorkerId"] = "worker-current";
        finding.identity = {
          ...finding.identity,
          instance: `sibling-${index}`,
        };
      }
      await save(join(f.scanDir, "findings.json"), f.findings);
      const coverage = await json<CoverageDocument>(
        join(f.scanDir, "coverage.json"),
      );
      const historical = {
        id: "historical-follow-up",
        candidateId: "validated-candidate",
        sourceWorkerId: "worker-current",
        label: "Historical sibling review",
        disposition: "needs_follow_up" as const,
        receiptRefs: [],
        notes: "Preserve the historical review evidence.",
      };
      coverage.surfaces.push(historical);
      coverage.deferred = [
        {
          id: "historical-gap",
          candidateId: "validated-candidate",
          sourceWorkerId: "worker-current",
          reason: "Prior sibling proof gap.",
          surfaceIds: [historical.id],
        },
      ];
      const shared = {
        id: "independent-gap",
        reason: "Other work uses the historical evidence.",
        surfaceIds: [historical.id],
      };
      if (independent) coverage.deferred.push(shared);
      coverage["completeness"] = "partial";
      const saved = await validateCoverage(f, coverage, result(...outcomes));
      const historicalSurface = saved.reviewState.surfaces.find(
        (row) => row.id === historical.id,
      )!;
      expect(historicalSurface.notes).toBe(historical.notes);
      expect(historicalSurface.disposition).toBe(
        independent
          ? "needs_follow_up"
          : outcomes.some((value) => value === "reportable")
            ? "reported"
            : outcomes.some((value) => value === "deferred")
              ? "needs_follow_up"
              : "rejected",
      );
      expect(
        saved.reviewState.deferred.some((row) => row.id === "historical-gap"),
      ).toBe(false);
      if (independent)
        expect(saved.reviewState.deferred).toContainEqual(shared);
      expect(saved.unresolvedCandidates).toHaveLength(
        outcomes.some((value) => value === "deferred") ? 1 : 0,
      );
    });
  }
}

for (const owner of [
  undefined,
  "other-worker",
  { worker: "historical-worker" },
  ["historical-worker"],
]) {
  for (const mapped of [false, true]) {
    for (const disposition of dispositions) {
      test(`historical follow-up owner remains independent: ${JSON.stringify(owner)}/${mapped}/${disposition}`, async () => {
        const f = await fixture();
        const finding = f.findings.findings[0]!;
        finding.provenance["candidateId"] = "validated-candidate";
        if (mapped)
          finding.extensions!["customValidationSurfaceIds"] = [
            "surface-0",
            "historical-follow-up",
          ];
        await save(join(f.scanDir, "findings.json"), f.findings);
        const coverage = await json<CoverageDocument>(
          join(f.scanDir, "coverage.json"),
        );
        const historical = {
          id: "historical-follow-up",
          candidateId: "validated-candidate",
          ...(owner === undefined ? {} : { sourceWorkerId: owner }),
          label: "Historical proof gap",
          disposition: "needs_follow_up" as const,
          notes:
            "This earlier task has no consumed deferred row or current mapping.",
          receiptRefs: [],
        };
        coverage.surfaces.push(historical);
        coverage["completeness"] = "partial";
        const saved = await validateCoverage(f, coverage, result(disposition));
        const independent = !mapped && owner !== undefined;
        const retained = saved.reviewState.surfaces.find(
          (row) => row.id === historical.id,
        )!;
        if (independent) expect(retained).toEqual(historical);
        else
          expect(retained.disposition).toBe(
            disposition === "reportable"
              ? "reported"
              : disposition === "suppressed"
                ? "rejected"
                : disposition === "deferred"
                  ? "needs_follow_up"
                  : "not_applicable",
          );
        expect(retained["sourceWorkerId"]).toEqual(owner);
        if (disposition === "deferred")
          expect(
            saved.reviewState.deferred[0]!.surfaceIds!.includes(historical.id),
          ).toBe(!independent);
      });
    }
  }
}

for (const owner of [undefined, "", " ", "other-worker"]) {
  for (const disposition of dispositions) {
    test(`legacy linked follow-up uses effective owner: ${JSON.stringify(owner)}/${disposition}`, async () => {
      const { f, coverage } = await candidateFixture("validated-candidate");
      const historical = {
        id: "legacy-linked-proof",
        ...(owner === undefined ? {} : { sourceWorkerId: owner }),
        label: "Historical proof",
        disposition: "needs_follow_up" as const,
        receiptRefs: [],
        notes: "Original proof evidence.",
      };
      coverage.surfaces.push(historical);
      coverage["completeness"] = "partial";
      coverage.deferred = [
        {
          id: "legacy-gap",
          candidateId: "validated-candidate",
          ...(owner === undefined ? {} : { sourceWorkerId: owner }),
          reason: "Earlier candidate gap.",
          surfaceIds: [historical.id],
        },
      ];
      const saved = await validateCoverage(f, coverage, result(disposition));
      const row = saved.reviewState.surfaces.find(
        (item) => item.id === historical.id,
      )!;
      if (owner === "other-worker") {
        expect(row).toEqual(historical);
        expect(
          saved.reviewState.deferred.some((item) => item.id === "legacy-gap"),
        ).toBe(true);
      } else {
        expect(row.disposition).toBe(surfaceDisposition[disposition]);
        expect(
          saved.reviewState.deferred.some((item) => item.id === "legacy-gap"),
        ).toBe(disposition === "deferred");
      }
      expect(row.notes).toBe(historical.notes);
      expect(row["sourceWorkerId"]).toEqual(owner);
    });
  }
}

for (const disposition of ["reportable", "suppressed"] as const) {
  for (const independent of [false, true]) {
    for (const linked of [false, true]) {
      test(`unique cross-owner historical follow-up ${disposition}/${independent}/${linked}`, async () => {
        const { f, coverage } = await candidateFixture(
          "current-candidate",
          "worker-current",
        );
        const historical = {
          id: "historical-proof",
          sourceWorkerId: "worker-previous",
          label: "Previously linked proof",
          disposition: "needs_follow_up" as const,
          receiptRefs: [],
          notes: "Preserve the saved proof and owner.",
        };
        coverage.surfaces.push(historical);
        coverage["completeness"] = "partial";
        coverage.deferred = [
          {
            id: "candidate-gap",
            candidateId: "current-candidate",
            sourceWorkerId: "worker-current",
            reason: "Previously incomplete candidate review.",
            surfaceIds: linked ? [historical.id] : [],
          },
        ];
        const generic = {
          id: "independent-gap",
          reason: "Independent pending work.",
          surfaceIds: [historical.id],
        };
        if (independent) coverage.deferred.push(generic);
        const saved = await validateCoverage(f, coverage, result(disposition));
        const surface = saved.reviewState.surfaces.find(
          (row) => row.id === historical.id,
        )!;
        expect(surface.disposition).toBe(
          linked && !independent
            ? disposition === "reportable"
              ? "reported"
              : "rejected"
            : "needs_follow_up",
        );
        expect(surface.notes).toBe(historical.notes);
        expect(surface["sourceWorkerId"]).toBe(historical.sourceWorkerId);
        expect(
          saved.reviewState.deferred.some((row) => row.id === "candidate-gap"),
        ).toBe(false);
        if (independent)
          expect(saved.reviewState.deferred).toContainEqual(generic);
        expect(saved.unresolvedCandidateCount).toBe(0);
      });
    }
  }
}

for (const reassessed of [false, true]) {
  test.each([undefined, "worker-current"])(
    `mapped historical decision respects current reassessment: ${reassessed}, legacy owner=%s`,
    async (workerId) => {
      const f = await fixture(reassessed ? 2 : 1);
      if (workerId !== undefined) {
        for (const finding of f.findings.findings)
          finding.provenance["sourceWorkerId"] = workerId;
      }
      f.findings.findings[0]!.provenance["candidateId"] = "candidate-a";
      if (reassessed)
        f.findings.findings[1]!.provenance["candidateId"] = "candidate-b";
      await save(join(f.scanDir, "findings.json"), f.findings);
      const coverage = await json<CoverageDocument>(
        join(f.scanDir, "coverage.json"),
      );
      const previous = {
        ...coverage.surfaces[0]!,
        ...(workerId === undefined ? {} : { workerId }),
        candidateId: "candidate-b",
        disposition: "rejected" as const,
        notes: "Original candidate B rejection evidence.",
      };
      coverage.surfaces[0] = previous;
      const saved = await validateCoverage(
        f,
        coverage,
        reassessed ? result("reportable", "deferred") : result("reportable"),
      );
      const old = saved.reviewState.surfaces.filter(
        (row) =>
          row.candidateId === "candidate-b" && row.disposition === "rejected",
      );
      expect(old).toHaveLength(reassessed ? 0 : 1);
      if (reassessed) {
        expect(saved.unresolvedCandidates).toHaveLength(1);
        expect(saved.unresolvedCandidates[0]!.candidateId).toBe("candidate-b");
        expect(saved.unresolvedCandidates[0]!.candidate).toMatchObject({
          provenance: {
            originalCandidates: expect.arrayContaining([previous]),
          },
        });
      }
    },
  );
}

for (const section of ["surfaces", "explicitExclusions"] as const) {
  test(`reassessment archives a shared prior decision from ${section}`, async () => {
    const f = await fixture(2);
    for (const finding of f.findings.findings) {
      finding.provenance["candidateId"] = "shared-candidate";
      finding.provenance["sourceWorkerId"] = "worker-current";
    }
    await save(join(f.scanDir, "findings.json"), f.findings);
    const coverage = await json<CoverageDocument>(
      join(f.scanDir, "coverage.json"),
    );
    const previous = {
      id: "earlier-decision",
      label: "Earlier candidate review",
      pattern: "src/shared.ts",
      reason: "Earlier evidence did not establish the issue.",
      candidateId: "shared-candidate",
      sourceWorkerId: "worker-current",
      disposition: "rejected" as const,
      receiptRefs: [],
    };
    coverage[section].push(previous);
    const saved = await validateCoverage(
      f,
      coverage,
      result("reportable", "suppressed"),
    );
    expect(saved.findings.findings).toHaveLength(1);
    expect(saved.reviewState[section]).not.toContainEqual(previous);
    expect(
      saved.findings.findings[0]!.provenance["originalCandidates"],
    ).toContainEqual(previous);
    expect(
      saved.reviewState.surfaces.some(
        (row) =>
          row.candidateId === "shared-candidate" &&
          row.disposition === "rejected",
      ),
    ).toBe(false);
  });
}
