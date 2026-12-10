import type { CoverageDocument } from "../src/models.js";
import { describe, expect, test } from "bun:test";
import { mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { ScanResult, type SeverityLevel } from "../src/index.js";
import { deferredReviewCount } from "../src/result.js";
import { fakeResult } from "./cli-fixtures.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const { manifest, findings, review, mode, threadId, turnResult, coverage } =
  fakeResult();
const options = { manifest, findings, review, mode, threadId, turnResult };

test.each([-1, 1.5, Number.MAX_SAFE_INTEGER + 1, true, "3", null])(
  "ignores invalid deferred counts in older review metadata (%p)",
  (count) => {
    const legacy = { ...review };
    Object.assign(legacy, { deferredCount: count });
    expect(deferredReviewCount(legacy)).toBeUndefined();
  },
);

describe("ScanResult", () => {
  test("distinguishes an empty legacy deferred list from an unreported count", () => {
    expect(fakeResult().toJSON()["review"]).toEqual({
      excludedPaths: [],
      deferredCount: 0,
    });
    const inline = new ScanResult({
      ...options,
      review: { excludedPaths: [] },
      scanDir: "/tmp/scan",
    });
    expect(inline.toJSON()["review"]).toEqual({ excludedPaths: [] });
  });

  test("validates the threshold even when there are no findings", () => {
    expect(() =>
      fakeResult().hasFindingsAtOrAbove("hihg" as SeverityLevel),
    ).toThrow("Unknown severity threshold");
  });
  test("evaluates a severity threshold without filtering findings or changing serialization", () => {
    const result = fakeResult(["informational", "medium"]);
    expect(result.hasFindingsAtOrAbove("high")).toBe(false);
    expect(result.hasFindingsAtOrAbove("medium")).toBe(true);
    expect(result.hasFindingsAtOrAbove("low")).toBe(true);
    expect(fakeResult(["informational"]).hasFindingsAtOrAbove("low")).toBe(
      false,
    );
    expect(
      fakeResult(["informational"]).hasFindingsAtOrAbove("informational"),
    ).toBe(true);
    expect(fakeResult([]).hasFindingsAtOrAbove("informational")).toBe(false);
    expect(result.toJSON()["findings"]).toMatchObject({
      findings: [
        { severity: { level: "informational" } },
        { severity: { level: "medium" } },
      ],
    });
  });

  test("serializes the estimated cost range and the model that produced it", () => {
    const result = fakeResult([], undefined, {
      input_tokens: 1_250,
      cached_input_tokens: 200,
      output_tokens: 30,
    });
    expect(JSON.parse(JSON.stringify(result))).toMatchObject({
      turn: { model: "gpt-5.6-sol" },
      cost: {
        estimatedUsd: 0.00625,
        estimatedUsdRange: { min: 0.00625, max: 0.014675, context: "unknown" },
      },
    });
  });

  test("retained model content only gets a Markdown path when the caller verifies the export", async () => {
    await using fixture = await scopedTemporaryDirectory("model-");
    const scanDir = fixture.path;
    const threatModel = {
      format: "markdown" as const,
      content: "# Component model\n",
      scope: { includePaths: ["services/api"] },
      origin: "generated" as const,
    };
    const retained = {
      ...options,
      scanDir,
      manifest: { ...manifest, scan: { ...manifest.scan, threatModel } },
    };
    const original = join(scanDir, "artifacts", "01_context");
    await mkdir(original, { recursive: true });
    await writeFile(join(original, "threat_model.md"), "# Legacy model\n");
    const legacy = new ScanResult({ ...options, scanDir });
    expect(legacy.toJSON()).toMatchObject({
      threatModel: null,
      threatModelPath: null,
    });
    const path = join(scanDir, "threatmodel.md");
    await writeFile(path, "# Earlier model\n");
    expect(new ScanResult(retained).toJSON()).toMatchObject({
      threatModel,
      threatModelPath: null,
    });
    await writeFile(path, threatModel.content);
    const result = new ScanResult({ ...retained, threatModelPath: path });
    expect(result.pluginVersion).toBe(manifest.scan.producer.version);
    expect(result.manifestPath).toBe(join(scanDir, "scan-manifest.json"));
    expect(result.toJSON()).toMatchObject({
      scanDir,
      threadId,
      threatModel,
      threatModelPath: path,
      artifactsDir: join(scanDir, "artifacts"),
      cost: null,
    });
  });

  test("discovers only a regular SARIF export and respects an explicit absent result", async () => {
    await using fixture = await scopedTemporaryDirectory("sarif-");
    const scanDir = fixture.path;
    const file = join(scanDir, "exports", "results.sarif");
    const result = (sarifPath?: null) =>
      new ScanResult({ ...options, scanDir, sarifPath }).toJSON()["sarifPath"];
    await mkdir(file, { recursive: true });
    expect(result()).toBeNull();
    await rm(file, { recursive: true });
    await writeFile(file, "{}");
    expect(result()).toBe(file);
    expect(result(null)).toBeNull();
    if (process.platform !== "win32") {
      await rm(file);
      await symlink("results.sarif", file);
      expect(result()).toBeNull();
    }
  });
});

for (const historical of [false, true]) {
  for (const sameOwner of [false, true]) {
    for (const terminal of [false, true]) {
      test(`retained finding preserves current proof gap: historical=${historical}, sameOwner=${sameOwner}, terminal=${terminal}`, () => {
        const result = fakeResult(["high"]);
        const finding = result.findings.findings[0]!;
        finding.provenance = {
          ...finding.provenance,
          candidateId: "saved-review",
          sourceWorkerId: "worker-one",
          ...(historical ? { candidateReopened: true } : {}),
        };
        const owner = sameOwner ? "worker-one" : "worker-two";
        const pending = {
          id: "newer-worker-gap",
          candidateId: "saved-review",
          sourceWorkerId: owner,
          reason: "The worker still needs independent validation.",
          candidate: { evidence: "Keep current checkpoint evidence." },
        };
        result.coverage["completeness"] = "partial";
        result.coverage.deferred = [pending];
        result.coverage.surfaces = terminal
          ? [
              {
                id: "current-decision",
                label: "Current accepted decision",
                candidateId: "saved-review",
                sourceWorkerId: owner,
                disposition: "rejected",
                receiptRefs: [],
              },
            ]
          : [];
        const original = structuredClone(finding);
        expect(result.unresolvedCandidates).toEqual(
          !terminal && (historical || !sameOwner) ? [pending] : [],
        );
        expect(result.unresolvedCandidateCount).toBe(
          Number(!terminal && (historical || !sameOwner)),
        );
        expect(finding).toEqual(original);
        expect(result.findings.findings).toHaveLength(1);
      });
    }
  }
}

test("counts distinct candidate identities in current sealed review summaries", () => {
  const pending = {
    id: "pending",
    candidateId: "c1",
    reason: "Inspect the first proof gap.",
  };
  const second = {
    ...pending,
    id: "second",
    reason: "Inspect another proof gap.",
  };
  const other = { ...pending, sourceWorkerId: "another-worker" };
  const review = {
    excludedPaths: [],
    unresolvedCandidates: [pending, second, other],
  };
  const result = new ScanResult({
    manifest: {
      ...manifest,
      scan: { ...manifest.scan, mode: "repository", review },
    },
    findings: {
      documentType: "codex-security.findings",
      schemaVersion: "1.0",
      scanId: "scan",
      findings: [],
    },
    scanDir: "/scan",
    threadId: "",
    turnResult: {},
  });
  expect(result.unresolvedCandidates).toEqual([pending, other]);
  expect(result.unresolvedCandidateCount).toBe(2);
  expect(result.manifest.scan.review?.unresolvedCandidates).toEqual([
    pending,
    second,
    other,
  ]);
});

test.each(["candidateId", "reportId", "ledgerRowId"])(
  "recognizes resolved candidates through legacy extensions.%s",
  (field) => {
    const result = fakeResult(["high"]);
    result.findings.findings[0]!.extensions = { [field]: "resolved" };
    result.coverage.deferred = [
      {
        id: "old",
        candidateId: "resolved",
        reason: "Superseded checkpoint.",
      },
      {
        id: "pending",
        candidateId: "pending",
        reason: "Still awaiting a decision.",
      },
    ];
    expect(
      result.unresolvedCandidates.map((candidate) => candidate.candidateId),
    ).toEqual(["pending"]);
    expect(result.unresolvedCandidateCount).toBe(1);
  },
);

test("counts saved unresolved candidates once per logical worker", () => {
  const result = fakeResult(["high"]);
  result.findings.findings[0]!.provenance["candidateId"] = "confirmed";
  result.coverage["completeness"] = "partial";
  result.coverage.surfaces = [
    {
      id: "rejected",
      label: "Rejected candidate",
      disposition: "rejected",
      receiptRefs: [],
      candidateId: "rejected",
    },
    {
      id: "excluded",
      label: "Not applicable",
      disposition: "not_applicable",
      receiptRefs: [],
      candidateId: "excluded",
    },
  ];
  result.coverage.deferred = [
    { id: "scan-stopped", reason: "Review did not finish." },
    { id: "old", candidateId: "pending", reason: "Awaiting evidence." },
    {
      id: "checkpoint",
      candidateId: "pending",
      reason: "Same saved candidate.",
    },
    {
      id: "confirmed",
      candidateId: "confirmed",
      reason: "Superseded by a finding.",
    },
    {
      id: "rejected",
      candidateId: "rejected",
      reason: "Superseded by rejection.",
    },
    {
      id: "excluded",
      candidateId: "excluded",
      reason: "Superseded by exclusion.",
    },
    {
      id: "worker-a",
      candidateId: "pending",
      sourceWorkerId: "worker-a",
      reason: "Worker A candidate.",
    },
    {
      id: "worker-b",
      candidateId: "pending",
      sourceWorkerId: "worker-b",
      reason: "Worker B candidate.",
    },
  ];
  expect(result.unresolvedCandidateCount).toBe(3);
  expect(result.unresolvedCandidates.map((candidate) => candidate.id)).toEqual([
    "old",
    "worker-a",
    "worker-b",
  ]);
  expect(result.toJSON()).toMatchObject({
    unresolvedCandidateCount: 3,
    unresolvedCandidates: result.unresolvedCandidates,
  });
  expect(result.findings.findings).toHaveLength(1);
  expect(result.hasFindingsAtOrAbove("high")).toBe(true);
  expect(fakeResult([]).unresolvedCandidateCount).toBe(0);
});

test.each([undefined, "rejected", "not_applicable"] as const)(
  "preserves legacy Deep worker ownership with disposition %s",
  (disposition) => {
    const savedCoverage: CoverageDocument = {
      ...coverage,
      surfaces: disposition
        ? [
            {
              id: "worker-a/decision",
              label: "Worker A decision",
              disposition,
              receiptRefs: [],
              candidateId: "shared-id",
              workerId: "worker-a",
            },
          ]
        : [],
      deferred: ["worker-a", "worker-b"].map((workerId) => ({
        id: `${workerId}/pending`,
        candidateId: "shared-id",
        workerId,
        reason: `Evidence retained for ${workerId}.`,
      })),
    };
    delete savedCoverage["completeness"];
    const original = structuredClone(savedCoverage);
    const result = new ScanResult({
      manifest,
      findings,
      coverage: savedCoverage,
      scanDir: "/scan",
      threadId: "thread",
      turnResult: {},
    });
    const pending = disposition
      ? [savedCoverage.deferred[1]!]
      : savedCoverage.deferred;

    expect(result.unresolvedCandidates).toEqual(pending);
    expect(result.unresolvedCandidateCount).toBe(pending.length);
    expect(result.toJSON()).toMatchObject({
      unresolvedCandidates: pending,
      unresolvedCandidateCount: pending.length,
    });
    expect(savedCoverage).toEqual(original);
  },
);

test.each([
  { sourceWorkerId: "worker-a", workerId: "worker-b", expected: 1 },
  { sourceWorkerId: {}, workerId: "worker-b", expected: 0 },
  { sourceWorkerId: " ", workerId: "worker-b", expected: 0 },
  { sourceWorkerId: "", workerId: "worker-b", expected: 0 },
  { sourceWorkerId: " worker-b ", workerId: "worker-b", expected: 1 },
  { sourceWorkerId: [], workerId: "worker-b", expected: 0 },
  { sourceWorkerId: null, workerId: "worker-b", expected: 0 },
  ...[" ", null, undefined].flatMap((sourceWorkerId) =>
    [{}, []].map((workerId) => ({ sourceWorkerId, workerId, expected: 1 })),
  ),
])("preserves canonical coverage-owner precedence: %j", (row) => {
  const result = fakeResult([]);
  result.coverage.surfaces = [
    {
      id: "worker-b/decision",
      label: "Worker B decision",
      candidateId: "shared-id",
      workerId: "worker-b",
      disposition: "rejected",
      receiptRefs: [],
    },
  ];
  result.coverage.deferred = [
    {
      id: "pending",
      candidateId: "shared-id",
      reason: "Saved evidence.",
      sourceWorkerId: row.sourceWorkerId,
      workerId: row.workerId,
    },
  ];
  const original = structuredClone(result.coverage);

  expect(result.unresolvedCandidateCount).toBe(row.expected);
  expect(result.coverage).toEqual(original);
});

test.each(["", " ", "projected", "blank projected alias"])(
  "a saved finding resolves the candidate from its originating worker %j",
  (sourceWorkerId) => {
    const result = fakeResult(["high"]);
    result.findings.findings[0]!.provenance = {
      source: "local_plugin",
      candidateId: "shared-candidate",
      workerId: "worker-one",
    };
    result.coverage.deferred = ["worker-one", "worker-two"].map((workerId) => ({
      id: `${workerId}/pending`,
      ...(sourceWorkerId === "projected" ||
      sourceWorkerId === "blank projected alias"
        ? {
            candidateId:
              sourceWorkerId === "projected"
                ? `${workerId}-attempt-1-candidate-projected`
                : " ",
            provenance: {
              workerId,
              attempt: 1,
              candidateId: "shared-candidate",
            },
          }
        : { candidateId: "shared-candidate", sourceWorkerId, workerId }),
      reason: `Evidence retained for ${workerId}.`,
    }));
    const original = structuredClone(result.coverage);
    expect(result.toJSON()).toMatchObject({
      unresolvedCandidateCount: 1,
      unresolvedCandidates: [result.coverage.deferred[1]],
    });
    expect(result.coverage).toEqual(original);
  },
);

test.each([
  [{ sourceWorkerId: { imported: "worker" } }, {}, undefined],
  [{ sourceWorkerId: ["worker"] }, {}, undefined],
  [{ sourceWorkerId: " " }, {}, undefined],
  [{ sourceWorkerId: {}, workerId: "worker-a" }, {}, "worker-a"],
  [
    { sourceWorkerId: " ", workerId: [] },
    { sourceWorkerId: "worker-a" },
    "worker-a",
  ],
])(
  "resolves candidates using string owner metadata: %j",
  (provenance, extensions, owner) => {
    const result = fakeResult(["high"]);
    const finding = result.findings.findings[0]!;
    finding.provenance = {
      ...finding.provenance,
      ...provenance,
      candidateId: "confirmed",
    };
    finding.extensions = extensions;
    const savedFinding = structuredClone(finding);
    result.coverage.deferred = [
      {
        id: "resolved",
        candidateId: "confirmed",
        sourceWorkerId: owner,
        reason: "Earlier checkpoint.",
      },
      {
        id: "other-worker",
        candidateId: "confirmed",
        sourceWorkerId: "worker-b",
        reason: "Independent review.",
      },
    ];

    expect(
      result.unresolvedCandidates.map((candidate) => candidate.id),
    ).toEqual(["other-worker"]);
    expect(result.toJSON()).toMatchObject({
      unresolvedCandidateCount: 1,
      unresolvedCandidates: [result.coverage.deferred[1]],
    });
    expect(finding).toEqual(savedFinding);
  },
);

test.each([{ metadata: ["worker"] }, { metadata: { imported: "worker" } }])(
  "keeps candidates pending when a coverage decision has structured owner metadata: %j",
  ({ metadata }) => {
    const result = fakeResult([]);
    result.coverage.explicitExclusions = [
      {
        pattern: "src/other.py",
        reason: "Imported decision for an unspecified owner.",
        candidateId: "pending",
        disposition: "rejected",
        sourceWorkerId: metadata,
      },
    ];
    result.coverage.deferred = [
      {
        id: "pending-row",
        candidateId: "pending",
        reason: "Current candidate still needs review.",
      },
    ];
    const savedCoverage = structuredClone(result.coverage);

    expect(result.unresolvedCandidateCount).toBe(1);
    expect(result.unresolvedCandidates).toEqual(result.coverage.deferred);
    expect(result.coverage).toEqual(savedCoverage);
  },
);

test.each(
  [null, [], { imported: "worker" }, "", " ", "worker-a"].map((owner) => ({
    owner,
  })),
)("projects saved deferred owner metadata consistently: %j", ({ owner }) => {
  const result = fakeResult([]);
  result.coverage.deferred = [
    {
      id: "saved-gap",
      candidateId: "pending",
      sourceWorkerId: owner,
      reason: "Saved proof gap remains open.",
    },
  ];
  const saved = structuredClone(result.coverage);
  const expected = owner === null || typeof owner === "string" ? 1 : 0;
  expect(result.unresolvedCandidateCount).toBe(expected);
  expect(result.toJSON()).toMatchObject({
    unresolvedCandidateCount: expected,
  });
  expect(result.coverage).toEqual(saved);
});

test("excludes blank candidate identities without changing saved deferred work", () => {
  const result = fakeResult([]);
  result.coverage.deferred = [
    { id: "generic", reason: "Unfinished review." },
    { id: "blank", candidateId: " \t", reason: "Unfinished review." },
    {
      id: "pending",
      candidateId: "pending",
      reason: "Candidate needs validation.",
    },
  ];

  expect(result.unresolvedCandidates).toEqual([result.coverage.deferred[2]!]);
  expect(result.unresolvedCandidateCount).toBe(1);
  expect(result.coverage.deferred).toHaveLength(3);
});
