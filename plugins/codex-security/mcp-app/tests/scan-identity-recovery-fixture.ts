const { mergeSavedResults } = await importSource(
  "src/workbench/retained-coverage.ts",
);
const { prepareScanFinalization } = await importSource(
  "src/scan-finalization.ts",
);
import assert from "node:assert/strict";
import { readdir, stat, utimes } from "node:fs/promises";
import path from "node:path";
import { readJson } from "./support/json.ts";
import { importSource } from "./import-module.ts";
import { pluginRoot } from "./workbench-command-fixture.ts";
import type { TestContext } from "node:test";
import { fixture, type draftFixture } from "./scan-draft-recovery-fixture.ts";

export type FixtureFinding = Record<string, unknown> & {
  title: string;
  summary: string;
  severity: { level: string };
  locations: Array<{ path: string; startLine: number; endLine?: number }>;
  provenance: Record<string, unknown>;
  extensions?: Record<string, unknown>;
  identity?: { anchor?: string; instance?: string; [key: string]: unknown };
};
type EvidenceProvenance = {
  sourceFindingIds: string[];
  sourceFindings: { id: string; finding: FixtureFinding }[];
  previousFindings: FixtureFinding[];
  originalCandidates: Record<string, unknown>[];
};

export type RecoveredFinding = Pick<
  FixtureFinding,
  "title" | "summary" | "locations" | "severity" | "extensions"
> & {
  candidateId?: string;
  workerMetadata: unknown;
  occurrenceId: string;
  fingerprints: unknown;
  preservedIdentity?: unknown;
  evidenceProvenance?: EvidenceProvenance;
  identity: { anchor: string; instance?: string; [key: string]: unknown };
  findingId: string;
};
export type DraftFixture = ReturnType<typeof draftFixture>;
export const finding = (
  title: string,
  metadata: Record<string, unknown> = {},
): FixtureFinding => ({
  ruleId: "fixture.review",
  title,
  summary: "Synthetic saved evidence must retain its identity.",
  severity: { level: "low" },
  confidence: { level: "high", rationale: "Synthetic persistence fixture." },
  taxonomy: { category: "other", cwe: [] },
  locations: [{ path: "src/example.py", startLine: 1 }],
  remediation: "Complete the review.",
  provenance: { source: "local_plugin" },
  ...metadata,
});

type RecoveryOptions = {
  workers?: Record<string, unknown>[];
  provenanceDetails?: boolean;
};

export async function recoveryPair(
  t: TestContext,
  layout: Parameters<typeof fixture>[1],
) {
  const normal = await fixture(t, layout);
  const recovered = await fixture(t, layout);
  return {
    normal,
    recovered,
    recover: (options?: RecoveryOptions) =>
      recoverAndFinalize(normal, recovered, options),
  };
}

export const savedWorker = (
  root: string,
  id = "reviewer",
  status: "canceled" | "succeeded" = "canceled",
) => ({
  id,
  kind: "discovery",
  status,
  artifact_dir: root,
  result_manifest_path:
    status === "succeeded" ? path.join(root, "result.json") : null,
  attempt: 1,
});

export async function recoverAndFinalize(
  normal: DraftFixture,
  recovered: DraftFixture,
  { workers = [], provenanceDetails = false }: RecoveryOptions = {},
): Promise<{
  normal: RecoveredFinding[];
  recovered: RecoveredFinding[];
  warnings: unknown[];
  recoveredCoverage: Record<string, unknown>;
}> {
  const published = await Promise.all(
    ["scan-manifest.json", "findings.json", "coverage.json"].map((name) =>
      readJson(normal.root, name),
    ),
  );
  const { target, scope } = published[0].scan;
  const scanId = normal.context.scanId!;
  const completed = {
    status: "failed",
    producer: { name: "codex-security-plugin", version: "0.1.0" },
    startedAt: "2026-05-31T18:00:00Z",
    completedAt: "2026-05-31T18:09:00Z",
  };
  const binding = {
    ...completed,
    scanId,
    target,
    scope,
    allowedTargetKinds: [target.kind],
    coverageMode: published[2].mode,
  };
  const warnings: string[] = [];
  const merge = (diagnostics: string[], frozen = {}) =>
    mergeSavedResults(recovered.root, scanId, binding, workers, diagnostics, {
      stopped: true,
      reason: "Interrupted",
      scanMode: normal.context.mode,
      ...frozen,
    });
  const recovery = await merge(warnings);
  const { preservedSources, preservedCheckpointHeads } = recovery[0].scan;
  assert.deepEqual(
    await merge([], {
      frozenSourceDigests: preservedSources,
      checkpointHeads: { ...preservedCheckpointHeads },
    }),
    recovery,
    "Frozen recovery changed the retained documents",
  );
  async function finalize(dir: string, documents: Record<string, any>[]) {
    Object.assign(documents[0].scan, completed, { id: scanId });
    for (const document of documents.slice(1)) document.scanId = scanId;
    const prepared = await prepareScanFinalization(dir, {
      pluginRoot,
      completionBinding: binding,
      recoverUnsealed: true,
      draftDocuments: documents,
    });
    assert.ok(prepared);
    warnings.push(...prepared.warnings);
    return prepared.findings.findings.map((row: Record<string, any>) => {
      const {
        title,
        summary,
        locations,
        severity,
        identity,
        fingerprints,
        findingId,
        occurrenceId,
        provenance = {},
      } = row;
      const {
        sourceFindingIds = [],
        sourceFindings = [],
        previousFindings = [],
        originalCandidates = [],
      } = provenance;
      return {
        title,
        summary,
        locations,
        severity,
        identity,
        fingerprints,
        findingId,
        occurrenceId,
        ...("extensions" in row && { extensions: row.extensions }),
        workerMetadata: provenance.workerId ?? null,
        candidateId: provenance.candidateId ?? null,
        preservedIdentity: provenance.preservedIdentity ?? null,
        ...(provenanceDetails && {
          evidenceProvenance: {
            sourceFindingIds,
            sourceFindings,
            previousFindings,
            originalCandidates,
          },
        }),
      };
    });
  }
  return {
    normal: await finalize(normal.root, published),
    recovered: await finalize(recovered.root, recovery),
    warnings,
    recoveredCoverage: recovery[2],
  };
}

export async function dateDraftFiles(
  root: string,
  time: number,
  preserveOlder = false,
): Promise<void> {
  for (const entry of await readdir(root, { withFileTypes: true })) {
    const target = path.join(root, entry.name);
    if (entry.isDirectory()) await dateDraftFiles(target, time, preserveOlder);
    else if (!preserveOlder || (await stat(target)).mtimeMs > time * 1000)
      await utimes(target, time, time);
  }
}
