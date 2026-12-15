import { fixturePython } from "./support/python.ts";
import { execFile } from "node:child_process";
import { readdir, stat, utimes } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import type { TestContext } from "node:test";
import { fixture, type draftFixture } from "./scan-draft-recovery-fixture.ts";

const execFileAsync = promisify(execFile);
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
  const { stdout } = await execFileAsync(fixturePython, [
    "-c",
    `import json, sys
from pathlib import Path

scripts, normal_dir, stopped_dir, scan_id, workers, mode, details = sys.argv[1:]
sys.path.insert(0, scripts)
from workbench_saved_results import merge_saved_results
from finalize_scan_contract import _prepare_scan_finalization

normal = Path(normal_dir)
stopped = Path(stopped_dir)
published = tuple(json.loads((normal / name).read_text(encoding="utf-8")) for name in (
    "scan-manifest.json", "findings.json", "coverage.json",
))
scan = published[0]["scan"]
completed = dict(status="failed", producer={"name": "codex-security-plugin", "version": "0.1.0"},
                 startedAt="2026-05-31T18:00:00Z", completedAt="2026-05-31T18:09:00Z")
binding = dict(completed, scanId=scan_id, target=scan["target"], scope=scan["scope"],
               allowedTargetKinds=[scan["target"]["kind"]], coverageMode=published[2]["mode"])
warnings = []

def merge(diagnostics, **frozen):
    return merge_saved_results(stopped, scan_id, binding, json.loads(workers), diagnostics,
                               stopped=True, reason="Interrupted", scan_mode=mode, **frozen)

recovery = merge(warnings)
frozen = recovery[0]["scan"]
replayed = merge([], frozen_source_digests=frozen["preservedSources"],
                 checkpoint_heads=frozen["preservedCheckpointHeads"].copy())
assert replayed == recovery, "Frozen recovery changed the retained documents"

def report(row):
    fields = ("title", "summary", "locations", "severity", "identity", "fingerprints", "findingId", "occurrenceId")
    result = {k: row[k] for k in fields}
    if "extensions" in row:
        result["extensions"] = row["extensions"]
    provenance = row.get("provenance", {})
    result.update(workerMetadata=provenance.get("workerId"), candidateId=provenance.get("candidateId"),
                  preservedIdentity=provenance.get("preservedIdentity"))
    if json.loads(details):
        arrays = ("sourceFindingIds", "sourceFindings", "previousFindings", "originalCandidates")
        result["evidenceProvenance"] = {k: provenance.get(k, []) for k in arrays}
    return result

def finalize(root, documents):
    documents[0]["scan"].update(completed, id=scan_id)
    for document in documents[1:]:
        document["scanId"] = scan_id
    prepared = _prepare_scan_finalization(root, completion_binding=binding, recover_unsealed=True,
                                          draft_documents=documents)
    warnings.extend(prepared.warnings)
    return [report(row) for row in prepared.findings["findings"]]

print(json.dumps(dict(normal=finalize(normal, published), recovered=finalize(stopped, recovery),
                      warnings=warnings, recoveredCoverage=recovery[2])))`,
    fileURLToPath(new URL("../../scripts", import.meta.url)),
    normal.root,
    recovered.root,
    normal.context.scanId!,
    JSON.stringify(workers),
    normal.context.mode!,
    JSON.stringify(provenanceDetails),
  ]);
  return JSON.parse(stdout);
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
