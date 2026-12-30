import { createHash } from "node:crypto";
import { existsSync, readdirSync } from "node:fs";
import { dirname, join, posix, relative, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { workerAttemptsPath } from "../workbench/worker-archives.js";
import { asRecord } from "../record.js";
import type { JsonObject } from "../types.js";
import { artifactSource, type WorkerFindingScope } from "../artifact-io.js";
import {
  validateRetainedCoverage,
  validateWorkerReport,
} from "../coverage-publication.js";
import {
  buildFindings,
  recordedScanReceipts,
  parsePersistedScanDraft,
  scanDraftInputSchema,
  retainRecordedReceiptOwnership,
  workerCoverageReceiptLocation,
  validateFindingSemantics,
  type ScanDraftInput,
} from "../artifact-scan-draft.js";
import { readJsonObject } from "./artifacts.js";
import type { DeepScanArtifacts } from "./artifacts.js";
import { errorMessage } from "./errors.js";
import type { AcceptedDiscovery } from "./worker-runner.js";

type Finding = ScanDraftInput["findings"][number];
const publicationIdentitySchema =
  scanDraftInputSchema.shape.findings.element.shape.identity;

export type ScanUnion = Omit<ScanDraftInput, "reviewState"> & {
  /** Host-owned accepted coverage, omitted from the legacy persisted reducer format. */
  sourceCoverage?: ScanDraftInput["reviewState"];
};
const aggregateSchema = scanDraftInputSchema.omit({ reviewState: true });

function publicationIdentity(finding: Finding) {
  return publicationIdentitySchema.safeParse(
    finding.provenance.deepScanPublicationIdentity,
  ).data;
}

/** Keep each surviving aggregate finding's first published identity. */
export function allocatePublicationIdentities(findings: Finding[]): void {
  const retained: Finding[] = [];
  const added: Finding[] = [];
  for (const finding of findings) {
    const identity = publicationIdentity(finding);
    if (identity) retained.push({ ...finding, identity });
    else added.push(finding);
  }
  // Reserve existing allocations first, even if the reducer has reordered groups.
  if (added.length === 0) return;
  const allocated = buildFindings([...retained, ...added], "deep");
  for (const [index, finding] of added.entries()) {
    finding.provenance.deepScanPublicationIdentity =
      allocated[retained.length + index].identity;
  }
}

/** Use the same public identity for live passes, ordinary publication and stopped scans. */
export function restorePublicationIdentity(row: JsonObject) {
  const provenance = asRecord(row.provenance);
  if (!provenance) return;
  const identity = publicationIdentitySchema.safeParse(
    provenance.deepScanPublicationIdentity,
  ).data;
  delete provenance.deepScanRepairGroups;
  delete provenance.deepScanPublicationIdentity;
  if (identity) {
    if (row.identity && !isDeepStrictEqual(row.identity, identity))
      provenance.preservedIdentity ??= row.identity;
    row.identity = identity;
  }
}

export function scanUnionToDraft(result: ScanUnion): ScanDraftInput {
  const { sourceCoverage, ...draft } = structuredClone(result);
  for (const finding of draft.findings) restorePublicationIdentity(finding);
  return {
    ...draft,
    reviewState: sourceCoverage ?? {
      surfaces: [],
      explicitExclusions: [],
      deferred: [],
    },
  };
}

/** Keep v1 checkpoints readable by older binaries. */
export function persistedScanUnion(
  result: ScanUnion,
): Omit<ScanDraftInput, "reviewState"> {
  const { sourceCoverage: _coverage, ...persisted } = result;
  return persisted;
}

export function parseScanUnion(input: unknown): ScanUnion {
  const parsed = aggregateSchema.parse(input);
  validateFindingSemantics(parsed.findings);
  if (parsed.complete === false)
    throw new Error("Saved Deep Scan iteration is incomplete.");
  return parsed;
}

/** Admit exactly the complete semantic result written by an ordinary Standard scan. */
export async function validateDiscoveryArtifacts(
  artifacts: DeepScanArtifacts,
  resultPath: string,
  expectedScanId: string,
  boundScope: WorkerFindingScope = {},
  admission: "new" | "previously-accepted" = "new",
): Promise<ScanDraftInput> {
  const root = dirname(resultPath);
  const context = {
    root,
    repoRoot: root,
    scanRoot: artifacts.scanDir,
    layout: "worker" as const,
    scanId: expectedScanId,
    scope: boundScope.scope,
    includePaths: boundScope.includePaths,
    filePaths: boundScope.filePaths,
    excludePaths: boundScope.excludePaths,
  };
  const stored = await readJsonObject(resultPath, artifacts.workersRoot);
  await retainRecordedReceiptOwnership(context, stored);
  const result = parseStoredScanDraft(
    stored,
    "Standard scan worker",
    expectedScanId,
    parsePersistedScanDraft,
  );
  if (result.complete === false)
    throw new Error(
      "Standard scan worker wrote only a checkpoint; its audit is not complete.",
    );
  // Preserve the existing publication of previously accepted historical payloads.
  if (admission === "new") validateWorkerReport(result);
  validateRetainedCoverage(result.reviewState);
  // Check the worker's own task IDs before qualifying active and closed tasks.
  const closures = result.reviewState.resolvedDeferred ?? [];
  if (closures.length) {
    const active = new Set(
      result.reviewState.deferred.flatMap((row) => [row.id, row.candidateId]),
    );
    const closed = new Set<string>();
    for (const { id } of closures) {
      if (active.has(id))
        throw new Error(
          `Standard scan worker deferred work is still active: ${id}`,
        );
      if (closed.has(id))
        throw new Error(
          `Standard scan worker repeats resolved deferred id: ${id}`,
        );
      closed.add(id);
    }
  }
  const receiptPaths = new Map<string, string>();
  for (const row of result.reviewState.surfaces) {
    for (const ref of row.receiptRefs ?? []) {
      const location = workerCoverageReceiptLocation(
        context,
        ref,
        recordedScanReceipts(row).includes(ref),
      );
      const normalized = relative(
        artifacts.workersRoot,
        join(location.context.root, ...location.components),
      );
      const key = normalized.toLowerCase();
      const previous = receiptPaths.get(key);
      if (previous === normalized) continue;
      if (previous !== undefined)
        throw new Error(
          `Standard scan worker coverage receipt: duplicate artifact path: ${previous} and ${normalized}`,
        );
      receiptPaths.set(key, normalized);
      await artifactSource(
        location.context,
        location.components,
        "Standard scan worker coverage receipt",
      );
    }
  }
  return result;
}

/** Read the last draft of a worker that never finished. It already applies the rejections from its earlier attempts. */
export async function readUnfinishedDraft(
  artifacts: DeepScanArtifacts,
  artifactDir: string,
  scanId: string,
) {
  const attempts = join(dirname(artifactDir), "attempts");
  const archived = existsSync(attempts)
    ? readdirSync(attempts).sort().reverse()
    : [];
  const read = (path: string) => readJsonObject(path, artifacts.workersRoot);
  for (const root of [
    artifactDir,
    ...archived.map((name) => join(attempts, name)),
  ]) {
    // A failed last attempt keeps its checkpoint but not its result.json.
    let path = join(root, "result.json");
    const head = join(root, "checkpoint-head.json");
    if (existsSync(head))
      path = join(root, "checkpoints", String((await read(head)).checkpoint));
    else if (!existsSync(path)) continue;
    const draft = parseStoredScanDraft(
      await read(path),
      "Unfinished discovery worker",
      scanId,
      parsePersistedScanDraft,
    );
    return { path, draft };
  }
}

/** Qualify worker-local IDs and receipt paths before combining accepted coverage. */
export function scanCoverage(
  worker: AcceptedDiscovery,
  scanDir: string,
  additionalModel?: ScanDraftInput["threatModel"],
): ScanDraftInput["reviewState"] {
  const artifactPrefix = relative(scanDir, dirname(worker.resultPath))
    .split(sep)
    .join("/");
  return projectAcceptedReview(
    worker,
    worker.result.reviewState,
    artifactPrefix,
    additionalModel,
  );
}

// Recovery has already resolved receipt paths against the saved worker or
// archive. Live reduction still needs to qualify worker-relative paths.
export function projectAcceptedReview(
  worker: Pick<AcceptedDiscovery, "id" | "attempt">,
  coverage: ScanDraftInput["reviewState"],
  artifactPrefix?: string,
  additionalModel?: ScanDraftInput["threatModel"],
): ScanDraftInput["reviewState"] {
  const archivePrefix =
    artifactPrefix && workerAttemptsPath(artifactPrefix) + "/";
  const provenance = { workerId: worker.id, attempt: worker.attempt };
  const prefix = `${worker.id}-attempt-${worker.attempt}`;
  const project = <T extends Record<string, unknown>>(item: T): T => {
    const result = structuredClone(item);
    const projected = asRecord(result.provenance) ?? {};
    for (const key of [
      "workerId",
      "attempt",
      "sourceId",
      "candidateId",
      "scanReceiptRefs",
    ])
      delete projected[key];
    return {
      ...result,
      provenance: {
        ...projected,
        ...provenance,
        ...(item.id === undefined ? {} : { sourceId: item.id }),
        ...(item.candidateId === undefined
          ? {}
          : { candidateId: item.candidateId }),
      },
      ...(typeof item.candidateId === "string" && {
        candidateId: `${prefix}-candidate-${createHash("sha256").update(item.candidateId).digest("hex")}`,
      }),
    };
  };
  const surfaceIds = new Map<string | undefined, string>();
  const surfaces = coverage.surfaces.map((surface, index) => {
    const id = `${prefix}-surface-${index + 1}`;
    if (!surfaceIds.has(surface.id)) surfaceIds.set(surface.id, id);
    const receipts = surface.receiptRefs ?? [];
    const scanRefs = new Set(
      artifactPrefix && receipts.length ? recordedScanReceipts(surface) : [],
    );
    return {
      ...project(surface),
      id,
      receiptRefs: receipts.map((receipt) => {
        const ref = posix.normalize(receipt);
        return !artifactPrefix ||
          (archivePrefix && ref.startsWith(archivePrefix)) ||
          ref.startsWith(`${artifactPrefix}/`) ||
          scanRefs.has(receipt)
          ? ref
          : `${artifactPrefix}/${ref}`;
      }),
    };
  });
  return {
    reviews: [
      additionalModel
        ? { ...provenance, threatModel: additionalModel }
        : provenance,
    ],
    surfaces,
    explicitExclusions: coverage.explicitExclusions.map(project),
    deferred: coverage.deferred.map((item, index) => ({
      ...project(item),
      id: `${prefix}-deferred-${index + 1}`,
      ...(item.surfaceIds === undefined
        ? {}
        : {
            surfaceIds: item.surfaceIds.map((id) => surfaceIds.get(id) ?? id),
          }),
    })),
    ...(coverage.resolvedDeferred === undefined
      ? {}
      : {
          resolvedDeferred: coverage.resolvedDeferred.map(({ id, reason }) => ({
            id: `${prefix}-resolved-${id}`,
            reason,
          })),
        }),
    ...(coverage.openQuestions === undefined
      ? {}
      : {
          openQuestions: coverage.openQuestions.map((question) =>
            project(typeof question === "string" ? { question } : question),
          ),
        }),
  };
}

export function addScanCoverage(
  aggregate: ScanUnion,
  worker: AcceptedDiscovery,
  scanDir: string,
): void {
  const model = worker.result.threatModel;
  aggregate.threatModel ??= model;
  const additionalModel =
    model && !isDeepStrictEqual(model, aggregate.threatModel)
      ? model
      : undefined;
  const coverage = scanCoverage(worker, scanDir, additionalModel);
  const previous = aggregate.sourceCoverage;
  if (!previous) {
    aggregate.sourceCoverage = coverage;
    return;
  }
  for (const field of [
    "surfaces",
    "explicitExclusions",
    "deferred",
    "reviews",
    "resolvedDeferred",
    "openQuestions",
  ] as const) {
    const rows = coverage[field];
    if (!Array.isArray(rows)) continue;
    const retained = previous[field];
    if (Array.isArray(retained)) {
      for (const row of rows) retained.push(row);
    } else Object.assign(previous, { [field]: rows });
  }
}

export function parseStoredScanDraft<Result extends ScanUnion>(
  value: Record<string, unknown>,
  label: string,
  expectedScanId: string,
  parse: (input: Record<string, unknown>) => Result,
): Result {
  let parsed: Result;
  try {
    parsed = parse(value);
  } catch (error) {
    throw new Error(
      `${label} returned an invalid Standard scan result: ${errorMessage(error)}`,
      {
        cause: error,
      },
    );
  }
  if (parsed.scanId !== expectedScanId) {
    throw new Error(`${label} returned a result for a different scan.`);
  }
  return parsed;
}
