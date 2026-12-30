import {
  findingPathMatcher,
  hasFindingLocations,
  type FindingPathScope,
} from "./finding-scope.js";
import { workbenchArgs } from "./workbench-arguments.js";
import type {
  CoverageMode,
  CoverageOpenQuestion,
  CoverageSurface,
  DeferredCoverage,
  Finding,
  InventoryStrategy,
} from "./models.js";
import type { JsonObject } from "./types.js";
import { contractJson } from "./contract-json.js";
import {
  type LoadedContract,
  normalizedScanRelativePath,
  safeRelativePath,
  SEALED_DEFERRED_PATH_RULE,
  sha256Text,
} from "./contract-values.js";
import {
  coverageReceiptComponents,
  receiptChecker,
  validateRetainedCoverage,
  validateWorkerReport,
} from "./coverage-publication.js";
import {
  asRecord,
  canonicalJson,
  isNonEmptyString,
  isRecord as isObject,
} from "./record.js";
import { createHash, randomUUID } from "node:crypto";
import { promises as fs } from "node:fs";
import { basename, dirname, join, posix, relative, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";
import * as z from "zod/v4";
import type {
  ArtifactContext,
  RunArtifactWorkbench,
} from "./artifact-context.js";
import {
  type WorkerFindingScope,
  artifactDestination,
  artifactSource,
  ArtifactUnavailable,
  inspectOptionalPath,
  parseStoredJson,
  readArtifactFile,
  readArtifactJsonObject,
  readArtifactTextWithMetadata,
  replaceArtifactJson,
  replaceArtifactText,
} from "./artifact-io.js";
import { openScanReadRoot, readScanFile } from "./scan-read-root.js";
import { sourceReferenceWarnings } from "./finding-source.js";
import { artifactSchemaDocuments } from "./artifact-contracts.js";
import { projectArtifactToolSchema } from "./artifact-schema-loader.js";
import { saveThreatModelDocument } from "./threat-model-document.js";
import { errorMessage } from "./errors.js";
import { InvalidWorkerDraft } from "./deep-scan/worker-writer.js";
import { hasReceipt, writeWorkerDraft } from "./deep-scan/artifacts.js";
import coverageDocument from "../../schemas/coverage.schema.json" with { type: "json" };
import findingsDocument from "../../schemas/findings.schema.json" with { type: "json" };
import scanManifestDocument from "../../schemas/scan-manifest.schema.json" with { type: "json" };
import { requireFiniteNumbers } from "./helpers/json.js";
import {
  draftReviewState,
  emptyLegacyCoverage,
  loadSealedContract,
} from "./sealed-contract.js";
import {
  type Checkpoint,
  containsSavedFinding,
  containsSavedValue,
  firstByCandidateId,
  genericDeferred,
  type FrozenDraft,
  newestDraftFirst,
  parentModelSource,
  selectDeepReplacement,
  selectObservation,
  selectObservationModel,
  validateTaskOwners,
  withoutPreviousFindings,
} from "./saved-draft-selection.js";
import {
  recoverLegacyWorkerConditions,
  unidentifiedDuplicateCheck,
} from "./finding-normalization.js";
import { workerAttemptsPath } from "./workbench/worker-archives.js";

const draftDefinitions = artifactSchemaDocuments["tools/scan-draft"].$defs;
export const scanDraftInputSchema = projectArtifactToolSchema(
  draftDefinitions.scanDraftInput,
);
// File-authored scan IDs are host-owned.
const fileScanDraftInputSchema = scanDraftInputSchema.extend({
  scanId: z.string().min(1),
});
export const completedScanInputSchema = draftDefinitions.completedScanInput;
export type ScanDraftInput = z.infer<typeof scanDraftInputSchema>;
type DraftCoverage = ScanDraftInput["reviewState"];
export type CompletedScanInput = z.infer<typeof completedScanInputSchema>;

// Dynamic JSON Schema conversion loses the field type. Keep this boundary
// local to the corresponding schema field, including fields omitted in drafts.
function canonicalFieldSchema<T>(schema: object): z.ZodType<T> {
  return z.fromJSONSchema(
    schema as Parameters<typeof z.fromJSONSchema>[0],
  ) as z.ZodType<T>;
}

const manifestFields = scanManifestDocument.properties.scan.properties;
const requiredFields = (schema: z.ZodType) =>
  z.toJSONSchema(schema, { io: "input" }).required ?? [];

// Admit the canonical row shape, requiring only what the author supplies.
function canonicalRows<T>(source: { items: object }, draft: z.ZodType) {
  return canonicalFieldSchema<T[]>({
    ...source,
    items: { ...source.items, required: requiredFields(draft) },
  });
}

const savedModelSchema = z.lazy(() =>
  canonicalFieldSchema<NonNullable<ScanDraftInput["threatModel"]>>({
    ...manifestFields.threatModel,
    $defs: scanManifestDocument.$defs,
  }),
);

// A broken model must not discard the worker's valid findings and reviews.
export function recoverThreatModel(
  value: unknown,
  source: string,
  warnings: string[],
  worker: boolean,
) {
  if (value === undefined) return;
  if (isObject(value)) {
    const model = worker ? { ...value, origin: "recovered" } : value;
    if (savedModelSchema.safeParse(model).success) return model;
  }
  const detail =
    isObject(value) && !("summary" in value) && !("content" in value)
      ? "missing required schema property"
      : "invalid threat model";
  warnings.push(`Skipped malformed saved threat model ${source}: ${detail}.`);
}

// Canonical files can retain fields that the compact tool input does not accept.
// IDs and fingerprints are removed before parsing. Older findings can omit identity.
type CanonicalFinding = Partial<Finding> &
  Pick<
    Finding,
    | "ruleId"
    | "title"
    | "summary"
    | "severity"
    | "confidence"
    | "taxonomy"
    | "locations"
    | "remediation"
    | "provenance"
  >;
const canonicalScanDraftInputSchema = z.lazy(() => {
  // Provisional paths are checked when sealing, not when replaying drafts.
  const { surfaces, deferred, openQuestions } = coverageDocument.properties;
  const provisional = structuredClone(deferred);
  const { items } = provisional.items.properties.paths;
  items.oneOf = items.oneOf.filter(
    (branch) => branch.$comment !== SEALED_DEFERRED_PATH_RULE,
  );
  const findings = {
    ...findingsDocument.properties.findings,
    $defs: findingsDocument.$defs,
  };
  return fileScanDraftInputSchema.extend({
    scope: canonicalFieldSchema<NonNullable<ScanDraftInput["scope"]>>({
      ...manifestFields.scope,
      $defs: scanManifestDocument.$defs,
      required: requiredFields(draftDefinitions.scope),
    }).optional(),
    threatModel: savedModelSchema.optional(),
    findings: canonicalRows<CanonicalFinding>(
      findings,
      draftDefinitions.finding,
    ),
    reviewState: draftDefinitions.reviewState.extend({
      surfaces: canonicalRows<DraftSurface>(surfaces, draftDefinitions.surface),
      deferred: canonicalRows<DraftTask>(
        provisional,
        draftDefinitions.reviewState.shape.deferred.element,
      ),
      openQuestions: z
        .array(
          z.union([
            z.string(),
            canonicalFieldSchema<CoverageOpenQuestion>(openQuestions.items),
          ]),
        )
        .optional(),
    }),
  });
});

type DraftSurface = Partial<CoverageSurface> &
  Pick<CoverageSurface, "label" | "disposition">;
type DraftTask = Partial<DeferredCoverage> & Pick<DeferredCoverage, "reason">;
export type CanonicalDraft = z.infer<typeof canonicalScanDraftInputSchema>;

// Submitted rows have always hashed the schema-parsed JSON as received.
// Saved rows without IDs may have had their keys reordered on disk.
const submittedJson = (row: unknown) => JSON.stringify(row);

function normalizeReview(review: DraftCoverage, encode = canonicalJson) {
  return {
    ...review,
    surfaces: normalizeSurfaces(review.surfaces, encode),
    deferred: normalizeDeferred(review.deferred, encode),
  };
}
type NormalizedReview = ReturnType<typeof normalizeReview>;
type NormalizedDraft<T extends CanonicalDraft = CanonicalDraft> = Omit<
  T,
  "reviewState"
> & { reviewState: NormalizedReview };

export interface ScanDraftResult {
  scanId: string;
  /** Completion of this Standard parent write after reconciling earlier saves. */
  complete?: boolean;
  findingCount: number;
  surfaceCount: number;
  reviewState: Pick<NormalizedReview, "surfaces" | "deferred">;
  operation: "replace";
  status: "draft_written";
  warnings?: string[];
}

/** Keep the receipt compact while making saved work discoverable on resume. */
export function scanDraftToolResponse(
  { reviewState, ...receipt }: ScanDraftResult,
  input: ScanDraftInput,
) {
  function changes<Row extends { id: string }>(
    submitted: { id?: string }[],
    normalized: Row[],
    saved: Row[],
    retain: (row: Row) => boolean = () => true,
  ) {
    const savedIds = new Set(saved.map((row) => row.id));
    const byId = new Map(normalized.map((row) => [row.id, row]));
    return {
      assigned: normalized.flatMap(({ id }, index) =>
        id !== submitted[index].id && savedIds.has(id) ? [{ index, id }] : [],
      ),
      retained: saved.filter(
        (row) => retain(row) && !isDeepStrictEqual(byId.get(row.id), row),
      ),
    };
  }
  const { surfaces, deferred } = input.reviewState;
  const { assigned: assignedSurfaces, retained: retainedSurfaces } = changes(
    surfaces,
    normalizeSurfaces(surfaces, submittedJson),
    reviewState.surfaces,
    needsFollowUp,
  );
  const { assigned: assignedDeferred, retained: retainedDeferred } = changes(
    deferred,
    normalizeDeferred(deferred, submittedJson),
    reviewState.deferred,
  );
  return {
    ...receipt,
    ...(receipt.complete === false && {
      nextStep:
        "This draft is incomplete. Continue the review in this turn. After all pending saves finish, submit the full draft with complete:true. Leave blocked work incomplete.",
    }),
    deferredCount: reviewState.deferred.length,
    ...(retainedSurfaces.length ? { retainedSurfaces } : {}),
    ...(retainedDeferred.length ? { retainedDeferred } : {}),
    ...(assignedSurfaces.length ? { assignedSurfaces } : {}),
    ...(assignedDeferred.length ? { assignedDeferred } : {}),
  };
}

export interface CompletedScanResult extends Pick<
  LoadedContract,
  "manifest" | "findings" | "review"
> {
  scanId: string;
}

/** Host-selected Deep aggregate, separate from model-authored draft fields. */
export interface DeepScanPublication {
  coordinatorGeneration?: number;
  resultPath: string | null;
}

export interface SavedScanDraft {
  inputCheckpoint?: string;
  authored?: boolean;
  input: CanonicalDraft;
  modifiedMs: number;
  head?: boolean;
  attempt?: string;
}

export type NamedDraft = SavedScanDraft & { name: string; result?: true };
export type ArchivedDraft = NamedDraft & { source: string };

const findingIdentitySchema = draftDefinitions.identity;
const findingProvenanceSchema = draftDefinitions.finding.shape.provenance;

/** Stage a parent draft, then publish it under the workbench completion lock. */
export async function recordCodexSecurityScanDraftViaWorkbench(
  context: ArtifactContext,
  input: unknown,
  runWorkbench: RunArtifactWorkbench,
  signal?: AbortSignal,
  publication?: DeepScanPublication,
): Promise<ScanDraftResult> {
  const explicitIds = new Set<string>();
  const parsed = parseScanDraft(input, explicitIds);
  requireBoundScan(context, parsed, true);
  const finalDeepDraft = context.mode === "deep" && parsed.complete !== false;
  if (
    finalDeepDraft &&
    publication === undefined &&
    resolvedDeferred(parsed.reviewState).length > 0
  ) {
    throw new Error(
      "scan draft: terminal Deep drafts cannot resolve child deferred work.",
    );
  }

  for (;;) {
    signal?.throwIfAborted();
    // Deep results replace findings and reviewState while retaining an omitted model.
    // Do not merge older review work into them.
    const preserved = finalDeepDraft
      ? await preserveDeepThreatModel(context, parsed)
      : await preserveScanDraft(context, parsed, { explicitIds });
    const reconciled = preserved.input;
    const contract = requireObject(
      context.targetContract,
      "scan draft: authoritative target contract",
    );
    const trustedTarget = requireObject(
      contract.target,
      "scan draft: authoritative target",
    );
    const trustedScope = requireObject(
      contract.scope,
      "scan draft: authoritative scope",
    );
    const { target, mode } = buildTarget(
      context,
      contract,
      trustedTarget,
      trustedScope,
    );
    const scope = buildScope(context, trustedScope, reconciled.scope);
    const findingScope = {
      ...scope,
      filePaths: requireTextArray(trustedScope.filePaths, "exact files"),
    };
    const scopedFindings =
      context.mode === "deep" || scope.excludePaths.length > 0
        ? findingsWithinScope(reconciled.findings, findingScope)
        : reconciled.findings;
    // Coordinator publication also carries retained historical payloads.
    if (finalDeepDraft && publication === undefined)
      requireFiniteNumbers({ ...parsed, findings: scopedFindings });
    const findings = buildFindings(scopedFindings, context.mode);
    const reviewState = buildCoverage(
      context,
      mode,
      reconciled.reviewState,
      scope,
      target,
    );
    if (context.mode === "standard")
      checkGroupedFindings(reviewState.surfaces, scopedFindings);
    const hasHardening = await readArtifactFile(
      context,
      ["hardening", "hardening.md"],
      "scan draft hardening portfolio",
      () => true,
    ).catch(optionalArtifact);
    const manifestScan: JsonObject = {
      ...(reconciled.complete === false ? { complete: false } : {}),
      target,
      scope,
      ...(reconciled.threatModel === undefined
        ? {}
        : { threatModel: reconciled.threatModel }),
      ...(hasHardening && {
        hardening: { portfolioPath: "hardening/hardening.md" },
      }),
    };

    const draft = {
      findings: { findings },
      reviewState,
      manifest: { scan: manifestScan },
    };
    const checkpoint = finalDeepDraft
      ? { ...reconciled, findings: scopedFindings }
      : parsed;
    const expectedDigest = preserved.previousDigest;
    let documentWarnings: string[] | undefined;
    const checkpointPath = await artifactDestination(
      context,
      ["drafts", `${randomUUID()}.checkpoint.json`],
      "staged scan checkpoint",
    );
    const draftPath = await artifactDestination(
      context,
      ["drafts", `${randomUUID()}.json`],
      "staged scan draft",
    );
    const acceptanceName = `${basename(draftPath, ".json")}.accepted.json`;
    try {
      const { handoffClaimToken: _claim, ...snapshot } = checkpoint;
      const stagedDraft = {
        ...draft,
        ...(publication === undefined
          ? {}
          : { deepScanPublication: publication }),
      };
      // Cleanup must never race an unfinished rename if the other write fails.
      await replaceArtifactJson(checkpointPath, snapshot);
      await replaceArtifactJson(draftPath, stagedDraft);
      const arguments_ = workbenchArgs("write-scan-draft", {
        scanId: checkpoint.scanId,
        draftPath,
        checkpointPath,
        modelThreadId: context.modelThreadId,
        expectedDraftDigest: expectedDigest,
        claimToken: context.handoffClaimToken || undefined,
      });
      const publish = async () => {
        const result = await runWorkbench(arguments_);
        return Array.isArray(result?.warnings)
          ? result.warnings.filter(
              (warning): warning is string => typeof warning === "string",
            )
          : undefined;
      };
      try {
        documentWarnings = await publish();
      } catch (error) {
        const accepted =
          context.mode === "deep" && publication !== undefined
            ? await readArtifactJsonObject(
                context,
                ["drafts", acceptanceName],
                "accepted scan draft",
              ).catch(() => undefined)
            : undefined;
        if (
          accepted?.status === "draft_written" &&
          isDeepStrictEqual(
            accepted.input,
            JSON.parse(
              JSON.stringify({ ...stagedDraft, checkpoint: snapshot }),
            ),
          )
        ) {
          signal?.throwIfAborted();
          documentWarnings = await publish();
        } else {
          if (!workbenchScanDraftConflict(error)) throw error;
          signal?.throwIfAborted();
          continue;
        }
      }
    } finally {
      await Promise.all([
        fs.rm(checkpointPath, { force: true }),
        fs.rm(draftPath, { force: true }),
        fs
          .rm(join(dirname(draftPath), acceptanceName), { force: true })
          .catch(() => {}),
      ]);
    }
    const references =
      context.mode === "standard"
        ? await sourceReferenceWarnings(
            context.repoRoot,
            parsed.findings,
            findingScope,
          )
        : [];
    const result = draftResult(
      reconciled.scanId,
      findings.length,
      reviewState,
      [
        ...(preserved.warnings ?? []),
        ...(documentWarnings ?? []),
        ...references,
      ],
    );
    // A late progress save may leave an accepted final intact or reopen it.
    if (context.mode === "standard")
      result.complete = reconciled.complete !== false;
    return result;
  }
}

// Only synchronous input validation can ask for immediate correction.
function validateDraftInput<T>(workerSubmission: boolean, check: () => T): T {
  if (!workerSubmission) return check();
  try {
    return check();
  } catch (cause) {
    throw new InvalidWorkerDraft(errorMessage(cause), { cause });
  }
}

/** Save a Standard worker draft in its assigned output directory. */
export async function recordCodexSecurityWorkerScanDraft(
  context: ArtifactContext,
  input: unknown,
): Promise<ScanDraftResult> {
  if (context.layout !== "worker") {
    throw new Error(
      "scan draft: this operation requires a bound worker context.",
    );
  }
  const explicitIds = new Set<string>();
  const parsed = validateDraftInput(true, () => {
    const draft = parseScanDraft(input, explicitIds);
    if (context.scanId !== draft.scanId)
      throw new Error(
        "scan draft: scanId does not match the coordinator-bound worker scan.",
      );
    validateRetainedCoverage(draft.reviewState);
    return draft;
  });
  for (const surface of parsed.reviewState.surfaces) {
    if (isObject(surface.provenance)) delete surface.provenance.scanReceiptRefs;
  }
  const findingScope = workerFindingScope(context);
  const { input: scoped, warnings: preservedWarnings } = await writeWorkerDraft(
    context,
    async () => {
      const preserved = await preserveScanDraft(
        context,
        {
          ...parsed,
          findings: findingsWithinScope(parsed.findings, findingScope),
        },
        { explicitIds },
      );
      const destination = await artifactDestination(
        context,
        ["result.json"],
        "worker scan draft",
      );
      await replaceArtifactJson(destination, preserved.input);
      // A late Markdown write must not overwrite the next attempt's model.
      const documentWarning = await saveThreatModelDocument(
        context,
        preserved.input.threatModel,
      );
      if (documentWarning !== undefined)
        (preserved.warnings ??= []).push(documentWarning);
      return preserved;
    },
  );

  return draftResult(
    parsed.scanId,
    scoped.findings.length,
    scoped.reviewState,
    [
      ...(preservedWarnings ?? []),
      ...(await sourceReferenceWarnings(
        context.repoRoot,
        parsed.findings,
        findingScope,
      )),
    ],
  );
}

function draftResult(
  scanId: string,
  findingCount: number,
  reviewState: ScanDraftResult["reviewState"],
  warnings: string[],
): ScanDraftResult {
  return {
    scanId,
    findingCount,
    surfaceCount: reviewState.surfaces.length,
    reviewState,
    operation: "replace",
    status: "draft_written",
    ...(warnings.length ? { warnings } : {}),
  };
}

function workerFindingScope(context: WorkerFindingScope) {
  return {
    includePaths: context.includePaths ?? [context.scope || "."],
    filePaths: context.filePaths,
    excludePaths: context.excludePaths,
  };
}

/** Keep findings with at least one location in the host's requested paths. */
export function findingsWithinScope<
  Finding extends { locations: readonly { path: string }[] },
>(findings: Finding[], scope: FindingPathScope): Finding[] {
  const diff = "has" in scope.includePaths;
  const matches = findingPathMatcher(scope);
  if (!matches) return findings;
  return findings.filter((finding) =>
    finding.locations.some((location) => {
      const path = diff
        ? safeRelativePath(location.path, "finding location")
        : posix.normalize(location.path);
      return matches(path);
    }),
  );
}

/** Keep the semantic input before any replaceable worker or canonical artifact. */
export async function saveScanDraftCheckpoint(
  context: ArtifactContext,
  input: Omit<CanonicalDraft, "reviewState">,
  updateHead = true,
): Promise<void> {
  const { handoffClaimToken: _claim, ...snapshot } = input;
  const contents = JSON.stringify(snapshot, null, 2) + "\n";
  const name = scanDraftCheckpointName(snapshot);
  const parts = ["checkpoints", name];
  const destination = await artifactDestination(
    context,
    parts,
    "scan checkpoint",
  );
  const existing = await readOptionalArtifactTextWithMetadata(context, parts);
  if (!existing) await replaceArtifactText(destination, contents);
  else if (existing.contents !== contents)
    throw new Error(
      "scan checkpoint: existing content does not match its digest.",
    );
  if (context.layout === "worker" && updateHead) {
    const head = await artifactDestination(
      context,
      ["checkpoint-head.json"],
      "scan checkpoint head",
    );
    await replaceArtifactJson(head, { checkpoint: name });
  }
}

/** Only a host checkpoint can bind a worker result to scan-level receipts. */
export function workerReceiptClaim(input: JsonObject) {
  const coverage = input.reviewState ?? input.coverage;
  if (!isObject(coverage) || !Array.isArray(coverage.surfaces)) return;
  const owners = coverage.surfaces.flatMap((surface) =>
    isObject(surface) &&
    isObject(surface.provenance) &&
    "scanReceiptRefs" in surface.provenance
      ? [{ surface, provenance: surface.provenance }]
      : [],
  );
  if (!owners.length) return;
  const { handoffClaimToken: _claim, ...snapshot } = input;
  return {
    name: scanDraftCheckpointName(snapshot),
    contents: JSON.stringify(snapshot, null, 2) + "\n",
    discard() {
      for (const { surface, provenance } of owners) {
        delete provenance.scanReceiptRefs;
        if (!Object.keys(provenance).length) delete surface.provenance;
      }
    },
    // Older writers recorded inherited findings before applying the bound
    // scope. Compare the entire projected payload, including ownership.
    projection(context: WorkerFindingScope) {
      const scope = workerFindingScope(context);
      if (scope.includePaths.includes(".") && !scope.excludePaths?.length)
        return;
      return (recorded: JsonObject) => {
        const { handoffClaimToken: _recorded, ...checkpoint } = recorded;
        const rows = checkpoint.findings;
        if (!Array.isArray(rows) || !rows.every(hasFindingLocations))
          return false;
        const findings = findingsWithinScope(rows, scope);
        return isDeepStrictEqual({ ...checkpoint, findings }, snapshot);
      };
    },
  };
}

export async function retainRecordedReceiptOwnership(
  context: ArtifactContext,
  input: JsonObject,
  frozen?: FrozenDraft,
): Promise<void> {
  const claim = workerReceiptClaim(input);
  if (!claim) return;
  if (frozen) {
    const saved = frozen.checkpoints.find((file) => file.name === claim.name);
    if (saved && saved.bytesDigest === sha256Text(claim.contents)) return;
  } else {
    const saved = await readOptionalArtifactTextWithMetadata(context, [
      "checkpoints",
      claim.name,
    ]);
    if (saved?.contents === claim.contents) return;
  }
  const matches = claim.projection(context);
  if (matches) {
    let recorded = false;
    if (frozen)
      recorded = frozen.checkpoints.some(({ value }) => matches(value));
    else
      await readSavedCheckpoints(context, "current", undefined, (value) => {
        recorded ||= matches(value);
      });
    if (recorded) return;
  }
  claim.discard();
}

function workerPaths(context: ArtifactContext) {
  const scanRoot =
    context.scanRoot ??
    dirname(dirname(dirname(dirname(dirname(context.root)))));
  const output = context.scanRoot
    ? relative(scanRoot, context.root).split(sep).join("/")
    : `artifacts/deep_discovery/workers/${basename(dirname(context.root))}/output`;
  const attempts = workerAttemptsPath(output);
  return {
    scanRoot,
    activePrefix: output + "/",
    archivePrefix: attempts + "/",
    workerRoot: context.scanRoot
      ? dirname(join(scanRoot, attempts))
      : dirname(context.root),
  };
}

export function closesCandidate(surface: Record<string, unknown>): boolean {
  return (
    surface.disposition === "rejected" ||
    surface.disposition === "not_applicable"
  );
}

function candidateDisposition<T extends DraftSurface>(
  surface: T,
): surface is T & { candidateId: string } {
  return closesCandidate(surface) && typeof surface.candidateId === "string";
}

// Check the surviving draft, including earlier dispositions and additions-only
// submissions. Archived candidate evidence is not part of a finding's summary.
function checkGroupedFindings(
  surfaces: CoverageSurface[],
  findings: CanonicalFinding[],
) {
  for (const surface of surfaces) {
    if (surface.groupedFinding === undefined) continue;
    const link = asRecord(surface.groupedFinding);
    const excerpt = link?.summaryExcerpt;
    if (
      surface.disposition !== "rejected" ||
      !isNonEmptyString(surface.candidateId) ||
      !isNonEmptyString(link?.candidateId) ||
      surface.candidateId === link.candidateId ||
      !isNonEmptyString(excerpt) ||
      !findings.some(
        (finding) =>
          finding.provenance.candidateId === link.candidateId &&
          finding.summary.includes(excerpt),
      )
    )
      throw new Error(
        `scan draft: check groupedFinding on surface ${surface.id}. A rejected duplicate needs its own candidateId and a different retained provenance.candidateId. Copy summaryExcerpt verbatim from that finding's current summary, including the validated trigger and effect. Update the surface by ID or leave an unresolved path deferred.`,
      );
  }
}

// Only omitted ownership can be inferred for legacy checkpoints.
function scanReceiptList(surface: JsonObject): unknown[] | undefined {
  const { scanReceiptRefs = [] } = asRecord(surface.provenance) ?? {};
  return Array.isArray(scanReceiptRefs) ? scanReceiptRefs : undefined;
}

export function recordedScanReceipts(surface: JsonObject): unknown[] {
  const refs = scanReceiptList(surface);
  if (!refs) throw new Error("Worker scanReceiptRefs must be a list.");
  return refs;
}

export function workerCoverageReceiptLocation(
  context: ArtifactContext,
  ref: string,
  shared: boolean,
): { context: ArtifactContext; components: string[] } {
  const components = coverageReceiptComponents(ref);
  if (context.layout !== "worker") return { context, components };
  const { scanRoot, activePrefix, archivePrefix } = workerPaths(context);
  const normalized = components.join("/");
  if (
    shared ||
    normalized.startsWith(activePrefix) ||
    normalized.startsWith(archivePrefix)
  ) {
    return { context: { ...context, root: scanRoot }, components };
  }
  return { context, components };
}

function repairableReceiptError(error: unknown): error is Error {
  return (
    error instanceof Error &&
    (error instanceof ArtifactUnavailable ||
      ("code" in error && error.code === "invalid_coverage_receipt_path"))
  );
}

function sameAuthoredSurface(left: DraftSurface, right: DraftSurface): boolean {
  const content = (surface: DraftSurface) => {
    const { provenance, receiptRefs, ...fields } = surface;
    const { scanReceiptRefs: _hostRefs, ...authoredProvenance } =
      asRecord(provenance) ?? {};
    return {
      ...fields,
      receiptRefs: (receiptRefs ?? []).map(posix.normalize),
      provenance: authoredProvenance,
    };
  };
  return isDeepStrictEqual(content(left), content(right));
}

async function qualifyWorkerReceipts(
  context: ArtifactContext,
  input: CanonicalDraft,
  retainedSurface?: (surface: DraftSurface) => DraftSurface | undefined,
): Promise<void> {
  const { scanRoot, activePrefix, archivePrefix } = workerPaths(context);
  for (const surface of input.reviewState.surfaces) {
    if (!surface.receiptRefs) continue;
    const previous = surface.receiptRefs.length
      ? retainedSurface?.(surface)
      : undefined;
    const previousRefs = (previous?.receiptRefs ?? []).map(posix.normalize);
    const previousShared = previous ? (scanReceiptList(previous) ?? []) : [];
    const shared = new Set<string>();
    surface.receiptRefs = await Promise.all(
      surface.receiptRefs.map(async (value) => {
        const ref = posix.normalize(value);
        if (previousRefs.includes(ref) && previousShared.includes(ref)) {
          shared.add(ref);
          return ref;
        }
        if (ref.startsWith(archivePrefix)) return ref;
        const localRef = ref.startsWith(activePrefix)
          ? ref.slice(activePrefix.length)
          : ref;
        // A newly written local receipt wins; otherwise retain its saved owner.
        if (await hasReceipt(context.root, localRef))
          return `${activePrefix}${localRef}`;
        const retained = previousRefs.find((saved) => {
          if (previousShared.includes(saved)) return false;
          if (saved.startsWith(archivePrefix)) {
            const archived = saved.slice(archivePrefix.length);
            return archived.slice(archived.indexOf("/") + 1) === localRef;
          }
          if (saved.startsWith(activePrefix)) {
            let original = saved.slice(activePrefix.length);
            while (original.startsWith("artifacts/archived-receipts/")) {
              const archived = original.slice(
                "artifacts/archived-receipts/".length,
              );
              original = archived.slice(archived.indexOf("/") + 1);
            }
            return original === localRef;
          }
          return false;
        });
        if (retained !== undefined) return retained;
        if (ref.startsWith(activePrefix)) return ref;
        if (await hasReceipt(scanRoot, ref)) shared.add(ref);
        return ref;
      }),
    );
    if (isObject(surface.provenance)) delete surface.provenance.scanReceiptRefs;
    if (shared.size > 0) {
      surface.provenance = {
        ...asRecord(surface.provenance),
        scanReceiptRefs: exactUnion(
          surface.receiptRefs.filter((ref) => shared.has(ref)),
        ),
      };
    }
  }
}

// The SDK writes the validation receipts and a new canonical result after
// the provisional checkpoint. A suppressed or deferred candidate belongs
// in those receipts, not in the final list of reported findings.
async function applyCustomDecisions(
  context: ArtifactContext,
  input: CanonicalDraft,
  previous: SavedScanDraft[],
) {
  const pending = previous.filter(
    (draft) => draft.input.scope?.validationMode === "custom_pending",
  );
  if (input.scope?.validationMode !== "custom" || !pending.length) return;
  const directory = ["artifacts", "custom-validation"];
  const receipts = new Set(
    input.reviewState.surfaces.flatMap((s) => s.receiptRefs ?? []),
  );
  const [source, result] = await Promise.all(
    ["candidates.json", "results.json"].map(async (name) => {
      const path = [...directory, name];
      if (!receipts.has(path.join("/")))
        throw new Error("Custom validation is missing a required receipt.");
      return readArtifactJsonObject(context, path, "Custom validation");
    }),
  );
  if (
    source.scanId !== context.scanId ||
    result.scanId !== context.scanId ||
    result.status !== "complete" ||
    !Array.isArray(source.candidates) ||
    !Array.isArray(result.validations)
  )
    throw new Error(
      "Custom validation requires completed receipts for this scan.",
    );

  const decisions = new Map<string, string>();
  for (const record of result.validations) {
    if (
      !isObject(record) ||
      !isObject(record.validation) ||
      typeof record.candidateId !== "string" ||
      decisions.has(record.candidateId) ||
      typeof record.validation.disposition !== "string" ||
      !["reportable", "deferred", "not_applicable", "suppressed"].includes(
        record.validation.disposition,
      )
    )
      throw new Error(
        "Custom validation contains an invalid candidate decision.",
      );
    decisions.set(record.candidateId, record.validation.disposition);
  }
  const resolved: JsonObject[] = [];
  for (const candidate of source.candidates) {
    if (
      !isObject(candidate) ||
      !isObject(candidate.finding) ||
      typeof candidate.candidateId !== "string" ||
      !decisions.has(candidate.candidateId)
    )
      throw new Error("Custom validation is missing a candidate decision.");
    if (decisions.get(candidate.candidateId) !== "reportable")
      resolved.push(candidate.finding);
    decisions.delete(candidate.candidateId);
  }
  if (decisions.size)
    throw new Error("Custom validation refers to an unknown candidate.");
  for (const { input } of pending) {
    input.findings = input.findings.filter(
      (row) => !resolved.some((candidate) => sameSavedFinding(row, candidate)),
    );
  }
}

export type { FrozenDraftFile, FrozenDraft } from "./saved-draft-selection.js";

// Older drafts omit empty review arrays. Preserve the stored object for
// checkpoint and receipt authentication before filling them in.
function savedReviewState(review: JsonObject) {
  return { surfaces: [], explicitExclusions: [], deferred: [], ...review };
}

function parseWorkerResult(
  value: JsonObject,
  warnings?: string[],
  legacyWarnings = warnings,
) {
  const key = "reviewState" in value ? "reviewState" : "coverage";
  const review = value[key];
  if (isObject(review)) value = { ...value, [key]: savedReviewState(review) };
  return parsePersistedCheckpoint(
    value,
    fileScanDraftInputSchema,
    warnings,
    legacyWarnings,
  );
}

type DraftRecoveryContext = ArtifactContext & {
  prepareSavedDraft?: (
    draft: CanonicalDraft,
    pending: boolean,
  ) => Set<string> | undefined;
  recoverParentFindings?: (document: JsonObject) => Promise<void>;
  skipWorkerResult?: boolean;
  workerWarnings?: string[];
};

function checkpointMetadata(
  name: string,
  modifiedMs: number,
  head: FrozenDraft["head"],
  value: JsonObject,
) {
  const selected = head?.checkpoint === name;
  return {
    name,
    head: selected,
    inputCheckpoint: selected ? head.inputCheckpoint : undefined,
    modifiedMs: selected ? head.modifiedMs : modifiedMs,
    authored: !asRecord(value.reviewState ?? value.coverage)?.mode,
    publication: value.publication,
  };
}

async function replayDraft(
  context: DraftRecoveryContext,
  frozen: FrozenDraft,
  warnings: string[],
) {
  const parent = context.layout === "scan";
  const { result, head } = frozen;
  const parse = (value: JsonObject) =>
    parent
      ? parseCanonicalCheckpoint(value)
      : parseWorkerResult(value, context.workerWarnings, warnings);
  const saved = frozen.checkpoints
    .map(({ name, value, modifiedMs }) => ({
      ...checkpointMetadata(name, modifiedMs, head, value),
      input: parse(structuredClone(value)),
    }))
    .sort(newestDraftFirst);
  let input: CanonicalDraft | undefined;
  if (result) {
    const value = structuredClone(result.value);
    if (!parent) {
      await retainRecordedReceiptOwnership(context, value, frozen);
      recoverFindingRows(value, warnings, true);
    } else await context.recoverParentFindings?.(value);
    input = parse(value);
  }
  return { previous: { input, modifiedMs: result?.modifiedMs ?? 0 }, saved };
}

// Reuse the writer's reconciliation rules when publication stopped between
// saving a checkpoint and replacing the canonical result. Recovery must leave
// the source tree untouched, including archived receipts.
export async function recoverSavedDraft(
  context: DraftRecoveryContext,
  warnings: string[],
  frozen?: FrozenDraft,
  terminalParent?: { modifiedMs: number; attempt: number },
) {
  const replay = frozen && (await replayDraft(context, frozen, warnings));
  let saved = replay?.saved ?? (await readSavedCheckpoints(context, "current"));
  let previous =
    replay?.previous ??
    (context.skipWorkerResult
      ? { input: undefined, modifiedMs: 0 }
      : await readPreviousScanDraft(context, warnings, saved.length > 0));
  if (context.layout === "scan" && context.mode === "deep") {
    for (const { input } of saved)
      input.reviewState.surfaces = normalizeSurfaces(
        input.reviewState.surfaces,
      );
    const replacement = selectDeepReplacement(saved, previous);
    if (replacement) {
      const { partial, source, modifiedMs } = replacement;
      let input = replacement.input;
      for (const progress of partial.toReversed()) {
        input = (
          await preserveScanDraft(context, progress.input, {
            recovering: [{ input, modifiedMs }],
          })
        ).input;
      }
      return {
        input,
        source,
        modifiedMs,
        canonical: previous.input,
        modelSource: parentModelSource(
          input.threatModel,
          source,
          previous.input,
          saved,
        ),
      };
    }
  }
  const observation = selectObservation(
    saved,
    previous,
    context.layout === "worker"
      ? await readArchivedWorkerCheckpoints(context, frozen?.archives)
      : [],
    context.layout === "worker" ? workerPaths(context).activePrefix : "",
    terminalParent,
  );
  if (!observation) return;
  ({ saved, previous } = observation);
  const { archives, head, checkpoint, input, source, modifiedMs } = observation;
  if (input.scanId !== context.scanId)
    throw new Error("Saved draft belongs to a different scan.");
  const selected = {
    source,
    modifiedMs,
    canonical:
      context.layout === "scan" && previous.input
        ? structuredClone(previous.input)
        : undefined,
  };
  // A crash may leave the newest raw checkpoint as the selected input. It
  // must be reconciled as saved evidence, never treated as a fresh submission.
  if (context.layout === "scan" && context.mode === "standard") {
    const drafts: SavedScanDraft[] = [...saved];
    if (previous.input)
      drafts.push({ input: previous.input, modifiedMs: previous.modifiedMs });
    reconcileStandardCandidates(drafts, undefined, {
      warnings,
      stopped: ["failed", "canceled", "interrupted"].includes(
        context.status ?? "",
      ),
    });
  }
  const previousInputs: SavedScanDraft[] = saved.filter(
    (entry) => entry.input !== input,
  );
  if (previous.input && previous.input !== input)
    previousInputs.push({
      modifiedMs: previous.modifiedMs,
      input: previous.input,
    });
  if (context.layout === "scan") {
    if (!checkpoint) await applyCustomDecisions(context, input, previousInputs);
    // A clock tie alone cannot prove a head was published.
    const published =
      !checkpoint ||
      (checkpoint.head &&
        checkpoint.modifiedMs === previous.modifiedMs &&
        isDeepStrictEqual(input.findings, previous.input?.findings));
    const reopened = context.prepareSavedDraft?.(input, !published);
    // A published diff already reconciled scope and collisions. Replay
    // only candidates whose rejection lost its receipt.
    if (
      context.mode === "diff" &&
      head &&
      saved[0] === head &&
      isDeepStrictEqual(previous.input?.findings, head.input.findings) &&
      input.findings.every((row) => row.identity !== undefined)
    ) {
      if (!reopened?.size) return { ...selected, input, modelSource: source };
      for (const { input: prior } of previousInputs)
        prior.findings = prior.findings.filter((row) =>
          reopened.has(findingCandidateId(row) ?? ""),
        );
    }
    for (const prior of previousInputs)
      context.prepareSavedDraft?.(prior.input, true);
  }
  previousInputs.sort((a, b) => a.modifiedMs - b.modifiedMs);
  if (context.layout === "worker" && context.prepareSavedDraft) {
    for (const { input: draft } of [
      { input },
      ...previousInputs,
      ...archives,
    ]) {
      if (draft.reviewState.surfaces.some(closesCandidate))
        await qualifyWorkerReceipts(context, draft, (surface) => surface);
      context.prepareSavedDraft(draft, true);
    }
  }
  // If interrupted twice before the host publishes, reproduce the semantic
  // identities it would have allocated at each prior checkpoint.
  let prior: SavedScanDraft | undefined;
  if (context.layout === "scan" && !previous.input && !head) {
    for (const entry of previousInputs) {
      const value: CanonicalDraft = prior
        ? (
            await preserveScanDraft(context, entry.input, {
              recovering: [prior],
            })
          ).input
        : entry.input;
      prior = {
        input: {
          ...value,
          findings: buildFindings(value.findings, context.mode),
        },
        modifiedMs: entry.modifiedMs,
      };
    }
  }
  const accepted =
    head && (!previous.input || head.modifiedMs >= previous.modifiedMs)
      ? head.input
      : previous.input;
  if (context.layout === "worker" && accepted && accepted !== input)
    preserveWorkerDecisions([accepted], saved);
  // A retry can archive an interrupted write before its checkpoint head
  // advances. Apply the same selection rule within each archived attempt.
  const { archived } = observation;
  const archivedReview = preserveArchivedDecisions(
    archived ? [archived, ...archives] : archives,
  );
  const { input: result } = await preserveScanDraft(context, input, {
    recovering: prior ? [prior] : previousInputs,
    savedArchives: archives,
  });
  const modelSource = selectObservationModel(result, observation);
  if (context.layout === "worker" && input.complete !== false) {
    const owner = (archived ? archivedReview : accepted) ?? input;
    const review = {
      ...result,
      reviewState: structuredClone(owner.reviewState),
    };
    await qualifyWorkerReceipts(context, review, (surface) => surface);
    return { ...selected, input: review, modelSource };
  }
  return { ...selected, input: result, modelSource };
}

// A partial retry can carry unselected decisions into its own result.
function preserveArchivedDecisions(
  archived: ArchivedDraft[],
  retry?: ArtifactContext,
) {
  let newestReview: CanonicalDraft | undefined;
  for (const attempt of Map.groupBy(archived, (row) => row.attempt).values()) {
    const selected = attempt.findIndex((row) => row.head || row.result);
    if (selected <= 0) continue;
    if (attempt[0] === archived[0]) newestReview = attempt[selected].input;
    const pending = attempt.slice(0, selected);
    for (const { input } of pending) delete input.reviewState.resolvedDeferred;
    // Recovery already checked receipts. A live retry must verify them
    // at the archive-qualified paths before carrying forward loose findings.
    const root = retry && openScanReadRoot(workerPaths(retry).scanRoot);
    try {
      preserveWorkerDecisions(
        attempt.slice(selected).map((row) => row.input),
        retry ? pending : attempt,
        root && receiptChecker(root),
      );
    } finally {
      root?.close();
    }
  }
  return newestReview;
}

// A loose observation may contribute independent findings and revisions,
// but cannot reverse the selected worker's candidate decisions. A surface ID
// can independently name a different candidate.
function preserveWorkerDecisions(
  selected: CanonicalDraft[],
  saved: SavedScanDraft[],
  checkReceipt?: ReturnType<typeof receiptChecker>,
) {
  // Partial drafts can omit earlier decisions. Read the newest decision
  // for each candidate, stopping at the last complete selection.
  const decisions = new Map<string, "reported" | "rejected">();
  const reported = (id: string) => decisions.get(id) === "reported";
  for (const draft of selected) {
    for (const item of draft.findings) {
      const id = findingCandidateId(item);
      if (id && !decisions.has(id)) decisions.set(id, "reported");
    }
    for (const surface of draft.reviewState.surfaces) {
      if (!candidateDisposition(surface) || reported(surface.candidateId))
        continue;
      if (checkReceipt) {
        try {
          surface.receiptRefs?.forEach(checkReceipt);
        } catch {
          continue;
        }
      }
      decisions.set(surface.candidateId, "rejected");
    }
    if (draft.complete !== false) break;
  }
  const hasRejections = decisions
    .values()
    .some((value) => value === "rejected");
  for (const { input } of saved) {
    if (input === selected[0]) continue;
    if (hasRejections)
      input.findings = input.findings.filter((row) => {
        const id = findingCandidateId(row);
        return !id || decisions.get(id) !== "rejected";
      });
    for (const surface of input.reviewState.surfaces)
      if (candidateDisposition(surface) && reported(surface.candidateId))
        surface.disposition = "needs_follow_up";
  }
}

function recoverFindingRows(
  document: JsonObject,
  warnings: string[],
  worker = false,
) {
  if (!Array.isArray(document.findings)) return;
  const isDuplicate = unidentifiedDuplicateCheck(document.findings);
  document.findings = document.findings.filter((row, index) => {
    if (
      !isObject(row) ||
      typeof row.summary !== "string" ||
      typeof row.title !== "string" ||
      !Array.isArray(row.locations) ||
      !row.locations.length
    ) {
      warnings.push(
        `Skipped malformed finding ${index + 1}: missing required finding fields.`,
      );
      return false;
    }
    if (isDuplicate?.(row)) {
      if (!worker)
        warnings.push(
          `Skipped malformed finding ${index + 1}: duplicate logical finding.`,
        );
      return false;
    }
    return true;
  });
}

interface PreservedDraft {
  input: NormalizedDraft;
  previousDigest?: string;
  warnings?: string[];
}

async function readDraftSources(
  context: ArtifactContext,
  input: CanonicalDraft,
  recovering?: SavedScanDraft[],
  savedArchives?: ArchivedDraft[],
) {
  const previous = recovering
    ? undefined
    : await readPreviousScanDraft(context);
  if (previous?.input && previous.input.scanId !== input.scanId)
    throw new Error(
      "scan checkpoint: saved result belongs to a different scan.",
    );
  const current =
    recovering ??
    (await readSavedCheckpoints(
      context,
      "current",
      scanDraftCheckpointName(input),
    ));
  const archived =
    context.layout === "worker"
      ? (savedArchives ?? (await readArchivedWorkerCheckpoints(context)))
      : [];
  if (!savedArchives && archived.length)
    preserveArchivedDecisions(archived, context);
  if (previous?.input)
    current.unshift({ input: previous.input, modifiedMs: previous.modifiedMs });
  current.sort(
    (left, right) =>
      right.modifiedMs - left.modifiedMs ||
      Number(right.head ?? false) - Number(left.head ?? false),
  );
  return { previousDigest: previous?.digest, current, archived };
}

async function preserveScanDraft(
  context: ArtifactContext,
  input: CanonicalDraft,
  {
    recovering,
    savedArchives,
    explicitIds,
  }:
    | {
        recovering: SavedScanDraft[];
        savedArchives?: ArchivedDraft[];
        explicitIds?: never;
      }
    | {
        recovering?: never;
        savedArchives?: never;
        explicitIds: ReadonlySet<string>;
      },
): Promise<PreservedDraft> {
  const saveCheckpoint =
    context.layout === "worker" && recovering === undefined;
  validateDraftInput(saveCheckpoint, () => {
    requireFiniteNumbers(input);
    if (context.layout === "worker") validateWorkerReport(input);
  });
  const warnings: string[] = [];
  const requested = resolvedDeferred(input.reviewState);
  const saveClosure = saveCheckpoint && requested.length > 0;
  const saveObservation = saveCheckpoint && !saveClosure;
  let result = structuredClone(input);
  const { previousDigest, current, archived } = await readDraftSources(
    context,
    input,
    recovering,
    savedArchives,
  ).catch(async (error: unknown) => {
    // Failed source reads must still preserve valid submitted progress.
    if (saveObservation) {
      await qualifyWorkerReceipts(context, input);
      await saveScanDraftCheckpoint(context, input, false);
    }
    throw error;
  });
  const archivedReceipts = new Map<string, string>();
  const receiptName = (ref: string) =>
    ref
      .split("/")
      .filter((part) => part && part !== ".")
      .join("/");
  function archivedReceipt(ref: string) {
    const name = archivedReceipts.get(ref);
    if (name)
      return {
        context: { ...context, root: scanRoot },
        components: coverageReceiptComponents(name),
      };
  }
  const copiedArchiveRefs = new Map<string, string>();
  const { scanRoot, activePrefix, archivePrefix } = workerPaths(context);
  for (const source of archived) {
    for (const row of source.input.reviewState.surfaces) {
      if (!row.receiptRefs) continue;
      const shared = row.receiptRefs.length ? recordedScanReceipts(row) : [];
      row.receiptRefs = row.receiptRefs.map((ref) => {
        if (shared.includes(ref) || !ref.startsWith(archivePrefix)) return ref;
        // The copy retains its source attempt in its path, while the current
        // output owns the bytes used by this publication and future retries.
        const retained = `${activePrefix}artifacts/archived-receipts/${ref.slice(archivePrefix.length)}`;
        copiedArchiveRefs.set(ref, retained);
        archivedReceipts.set(retained, receiptName(ref));
        return retained;
      });
    }
  }
  for (const draft of [result, ...current.map((source) => source.input)]) {
    for (const row of draft.reviewState.surfaces) {
      if (row.receiptRefs)
        row.receiptRefs = row.receiptRefs.map(
          (ref) => copiedArchiveRefs.get(ref) ?? ref,
        );
    }
  }
  if (context.layout === "worker") {
    for (const source of current)
      await qualifyWorkerReceipts(context, source.input, (surface) => surface);
  }
  const currentReceipts = new Set(
    current.flatMap(({ input }) =>
      input.reviewState.surfaces.flatMap((row) => row.receiptRefs ?? []),
    ),
  );
  const savedSources = [...current, ...archived];
  const sources = savedSources.map(({ input }) => input);
  const savedSurfaces = sources.flatMap(
    (source) => source.reviewState.surfaces,
  );
  if (!recovering && context.layout === "scan" && context.mode === "standard")
    reconcileStandardCandidates(savedSources, result);
  // Recover legacy task IDs before checking ownership or saving new work.
  let savedDeferred: DraftTask[] | undefined;
  for (const { reviewState } of sources) {
    if (!reviewState.deferred.some((row) => row.id === undefined)) continue;
    savedDeferred ??= sources.flatMap((source) => source.reviewState.deferred);
    reviewState.deferred = normalizeDeferred(
      recoverRowIds(reviewState.deferred, savedDeferred, "deferred"),
    );
  }
  if (explicitIds && result.reviewState.deferred.length && sources.length)
    validateDraftInput(saveCheckpoint, () =>
      validateTaskOwners(result.reviewState.deferred, explicitIds, sources),
    );
  const ambiguousSurfaceIds = new Set<string>();
  for (const draft of [result, ...sources]) {
    const seen = new Set<string>();
    for (const surface of draft.reviewState.surfaces) {
      if (typeof surface.id !== "string") continue;
      if (seen.has(surface.id)) ambiguousSurfaceIds.add(surface.id);
      seen.add(surface.id);
    }
  }
  // A new disposition resolves fresh evidence before closeout joins prior receipts.
  const sameSurface = (left: DraftSurface, right: DraftSurface) =>
    (typeof left.id === "string" &&
      left.id === right.id &&
      !ambiguousSurfaceIds.has(left.id)) ||
    sameAuthoredSurface(left, right);
  if (context.layout === "worker") {
    // Retained observations keep saved ownership; fresh observations use this worker.
    const byId = Map.groupBy(savedSurfaces, (row) => row.id);
    await qualifyWorkerReceipts(context, result, (surface) => {
      const previous = byId
        .get(surface.id)
        ?.find((saved) => sameSurface(surface, saved));
      return previous?.disposition === surface.disposition
        ? previous
        : undefined;
    });
    // Keep the observation's receipt owners isolated during reconciliation.
    // Either checkpoint path saves the findings before the merge can edit them.
    input = { ...result, reviewState: structuredClone(result.reviewState) };
    if (saveObservation) await saveScanDraftCheckpoint(context, input, false);
  }
  // Older checkpoints can omit IDs already assigned in their published output.
  for (const { reviewState } of sources) {
    const { surfaces } = reviewState;
    if (surfaces.some((row) => row.id === undefined)) {
      const rows = recoverRowIds(surfaces, savedSurfaces, "surface");
      const normalized = normalizeSurfaces(rows);
      // Retain explicit duplicate IDs so closure checks can still detect ambiguity.
      reviewState.surfaces = rows.map((row, index) =>
        row.id === undefined ? normalized[index] : row,
      );
    }
  }
  const ambiguousDeferredIds = ambiguousGenericDeferredIds(sources);
  const keepsGenericWork = (row: JsonObject) =>
    ambiguousGenericEntry(row, ambiguousDeferredIds);
  const retainedFinal =
    input.complete === false
      ? savedSources.find(({ input }) => input.complete !== false)
      : undefined;
  if (retainedFinal) result = structuredClone(retainedFinal.input);
  for (const { scope, threatModel } of sources) {
    if (result.scope === undefined && scope !== undefined) result.scope = scope;
    if (result.threatModel === undefined && threatModel !== undefined)
      result.threatModel = structuredClone(threatModel);
  }

  const reopenedSurfaces = new Set<DraftSurface>();
  if (retainedFinal) {
    const terminalOutcomeIds = completedCandidateIds(retainedFinal.input);
    for (const surface of result.reviewState.surfaces) {
      if (
        includesWork(terminalOutcomeIds, surface) &&
        typeof surface.id === "string"
      )
        terminalOutcomeIds.add(surface.id);
    }
    const closedIds = new Set(
      resolvedDeferred(result.reviewState).map((row) => row.id),
    );
    const retainedIndex = savedSources.indexOf(retainedFinal);
    const progressSources = savedSources
      .filter(
        (source, index) =>
          source.input.complete === false &&
          (index < retainedIndex ||
            (source.attempt === retainedFinal.attempt &&
              source.modifiedMs === retainedFinal.modifiedMs)),
      )
      .map(({ input }) => input)
      .reverse();
    progressSources.push(input);
    const terminalSurfaceIds = new Set(
      result.reviewState.surfaces
        .filter((row) => !needsFollowUp(row))
        .flatMap(coverageIds),
    );
    const reopenableIds = terminalSurfaceIds.union(closedIds);
    const terminalWorkIds = reopenableIds.union(terminalOutcomeIds);
    for (const id of result.reviewState.deferred.flatMap(coverageIds))
      terminalWorkIds.add(id);
    const retainedHasOutstandingWork =
      result.reviewState.deferred.length > 0 ||
      result.reviewState.surfaces.some(needsFollowUp);
    let acceptProgress = retainedHasOutstandingWork;
    for (const observation of progressSources) {
      const progress = structuredClone(observation);
      const review = progress.reviewState;
      const deferred = review.deferred.filter(
        (row) =>
          !hasDeferredOutcome(row, terminalOutcomeIds, ambiguousDeferredIds),
      );
      const pending = linkedSurfaces(deferred);
      const linked = linkedSurfaces(review.deferred);
      review.surfaces = review.surfaces.filter(
        (surface) =>
          !needsFollowUp(surface) ||
          !linked.has(surface.id) ||
          pending.has(surface.id),
      );
      const reopenedIds = new Set(
        deferred.flatMap(coverageIds).filter((id) => reopenableIds.has(id)),
      );
      const newWork = [
        ...review.deferred,
        ...review.surfaces.filter(needsFollowUp),
      ].some((row) => !includesWork(terminalWorkIds, row));
      if (reopenedIds.size > 0 || newWork) acceptProgress = true;
      if (!acceptProgress) {
        // A late progress message cannot reopen a terminal assessment.
        // Retain its independent findings and evidence during recovery.
        if (recovering)
          sources.unshift({
            ...progress,
            reviewState: {
              ...review,
              surfaces: [],
              deferred: [],
              openQuestions: [],
              explicitExclusions: [],
            },
          });
        continue;
      }
      result.complete = false;
      const resolved = reconcileDeferredSurfaces(
        review,
        sources,
        reopenedIds,
        new Set(),
        ambiguousDeferredIds,
        [],
      );
      for (const surface of resolved) reopenedSurfaces.add(surface);
      result.reviewState = preserveScanCoverage(
        structuredClone({
          ...result.reviewState,
          deferred,
          surfaces: review.surfaces.filter(
            (surface) =>
              (keepsGenericWork(surface) ||
                !coverageIds(surface).some((id) =>
                  terminalOutcomeIds.has(id),
                )) &&
              (retainedHasOutstandingWork ||
                !needsFollowUp(surface) ||
                !includesWork(terminalSurfaceIds, surface) ||
                includesWork(reopenedIds, surface) ||
                pending.has(surface.id)),
          ),
        }),
        result.reviewState,
        ambiguousDeferredIds,
      );
      sources.unshift(progress);
    }
  }
  const selectedReceiptsBySurface = new Map<string, Set<string>>();
  // Newer observations replace older receipts for the same surface.
  for (const { reviewState } of [result, ...sources].reverse()) {
    for (const { id, receiptRefs } of reviewState.surfaces)
      if (id !== undefined)
        selectedReceiptsBySurface.set(id, new Set(receiptRefs));
  }
  const currentCandidateIds = completedCandidateIds(result);
  const { closedDeferredIds, resolvedSurfaces } = validateDraftInput(
    saveClosure,
    () =>
      reconcileResolvedDeferred(
        result,
        requested,
        sources,
        savedSources,
        ambiguousDeferredIds,
        retainedFinal?.input,
      ),
  );
  for (const surface of reopenedSurfaces) resolvedSurfaces.add(surface);
  if (saveClosure) await saveScanDraftCheckpoint(context, input, false);

  const resolvedFollowUpSurfaces = sources.flatMap(({ reviewState }) => {
    const { deferred, surfaces } = reviewState;
    const resolved =
      deferred.length > 0 &&
      deferred.every((row) =>
        hasDeferredOutcome(row, currentCandidateIds, ambiguousDeferredIds),
      );
    return resolved ? surfaces.filter(needsFollowUp) : [];
  });

  for (const source of sources) {
    const rows = result.reviewState.surfaces;
    const byId = Map.groupBy(rows, (row) => row.id);
    // Different explicit IDs cannot match. Anonymous rows still need the full search.
    const relevant = (row: DraftSurface) =>
      row.id === undefined || byId.has(undefined)
        ? rows
        : (byId.get(row.id) ?? []);
    const isArchive = archived.some((entry) => entry.input === source);
    for (const previous of source.reviewState.surfaces) {
      const inherited = scanReceiptList(previous);
      const priorRefs = previous.receiptRefs;
      const repair = isArchive && priorRefs && priorRefs.length > 1;
      if (!inherited?.length && !repair) continue;
      const current = relevant(previous).find(
        (surface) =>
          coverageEntryPresent([surface], previous, ambiguousDeferredIds) &&
          (resolvedSurfaces.has(previous) ||
            (surface.disposition === previous.disposition &&
              sameSurface(surface, previous))),
      );
      if (!current) continue;
      // A retry can repair a single broken receipt on an otherwise unchanged
      // review. Keep independent evidence from that archive alongside the fix.
      if (
        repair &&
        current.receiptRefs?.length &&
        sameAuthoredSurface(
          { ...current, receiptRefs: [] },
          { ...previous, receiptRefs: [] },
        )
      ) {
        const valid: string[] = [];
        let repaired = false;
        for (const ref of priorRefs) {
          try {
            const location =
              archivedReceipt(ref) ??
              workerCoverageReceiptLocation(
                context,
                ref,
                recordedScanReceipts(previous).includes(ref),
              );
            await artifactSource(
              location.context,
              location.components,
              "archived coverage receipt",
            );
            valid.push(ref);
          } catch (error) {
            if (!repairableReceiptError(error)) throw error;
            repaired = true;
          }
        }
        if (repaired)
          current.receiptRefs = exactUnion(current.receiptRefs, valid);
      }
      if (!inherited?.length) continue;
      const refs = new Set((current.receiptRefs ?? []).map(posix.normalize));
      const retained = inherited.filter(
        (ref) => typeof ref === "string" && refs.has(ref),
      );
      if (retained.length === 0) continue;
      current.provenance = {
        ...asRecord(current.provenance),
        scanReceiptRefs: exactUnion(scanReceiptList(current) ?? [], retained),
      };
    }
    const deferred = result.reviewState.deferred;
    const dispositions =
      result.reviewState.surfaces.filter(candidateDisposition);
    let candidateRows: Map<string, DraftTask | DraftSurface> | undefined;
    for (const pending of source.reviewState.deferred) {
      if (pending.candidate === undefined && pending.finding === undefined)
        continue;
      const candidateId = pending.candidateId ?? pending.id;
      if (typeof candidateId !== "string") continue;
      const finding = result.findings.find(
        (item) => findingCandidateId(item) === candidateId,
      );
      if (finding) {
        const { provenance } = finding;
        if (pending.candidate !== undefined)
          provenance.originalCandidates = exactUnion(
            asArray(provenance.originalCandidates),
            [pending.candidate],
          );
        if (isObject(pending.finding))
          preserveFindingDetails(finding, pending.finding);
      } else {
        candidateRows ??= firstByCandidateId([
          ...deferred.filter((row) => !keepsGenericWork(row)),
          ...dispositions,
        ]);
        const candidateRow = candidateRows.get(candidateId);
        if (candidateRow) {
          for (const field of ["candidate", "finding"] as const) {
            if (pending[field] !== undefined)
              candidateRow[field] ??= structuredClone(pending[field]);
          }
        }
      }
    }
    mergeSavedFindings(result.findings, source.findings, dispositions);
    const resolvedIds = completedCandidateIds(result);
    const pendingIds = new Set(
      deferred
        .filter((item) => !keepsGenericWork(item))
        .map((item) => item.candidateId ?? item.id),
    );
    const previousCoverage = {
      ...source.reviewState,
      deferred: source.reviewState.deferred.filter(
        (row) =>
          !hasDeferredOutcome(row, resolvedIds, ambiguousDeferredIds) &&
          !(row.id !== undefined && closedDeferredIds.has(row.id)),
      ),
      surfaces: source.reviewState.surfaces.filter((surface) => {
        if (resolvedSurfaces.has(surface)) return false;
        const candidateId = surface.candidateId ?? surface.id;
        return (
          (keepsGenericWork(surface) ||
            typeof candidateId !== "string" ||
            (!resolvedIds.has(candidateId) &&
              (needsFollowUp(surface) || !pendingIds.has(candidateId)))) &&
          !coverageEntryPresent(
            relevant(surface),
            surface,
            ambiguousDeferredIds,
          ) &&
          !(
            needsFollowUp(surface) &&
            coverageEntryPresent(resolvedFollowUpSurfaces, surface)
          )
        );
      }),
      openQuestions:
        result.complete === false ? source.reviewState.openQuestions : [],
    };
    const incoming = structuredClone(previousCoverage.surfaces);
    const combined = rows.concat(incoming);
    // Deduplicate ambiguous IDs before a later update can distinguish identical copies.
    result.reviewState.surfaces =
      source === sources.at(-1) ||
      new Set(combined.map((row) => row.id)).size < combined.length
        ? exactUnion(combined)
        : combined;
    // Only collapsed rows can still be absent under the stricter coverage comparison.
    if (result.reviewState.surfaces.length === combined.length)
      previousCoverage.surfaces = [];
    preserveScanCoverage(
      result.reviewState,
      previousCoverage,
      ambiguousDeferredIds,
    );
  }
  const reviewState = normalizeReview(result.reviewState);
  result.reviewState = reviewState;
  if (context.layout === "worker") {
    // Older checkpoints predate the coordinator's requested-path binding.
    result.findings = findingsWithinScope(
      result.findings,
      workerFindingScope(context),
    );
  }
  const sharedReceipts = new Set(
    context.layout === "worker"
      ? [result, ...sources].flatMap((draft) =>
          draft.reviewState.surfaces.flatMap((row) =>
            row.receiptRefs?.length ? recordedScanReceipts(row) : [],
          ),
        )
      : [],
  );
  const receiptLocation = (ref: string) =>
    workerCoverageReceiptLocation(context, ref, sharedReceipts.has(ref));
  // Archived attempts move their receipt files with them. Copy only evidence
  // still retained by this draft into its current, independently bound output.
  // Superseded surfaces must not reserve a discarded receipt's spelling.
  for (const ref of new Set(
    reviewState.surfaces.flatMap((row) => row.receiptRefs),
  )) {
    if (!currentReceipts.has(ref) || !archivedReceipts.has(ref)) continue;
    try {
      const { context, components } = receiptLocation(ref);
      await artifactSource(context, components, "saved coverage receipt");
      archivedReceipts.delete(ref);
    } catch {
      // A saved reference may outlive its copied receipt. Keep its archive
      // origin for the normal copy/repair path, including destination checks.
    }
  }
  const retainedSelectedReceiptRefs = new Set(
    reviewState.surfaces.flatMap((row) =>
      row.receiptRefs.filter((ref) =>
        selectedReceiptsBySurface.get(row.id)?.has(ref),
      ),
    ),
  );
  const receiptPaths = new Map<string, string>();
  for (const ref of retainedSelectedReceiptRefs) {
    let components: string[];
    try {
      const location = receiptLocation(ref);
      components = location.components;
      const source = archivedReceipt(ref) ?? location;
      await artifactSource(
        source.context,
        source.components,
        "selected coverage receipt",
      );
    } catch {
      // Unavailable evidence cannot win a spelling preference. The normal
      // copy/repair and discovery validation paths still report its error.
      continue;
    }
    const normalized = components.join("/");
    const key = normalized.toLowerCase();
    if (!receiptPaths.has(key)) receiptPaths.set(key, normalized);
  }
  for (const row of reviewState.surfaces) {
    for (const ref of row.receiptRefs) {
      const normalized = receiptName(ref);
      const key = normalized.toLowerCase();
      const origin = archivedReceipts.get(ref);
      if (!origin && selectedReceiptsBySurface.get(row.id)?.has(ref)) {
        if (!receiptPaths.has(key)) receiptPaths.set(key, normalized);
        continue;
      }
      let sourceRoot: string;
      try {
        const location = archivedReceipt(ref) ?? receiptLocation(ref);
        // receiptLocation validated the literal ref for non-archived receipts.
        if (origin) coverageReceiptComponents(ref);
        const previous = receiptPaths.get(key);
        if (previous !== undefined && previous !== normalized)
          throw Object.assign(
            new Error(
              `coverage receipt: duplicate artifact path: ${previous} and ${normalized}`,
            ),
            { code: "invalid_coverage_receipt_path" },
          );
        sourceRoot = await artifactSource(
          location.context,
          location.components,
          origin ? "archived coverage receipt" : "saved coverage receipt",
        );
      } catch (error) {
        const closesSavedSurface = [...resolvedSurfaces].some((surface) =>
          surface.receiptRefs?.includes(ref),
        );
        const referencesReceipt = (surface: DraftSurface) =>
          surface.id === row.id && surface.receiptRefs?.includes(ref);
        const unchangedDisposition = sources.some(({ reviewState }) =>
          reviewState.surfaces.some(
            (surface) =>
              surface.disposition === row.disposition &&
              referencesReceipt(surface),
          ),
        );
        if (
          (!unchangedDisposition &&
            (closedDeferredIds.size === 0 || !closesSavedSurface)) ||
          !repairableReceiptError(error)
        ) {
          if (!origin) continue;
          throw error;
        }
        // Saved, validated closeouts remain authoritative on later writes and
        // fresh retries; the caller need not repeat their completed surfaces.
        let repaired = false;
        let replacementError: unknown = error;
        const firstBrokenSource = sources.findIndex(({ reviewState }) =>
          reviewState.surfaces.some(referencesReceipt),
        );
        for (const candidate of [
          input,
          ...sources.slice(0, firstBrokenSource),
        ]) {
          if (
            candidate.complete === false ||
            (!unchangedDisposition &&
              !resolvedDeferred(candidate.reviewState).some((closure) =>
                closedDeferredIds.has(closure.id),
              ))
          )
            continue;
          const replacement = candidate.reviewState.surfaces.find(
            (surface) =>
              surface.id === row.id &&
              surface.disposition === row.disposition &&
              !needsFollowUp(surface),
          );
          const refs = replacement?.receiptRefs;
          if (!refs?.length || refs.includes(ref)) continue;
          try {
            for (const replacementRef of refs) {
              const location =
                archivedReceipt(replacementRef) ??
                receiptLocation(replacementRef);
              await artifactSource(
                location.context,
                location.components,
                "replacement coverage receipt",
              );
            }
            repaired = true;
            break;
          } catch (failure) {
            replacementError = failure;
          }
        }
        if (!repaired) {
          // Current drafts may still be incomplete; ordinary discovery admission
          // diagnoses unrepaired refs as before. Archived repair keeps its errors.
          if (!origin) continue;
          if (
            unchangedDisposition &&
            replacementError === error &&
            error instanceof ArtifactUnavailable
          ) {
            // Missing historical evidence remains bound to its original owner.
            // Preserve progress for recovery; discovery admission still rejects it.
            row.receiptRefs = row.receiptRefs.map((value) =>
              value === ref ? origin : value,
            );
            continue;
          }
          throw replacementError;
        }
        row.receiptRefs = row.receiptRefs.filter((value) => value !== ref);
        warnings.push(
          `Replaced ${error instanceof ArtifactUnavailable ? "missing" : "invalid"} ${origin ? "archived" : "saved"} coverage receipt ${ref}: ${error.message}`,
        );
        continue;
      }
      if (origin && recovering) {
        row.receiptRefs = row.receiptRefs.map((value) =>
          value === ref ? origin : value,
        );
      } else if (origin) {
        // Both names are validated scan-relative paths. Replace the directory
        // entry so another link to an older copy cannot be overwritten.
        await readScanFile(sourceRoot, origin, (file, root) =>
          root.publishFile(normalized, file),
        );
      }
      receiptPaths.set(key, normalized);
    }
  }
  const saved = (
    context.layout === "scan"
      ? canonicalScanDraftInputSchema
      : scanDraftInputSchema
  ).parse(result);
  // A worker result must match its checkpoint byte for byte to bind receipts.
  const draft = { ...saved, reviewState };
  if (saveCheckpoint) await saveScanDraftCheckpoint(context, draft);
  return {
    input: draft,
    previousDigest,
    ...(warnings.length ? { warnings } : {}),
  };
}

function completedCandidateIds(
  result: CanonicalDraft,
  sources: CanonicalDraft[] = [],
): Set<string> {
  const completed = new Set<string>();
  const observed = new Set<string>();
  for (const source of [result, ...sources]) {
    for (const finding of source.findings) {
      const id = findingCandidateId(finding);
      if (id !== undefined) completed.add(id);
    }
    const dispositions = source.reviewState.surfaces.filter(closesCandidate);
    for (const surface of dispositions) {
      const id = surface.candidateId;
      if (typeof id === "string" && !observed.has(id)) completed.add(id);
    }
    for (const row of [...source.reviewState.deferred, ...dispositions]) {
      const id = row.candidateId ?? row.id;
      if (typeof id === "string") observed.add(id);
    }
  }
  return completed;
}

function resolvedDeferred(reviewState: DraftCoverage) {
  return reviewState.resolvedDeferred ?? [];
}

function includesWork(ids: Set<string>, row: DraftTask | DraftSurface) {
  const id = row.candidateId ?? row.id;
  return typeof id === "string" && ids.has(id);
}

function hasDeferredOutcome(
  row: DraftTask,
  completedIds: Set<string>,
  ambiguousIds: Set<string>,
) {
  // A candidate outcome cannot close unrelated work that shares its ID.
  return (
    !ambiguousGenericEntry(row, ambiguousIds) && includesWork(completedIds, row)
  );
}

function linkedSurfaces(rows: DraftTask[]) {
  const ids = new Set<string | undefined>();
  for (const { id, surfaceIds } of rows) {
    ids.add(id);
    for (const surface of surfaceIds ?? []) ids.add(surface);
  }
  return ids;
}

function carriesCandidate(row: JsonObject) {
  return "candidateId" in row || "candidate" in row || "finding" in row;
}

function ambiguousGenericEntry(
  row: JsonObject,
  identities: Set<string>,
): boolean {
  return (
    typeof row.id === "string" && identities.has(row.id) && genericDeferred(row)
  );
}

function ambiguousGenericDeferredIds(sources: CanonicalDraft[]): Set<string> {
  const ambiguous = new Set<string>();
  for (const source of sources) {
    const rows = source.reviewState.deferred;
    const candidateIds = new Set(
      rows.filter((row) => !genericDeferred(row)).flatMap(coverageIds),
    );
    const byId = new Map<string, JsonObject>();
    for (const row of rows) {
      if (typeof row.id !== "string" || !genericDeferred(row)) continue;
      const previous = byId.get(row.id);
      if (
        candidateIds.has(row.id) ||
        (previous !== undefined && !isDeepStrictEqual(previous, row))
      )
        ambiguous.add(row.id);
      byId.set(row.id, row);
    }
  }
  return ambiguous;
}

function reconcileResolvedDeferred(
  result: CanonicalDraft,
  requestedClosures: NonNullable<DraftCoverage["resolvedDeferred"]>,
  sources: CanonicalDraft[],
  savedSources: SavedScanDraft[],
  ambiguousIds: Set<string>,
  retainedFinal?: CanonicalDraft,
): { closedDeferredIds: Set<string>; resolvedSurfaces: Set<DraftSurface> } {
  if (
    !ambiguousIds.size &&
    !requestedClosures.length &&
    !sources.some((source) => source.reviewState.resolvedDeferred?.length)
  ) {
    delete result.reviewState.resolvedDeferred;
    return { closedDeferredIds: new Set(), resolvedSurfaces: new Set() };
  }
  const resolvedCandidateIds = completedCandidateIds(result, sources);
  const activeDeferred = result.reviewState.deferred;
  // Legacy aliases cannot identify which independent task was completed.
  // Keep generic work separate from candidate outcomes and ambiguous closures.
  const historical = sources.flatMap((source) => source.reviewState.deferred);
  const candidates = new Map<string, "resolved" | "pending">();
  for (const row of historical) {
    if (
      ambiguousGenericEntry(row, ambiguousIds) &&
      !activeDeferred.some((current) => isDeepStrictEqual(current, row))
    )
      activeDeferred.push(structuredClone(row));
    if (genericDeferred(row)) continue;
    // A shared alias stays open if any of its candidates is unresolved.
    const status = includesWork(resolvedCandidateIds, row)
      ? "resolved"
      : "pending";
    for (const alias of coverageIds(row)) {
      if (candidates.get(alias) !== "pending") candidates.set(alias, status);
    }
  }
  // Equal timestamps cannot prove that a closure followed pending work.
  const pendingByTime = new Map<string, Set<string>>();
  const tiedPending = new Map<CanonicalDraft, Set<string>>();
  for (const { input, attempt, modifiedMs } of savedSources) {
    const key = JSON.stringify([attempt, modifiedMs]);
    const pending = pendingByTime.get(key) ?? new Set<string>();
    for (const id of input.reviewState.deferred.flatMap(coverageIds))
      pending.add(id);
    pendingByTime.set(key, pending);
    tiedPending.set(input, pending);
  }
  const activeIds = new Set(activeDeferred.flatMap(coverageIds));
  const savedIds = new Set<string>();
  const closures = new Map<string, (typeof requestedClosures)[number]>();
  const previouslyClosed = new Set<string>();
  const closureSources = new Map<string, CanonicalDraft>();
  for (const source of sources) {
    // Keep the first saved state for each ID so reopened work stays pending.
    for (const row of source.reviewState.deferred)
      if (row.id !== undefined) savedIds.add(row.id);
    if (source.complete === false) continue;
    for (const closure of resolvedDeferred(source.reviewState)) {
      const id = closure.id;
      if (
        !previouslyClosed.has(id) &&
        !activeIds.has(id) &&
        !candidates.has(id) &&
        !savedIds.has(id) &&
        !tiedPending.get(source)?.has(id)
      ) {
        closures.set(id, closure);
        closureSources.set(id, source);
      }
      previouslyClosed.add(id);
    }
  }
  const requested = new Set<string>();
  for (const closure of requestedClosures) {
    const id = closure.id;
    if (requested.has(id))
      throw new Error(
        `scan draft: reviewState.resolvedDeferred repeats ${id}.`,
      );
    requested.add(id);
    closures.set(id, closure);
  }
  for (const id of closures.keys()) {
    if (ambiguousIds.has(id))
      throw new Error(
        `scan draft: reviewState.resolvedDeferred cannot close ambiguous saved deferred work: ${id}.`,
      );
    if (candidates.get(id) === "pending")
      throw new Error(
        `scan draft: reviewState.resolvedDeferred cannot close candidate ${id}; record its finding or disposition.`,
      );
    if (candidates.has(id)) {
      // The ordinary candidate outcome resolves this work; keep closures generic-only.
      closures.delete(id);
      continue;
    }
    if (!closureSources.has(id) && !savedIds.has(id))
      throw new Error(
        `scan draft: reviewState.resolvedDeferred names no saved generic deferral: ${id}.`,
      );
    if (activeIds.has(id))
      throw new Error(
        `scan draft: resolved deferred work is still active: ${id}.`,
      );
  }
  if (closures.size)
    result.reviewState.resolvedDeferred = Array.from(closures.values(), (row) =>
      structuredClone(row),
    );
  else delete result.reviewState.resolvedDeferred;
  const closedDeferredIds = new Set(closures.keys());
  // Only task IDs, not their candidate aliases, can reopen saved work.
  const taskIds = new Set(activeDeferred.flatMap(({ id }) => id ?? [])).union(
    savedIds,
  );
  const reopenedIds = previouslyClosed
    .intersection(taskIds)
    .difference(closedDeferredIds)
    .difference(candidates);
  const inherited = new Set(closureSources.values());
  for (const source of sources) {
    const { deferred } = source.reviewState;
    if (deferred.some((row) => row.id !== undefined && reopenedIds.has(row.id)))
      inherited.add(source);
  }
  const resolvedSurfaces = reconcileDeferredSurfaces(
    result.reviewState,
    sources,
    closedDeferredIds,
    resolvedCandidateIds,
    ambiguousIds,
    [...inherited],
    savedSources,
    retainedFinal,
    reopenedIds,
  );
  return { closedDeferredIds, resolvedSurfaces };
}

function reconcileDeferredSurfaces(
  reviewState: DraftCoverage,
  sources: CanonicalDraft[],
  closedDeferredIds: Set<string>,
  resolvedCandidateIds: Set<string>,
  ambiguousDeferredIds: Set<string>,
  inherited: CanonicalDraft[],
  savedSources: SavedScanDraft[] = [],
  retainedFinal?: CanonicalDraft,
  reopenedIds: Set<string> = new Set(),
): Set<DraftSurface> {
  const resolved = new Set<DraftSurface>();
  const workIds = closedDeferredIds.union(reopenedIds);
  if (workIds.size === 0) return resolved;
  const current = reviewState.surfaces;
  const observations = new Map(
    savedSources.map((source) => [source.input, source]),
  );
  const proposals = current.concat(
    inherited.flatMap((source) => source.reviewState.surfaces),
  );
  type Match = { checkpoint: number; surface: DraftSurface; linked: boolean };
  const history = new Map<string, Match[]>();
  for (const { id } of proposals) if (id !== undefined) history.set(id, []);
  for (const [checkpoint, source] of sources.entries()) {
    const { surfaces, deferred } = source.reviewState;
    const links = linkedSurfaces(
      deferred.filter(({ id }) => id !== undefined && workIds.has(id)),
    );
    for (const surface of surfaces) {
      const { id } = surface;
      if (id === undefined) continue;
      const matches = history.get(id);
      if (!matches) continue;
      // A duplicate in any checkpoint or a candidate-owned surface disqualifies this ID.
      if (
        matches.at(-1)?.checkpoint === checkpoint ||
        carriesCandidate(surface)
      )
        history.delete(id);
      else matches.push({ checkpoint, surface, linked: links.has(id) });
    }
  }
  const latestDeferred = [...reviewState.deferred];
  appendDeferred(
    latestDeferred,
    sources.flatMap(({ reviewState }) => reviewState.deferred),
    ambiguousDeferredIds,
  );
  const pending = linkedSurfaces(
    latestDeferred.filter(
      (row) =>
        !(row.id !== undefined && closedDeferredIds.has(row.id)) &&
        !hasDeferredOutcome(row, resolvedCandidateIds, ambiguousDeferredIds),
    ),
  );
  const firstInherited = current.length;
  const positions = Map.groupBy(current.keys(), (i) => current[i].id);
  for (const [index, original] of proposals.entries()) {
    const id = original.id;
    if (typeof id !== "string" || carriesCandidate(original)) continue;
    const slots = positions.get(id);
    const position = slots?.[0] ?? current.length;
    if (slots && (slots.length > 1 || current[position] !== original)) continue;
    const matches = history.get(id);
    if (!matches?.some(({ linked }) => linked)) continue;
    const previousSurfaces = matches.map(({ surface }) => surface);
    let surface = original;
    if (index >= firstInherited || retainedFinal) {
      // An equally recent follow-up wins over a terminal observation.
      const latest = observations.get(sources[matches[0].checkpoint]);
      const tied =
        latest &&
        matches.find(({ checkpoint, surface }) => {
          const observed = observations.get(sources[checkpoint]);
          return (
            observed?.attempt === latest.attempt &&
            observed?.modifiedMs === latest.modifiedMs &&
            needsFollowUp(surface)
          );
        });
      surface = structuredClone((tied ?? matches[0]).surface);
    }
    if (!needsFollowUp(surface) && pending.has(id)) {
      const followUp = previousSurfaces.find(needsFollowUp);
      if (!followUp) continue;
      surface = {
        ...structuredClone(followUp),
        receiptRefs: surface.receiptRefs,
      };
    }
    surface.receiptRefs = exactUnion(
      surface.receiptRefs ?? [],
      previousSurfaces.flatMap((row) => row.receiptRefs ?? []),
    );
    current[position] = surface;
    if (!slots) positions.set(id, [position]);
    for (const previous of previousSurfaces)
      if (needsFollowUp(surface) || needsFollowUp(previous))
        resolved.add(previous);
  }
  return resolved;
}

async function readCheckpointHead(
  context: ArtifactContext,
  kind: "current" | "archived",
): Promise<FrozenDraft["head"]> {
  const metadata = await inspectOptionalPath(
    join(context.root, "checkpoint-head.json"),
  );
  if (metadata === undefined) return;
  if (metadata.isSymbolicLink() || !metadata.isFile())
    throw new Error(
      `scan checkpoint: ${kind} checkpoint head is not a safe file.`,
    );
  const label = `${kind} scan checkpoint head`;
  const saved = await readArtifactTextWithMetadata(
    context,
    ["checkpoint-head.json"],
    label,
  );
  const head = parseJsonObject(saved.contents, label);
  if (
    typeof head.checkpoint !== "string" ||
    !/^[a-f0-9]{64}\.json$/u.test(head.checkpoint)
  )
    throw new Error(`scan checkpoint: ${kind} checkpoint head is invalid.`);
  // Reselecting an immutable checkpoint updates only the head file.
  return {
    checkpoint: head.checkpoint,
    ...(typeof head.inputCheckpoint === "string"
      ? { inputCheckpoint: head.inputCheckpoint }
      : {}),
    modifiedMs: saved.modifiedMs,
  };
}

async function readSavedCheckpoints(
  context: DraftRecoveryContext,
  kind: "current" | "archived",
  excludedCheckpoint?: string,
  checkReceipt?: (value: JsonObject) => void,
): Promise<Checkpoint[]> {
  let checkpointRoot = join(context.root, "checkpoints");
  const checkpointRootMetadata = await inspectOptionalPath(checkpointRoot);
  if (checkpointRootMetadata === undefined && kind === "current") return [];
  const head = await readCheckpointHead(context, kind);
  if (checkpointRootMetadata === undefined) {
    if (!head) return [];
    throw new Error("scan checkpoint: archived checkpoint head is missing.");
  }
  if (!checkpointRootMetadata.isDirectory()) {
    throw new Error(
      `scan checkpoint: ${kind} checkpoint set is not a safe directory.`,
    );
  }
  if (kind === "current") {
    const [canonicalRoot, canonicalCheckpointRoot] = await Promise.all([
      fs.realpath(context.root),
      fs.realpath(checkpointRoot),
    ]);
    if (!canonicalCheckpointRoot.startsWith(canonicalRoot + sep)) {
      throw new Error(
        "scan checkpoint: current checkpoint set escaped its artifact directory.",
      );
    }
    checkpointRoot = canonicalCheckpointRoot;
  }

  const checkpointHead = head?.checkpoint;

  const checkpoints: Checkpoint[] = [];
  const entries = (
    await fs.readdir(checkpointRoot, { withFileTypes: true })
  ).filter(
    (entry) =>
      entry.isFile() &&
      /^[a-f0-9]{64}\.json$/u.test(entry.name) &&
      entry.name !== excludedCheckpoint,
  );
  if (kind === "archived")
    entries.sort((left, right) => left.name.localeCompare(right.name));
  for (const entry of entries) {
    const label = `${kind} scan checkpoint`;
    const saved = await readArtifactTextWithMetadata(
      context,
      ["checkpoints", entry.name],
      label,
    );
    const draft = parseJsonObject(saved.contents, label);
    // Check ownership against the original payload. Validate every entry and
    // the head before granting ownership, even if an earlier entry matched.
    checkReceipt?.(draft);
    const metadata = checkpointMetadata(
      entry.name,
      saved.modifiedMs,
      head,
      draft,
    );
    let input: CanonicalDraft;
    try {
      if (context.layout === "scan") input = parseCanonicalCheckpoint(draft);
      else
        input = parsePersistedCheckpoint(
          draft,
          fileScanDraftInputSchema,
          context.workerWarnings,
        );
    } catch (cause) {
      const detail = cause instanceof Error ? cause.message : String(cause);
      throw new Error(`${label} ${entry.name}: ${detail}`, { cause });
    }
    if (kind === "archived") requireMatchingScan(context, input);
    else if (input.scanId !== context.scanId) {
      throw new Error(
        "scan checkpoint: current checkpoint belongs to a different scan.",
      );
    }
    checkpoints.push({ input, ...metadata });
  }
  if (
    checkpointHead !== undefined &&
    checkpointHead !== excludedCheckpoint &&
    !checkpoints.some(({ head }) => head)
  ) {
    throw new Error(`scan checkpoint: ${kind} checkpoint head is missing.`);
  }
  if (kind === "current") checkpoints.sort(newestDraftFirst);
  return checkpoints;
}

export function scanDraftCheckpointName(input: JsonObject): string {
  const { handoffClaimToken: _claim, ...snapshot } = input;
  return sha256Text(JSON.stringify(snapshot)) + ".json";
}

async function readPreviousScanDraft(
  context: DraftRecoveryContext,
  warnings?: string[],
  hasCheckpoint = false,
): Promise<{
  input?: CanonicalDraft;
  digest?: string;
  modifiedMs: number;
}> {
  if (context.layout === "worker") {
    const saved = await readOptionalArtifactTextWithMetadata(context, [
      "result.json",
    ]);
    if (!saved) return { modifiedMs: 0 };
    let stored;
    try {
      stored = parseJsonObject(saved.contents, "previous scan draft");
    } catch (error) {
      if (!warnings || !hasCheckpoint) throw error;
      warnings.push(
        "Worker result.json was incomplete. Recovered the saved checkpoint.",
      );
      return { modifiedMs: 0 };
    }
    await retainRecordedReceiptOwnership(context, stored);
    if (warnings) recoverFindingRows(stored, warnings, true);
    return {
      input: parseWorkerResult(stored, context.workerWarnings),
      modifiedMs: saved.modifiedMs,
    };
  }
  const { saved, contents, digest } = await readPreviousScanDocuments(context);
  if (contents.every((value) => value === undefined))
    return { digest, modifiedMs: 0 };
  if (contents.slice(0, 2).some((value) => value === undefined)) {
    throw new Error("previous scan draft: canonical documents are incomplete.");
  }
  const manifest = parseJsonObject(
    contents[0]!,
    "previous scan draft manifest",
  );
  const findings = parseJsonObject(
    contents[1]!,
    "previous scan draft findings",
  );
  if (warnings && context.recoverParentFindings)
    await context.recoverParentFindings(findings);
  else if (warnings) recoverFindingRows(findings, warnings);
  const scan = requireObject(
    manifest.scan,
    "previous scan draft manifest.scan",
  );
  const legacy =
    scan.coverageRef !== undefined ||
    (scan.reviewState === undefined && scan.review === undefined);
  const reviewState = !legacy
    ? requireObject(
        scan.reviewState ?? reviewStateFromSummary(scan),
        "previous scan review state",
      )
    : parseJsonObject(contents[2]!, "previous scan draft review state");
  return {
    digest,
    // File-authored reviewState may leave its manifest unchanged; tool writes have a head.
    modifiedMs:
      (await readCheckpointHead(context, "current")) === undefined
        ? (legacy ? saved[2] : saved[0])!.modifiedMs
        : Math.min(
            ...saved
              .slice(0, legacy ? 3 : 2)
              .flatMap((record) => (record ? [record.modifiedMs] : [])),
          ),
    input: parseCanonicalCheckpoint(
      checkpointFields(
        context.scanId,
        scan,
        findings,
        (legacy && emptyLegacyCoverage(scan, reviewState)) ||
          context.recoverParentFindings
          ? savedReviewState(reviewState)
          : reviewState,
      ),
    ),
  };
}

async function readPreviousScanDocuments(context: ArtifactContext) {
  const names = [
    "scan-manifest.json",
    "findings.json",
    "coverage.json",
  ] as const;
  const saved = await Promise.all(
    names.map((name) => readOptionalArtifactTextWithMetadata(context, [name])),
  );
  const contents = saved.map((record) => record?.contents);
  return {
    saved,
    contents,
    digest: draftDigest(names.map((name, index) => [name, contents[index]])),
  };
}

async function preserveDeepThreatModel(
  context: ArtifactContext,
  input: NormalizedDraft,
): Promise<PreservedDraft> {
  if (input.threatModel !== undefined) return { input };
  const { contents, digest } = await readPreviousScanDocuments(context);
  if (contents[0] === undefined) return { input, previousDigest: digest };
  const manifest = parseJsonObject(contents[0], "previous scan draft manifest");
  const { threatModel } = requireObject(
    manifest.scan,
    "previous scan draft.scan",
  );
  if (threatModel !== undefined)
    input = {
      ...input,
      threatModel: scanDraftInputSchema.shape.threatModel.parse(threatModel),
    };
  return { input, previousDigest: digest };
}

async function readArchivedWorkerCheckpoints(
  context: DraftRecoveryContext,
  frozen?: Map<string, FrozenDraft>,
): Promise<ArchivedDraft[]> {
  if (frozen && !frozen.size) return [];
  const { workerRoot, scanRoot, activePrefix, archivePrefix } =
    workerPaths(context);
  const attemptsRoot = join(workerRoot, "attempts");
  const attemptsMetadata = await inspectOptionalPath(attemptsRoot);
  if (attemptsMetadata === undefined) return [];
  if (!attemptsMetadata.isDirectory()) {
    throw new Error(
      "scan checkpoint: archived attempts are not a safe directory.",
    );
  }
  const [canonicalWorkerRoot, canonicalAttemptsRoot] = await Promise.all([
    fs.realpath(workerRoot),
    fs.realpath(attemptsRoot),
  ]);
  if (!canonicalAttemptsRoot.startsWith(canonicalWorkerRoot + sep)) {
    throw new Error(
      "scan checkpoint: archived attempts escaped their worker directory.",
    );
  }

  const archived: ArchivedDraft[] = [];
  const attempts = (
    await fs.readdir(canonicalAttemptsRoot, { withFileTypes: true })
  )
    .filter((entry) => entry.isDirectory() && /^attempt-\d+$/u.test(entry.name))
    .sort(
      (left, right) =>
        Number(right.name.slice("attempt-".length)) -
          Number(left.name.slice("attempt-".length)) ||
        right.name.localeCompare(left.name),
    );
  for (const attempt of attempts) {
    const snapshot = frozen?.get(attempt.name);
    if (frozen && !snapshot) continue;
    const attemptRoot = await fs.realpath(
      join(canonicalAttemptsRoot, attempt.name),
    );
    if (!attemptRoot.startsWith(canonicalAttemptsRoot + sep)) {
      throw new Error(
        "scan checkpoint: archived attempt escaped its worker directory.",
      );
    }
    const drafts: NamedDraft[] = [];
    const attemptContext = { ...context, root: attemptRoot };
    if (snapshot) {
      const { saved, previous } = await replayDraft(
        attemptContext,
        snapshot,
        context.workerWarnings ?? [],
      );
      drafts.push(...saved);
      if (previous.input)
        drafts.push({
          name: "result.json",
          result: true,
          input: previous.input,
          modifiedMs: previous.modifiedMs,
        });
      for (const draft of drafts) requireMatchingScan(context, draft.input);
    } else {
      drafts.push(...(await readSavedCheckpoints(attemptContext, "archived")));
      const resultMetadata = await inspectOptionalPath(
        join(attemptRoot, "result.json"),
      );
      if (resultMetadata !== undefined) {
        if (!resultMetadata.isFile()) {
          throw new Error(
            "scan checkpoint: archived result is not a safe file.",
          );
        }
        const saved = await readArtifactTextWithMetadata(
          attemptContext,
          ["result.json"],
          "archived scan result",
        );
        let result: CanonicalDraft | undefined;
        try {
          const stored = parseJsonObject(
            saved.contents,
            "archived scan result",
          );
          await retainRecordedReceiptOwnership(attemptContext, stored);
          if (context.workerWarnings)
            recoverFindingRows(stored, context.workerWarnings, true);
          result = parseWorkerResult(stored, context.workerWarnings);
        } catch {
          // A failed attempt may leave an invalid replaceable result after valid checkpoints.
        }
        if (result !== undefined) {
          requireMatchingScan(context, result);
          drafts.push({
            input: result,
            modifiedMs: saved.modifiedMs,
            result: true,
            name: "result.json",
          });
        }
      }
    }
    drafts.sort(newestDraftFirst);
    for (const draft of drafts) {
      // Archive moves receipts with their attempt; preserve the checkpoint bytes.
      for (const surface of draft.input.reviewState.surfaces) {
        if (!Array.isArray(surface.receiptRefs)) continue;
        const refs = scanReceiptList(surface);
        // Malformed ownership must not grant access to shared receipts.
        const shared = refs && new Set(refs);
        const receipts = await Promise.all(
          surface.receiptRefs.map(async (value) => {
            const ref = posix.normalize(value);
            if (ref.startsWith(archivePrefix) || shared?.has(ref)) return ref;
            const active = ref.startsWith(activePrefix);
            const archivedRef = `${archivePrefix}${attempt.name}/${active ? ref.slice(activePrefix.length) : ref}`;
            if (
              !shared ||
              active ||
              (await hasReceipt(attemptRoot, ref)) ||
              !(await hasReceipt(scanRoot, ref))
            )
              return archivedRef;
            return ref;
          }),
        );
        surface.receiptRefs = receipts;
        if (!shared) continue;
        // Local refs now point into the archive. Append shared refs in receipt order.
        const original = shared.size;
        for (const ref of receipts)
          if (!ref.startsWith(archivePrefix)) shared.add(ref);
        if (shared.size !== original)
          surface.provenance = {
            ...asRecord(surface.provenance),
            scanReceiptRefs: [...shared],
          };
      }
      archived.push({
        ...draft,
        attempt: attempt.name,
        source: `${archivePrefix}${attempt.name}/${draft.result ? "" : "checkpoints/"}${draft.name}`,
      });
    }
  }
  return archived;
}

function optionalArtifact(error: unknown): undefined {
  if (!(error instanceof ArtifactUnavailable)) throw error;
}

function readOptionalArtifactTextWithMetadata(
  context: ArtifactContext,
  components: readonly string[],
) {
  return readArtifactTextWithMetadata(
    context,
    components,
    "previous scan draft",
  ).catch(optionalArtifact);
}

function parseJsonObject(contents: string, label: string): JsonObject {
  return requireObject(
    parseStoredJson(contents, label),
    `${label}: stored JSON`,
  );
}

export function draftDigest(
  documents: ReadonlyArray<readonly [string, string | Buffer | undefined]>,
): string {
  const digest = createHash("sha256");
  for (const [name, contents] of documents) {
    digest.update(name).update("\0");
    if (contents === undefined) digest.update("missing\0");
    else digest.update("present\0").update(contents).update("\0");
  }
  return digest.digest("hex");
}

function workbenchScanDraftConflict(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  const stderr =
    "stderr" in error && typeof error.stderr === "string" ? error.stderr : "";
  return `${error.message}\n${stderr}`.includes("scan_draft_conflict");
}

function candidateOrigin({ provenance, extensions }: CanonicalFinding) {
  return [provenance.workerId, extensions?.reportId, extensions?.ledgerRowId];
}

function candidateSite(row: CanonicalFinding) {
  return JSON.stringify([
    row.ruleId,
    row.locations
      .map(({ path, startLine, endLine }) =>
        JSON.stringify([path, startLine, endLine ?? startLine]),
      )
      .sort(),
    ...candidateOrigin(row),
  ]);
}

function candidateEvidence(row: CanonicalFinding) {
  const { identity, provenance, extensions, ...content } = row;
  const { candidateId, ...tracking } = extensions ?? {};
  const {
    candidateId: owner,
    originalCandidates,
    previousFindings,
    ...source
  } = provenance;
  return { content, tracking, source };
}

function sameEvidence(left: CanonicalFinding, right: CanonicalFinding) {
  return isDeepStrictEqual(candidateEvidence(left), candidateEvidence(right));
}

// Multiple candidates can share an entire source range. An explicit instance
// distinguishes siblings even if their titles coincide or change on retry.
function matchCandidates(
  row: CanonicalFinding,
  site: Map<string, CanonicalFinding>,
) {
  if (row.identity) {
    const match = site.get(scanFindingIdentity(row));
    return match ? [match] : [];
  }
  const rows = [...site.values()];
  if (rows.length < 2) return rows;
  const same = rows.filter((other) => sameEvidence(row, other));
  if (same.length) return same;
  const titled = rows.filter((other) => row.title === other.title);
  if (titled.length === 1) return titled;
  const id = findingIdentityCandidate(row);
  const unchanged = rows.filter(
    (other) => findingIdentityCandidate(other) === id,
  );
  return unchanged.length ? unchanged : rows;
}

// Candidate IDs survive validation. Deferred task IDs only identify work.
function reconcileStandardCandidates(
  saved: SavedScanDraft[],
  submitted?: CanonicalDraft,
  replay?: { warnings: string[]; stopped: boolean },
): void {
  const tasks = new Map<string, Set<string>>();
  const candidates = new Set<string>();
  const boundRows = new Map<CanonicalFinding, CanonicalDraft>();
  // Only authored checkpoints establish identity. Workbench projections
  // carry a coverage mode and may already have host-generated anchors.
  const authored: CanonicalDraft[] = [];
  const projections = new Set<CanonicalDraft>();
  for (const { input, authored: isAuthored } of saved) {
    if (isAuthored) authored.push(input);
    else projections.add(input);
  }
  authored.reverse();
  const drafts = saved.map(({ input }) => input);
  if (submitted) drafts.unshift(submitted);
  function idsOf({ provenance, extensions }: CanonicalFinding) {
    const candidate = provenance.candidateId;
    const tracking = extensions?.candidateId;
    return candidate === tracking && isNonEmptyString(candidate)
      ? [candidate]
      : [candidate, tracking].filter(isNonEmptyString);
  }
  function ambiguous(): false {
    const advice =
      "Preserve the checkpoints and start a fresh scan of the same revision.";
    if (!replay)
      throw new Error(
        "scan draft: ambiguous saved candidate identity. " + advice,
      );
    const message = "Ambiguous saved candidate identity. " + advice;
    if (!replay.stopped) throw new Error(message);
    const warning =
      "Withheld conflicting evidence from publication. " + message;
    if (!replay.warnings.includes(warning)) replay.warnings.push(warning);
    return false;
  }
  for (const draft of drafts) {
    for (const row of draft.reviewState.deferred) {
      // Nested payloads are opaque. Promote only IDs we can read back.
      const nested = artifactSchemaDocuments[
        "definitions/artifact-common"
      ].$defs.candidateId.safeParse(asRecord(row.candidate)?.candidateId).data;
      if (nested) {
        if (row.candidateId && row.candidateId !== nested) {
          if (draft === submitted)
            throw new Error(
              `scan draft: deferred candidateId must match candidate.candidateId (${nested}).`,
            );
          ambiguous();
          delete row.candidateId;
          continue;
        }
        row.candidateId = nested;
      }
      if (!isNonEmptyString(row.candidateId)) continue;
      candidates.add(row.candidateId);
      if (!isNonEmptyString(row.id) || row.id === row.candidateId) continue;
      const owners = tasks.get(row.id) ?? new Set<string>();
      owners.add(row.candidateId);
      tasks.set(row.id, owners);
    }
  }
  const observations = Map.groupBy(
    candidates.size ? authored.flatMap((input) => input.findings) : [],
    candidateSite,
  );
  const independent = new Set<string>();
  const explicitKey = (row: CanonicalFinding) =>
    JSON.stringify([
      findingIdentityCandidate(row),
      scanFindingIdentity(row),
      ...candidateOrigin(row),
    ]);
  const seenTasks = new Set<string>();
  const seenCandidates = new Set<string>();
  if (submitted) authored.push(submitted);
  for (const input of authored) {
    for (const row of input.reviewState.deferred) {
      if (isNonEmptyString(row.id)) seenTasks.add(row.id);
      if (isNonEmptyString(row.candidateId))
        seenCandidates.add(row.candidateId);
    }
    for (const row of input.findings) {
      const id = findingIdentityCandidate(row);
      if (!id) continue;
      if (
        input !== submitted &&
        seenCandidates.has(id) &&
        idsOf(row).length === 1
      )
        boundRows.set(row, input);
      const owners = tasks.get(id);
      if (!row.identity || !owners) continue;
      // The identity must predate the task or appear alongside its owner.
      if (
        !seenTasks.has(id) ||
        input.findings.some(
          (other) =>
            owners.has(findingIdentityCandidate(other) ?? "") &&
            scanFindingIdentity(other) !== scanFindingIdentity(row) &&
            !sameEvidence(row, other),
        )
      )
        independent.add(explicitKey(row));
    }
  }
  for (const draft of drafts) {
    draft.findings = draft.findings.filter((row) => {
      const ids = idsOf(row);
      if (
        ids.length < 2 &&
        !ids.some((id) => candidates.has(id) || tasks.has(id))
      )
        return true;
      // A report or ledger can have its own tracking identifier alongside
      // the original candidate. Neither identifier may be a deferred task.
      const { extensions } = row;
      if (
        ids.length > 1 &&
        [extensions?.reportId, extensions?.ledgerRowId].some(
          isNonEmptyString,
        ) &&
        !ids.some((id) => tasks.has(id)) &&
        !ids.every((id) => candidates.has(id))
      )
        return true;
      const key = candidateSite(row);
      // A sibling can share the source range and title. A prior binding
      // constrains it only when the identity or the actual evidence matches.
      const prior = observations.get(key) ?? [];
      // Only the first matching raw checkpoint can establish ownership.
      // A later swap must not vouch for itself during recovery.
      const bound = new Set<string>();
      let first: CanonicalDraft | undefined;
      for (const other of prior) {
        const input = boundRows.get(other);
        if (!input) continue;
        if (first && input !== first) break;
        const matches =
          row.identity && other.identity
            ? sameSavedFinding(row, other)
            : sameEvidence(row, other);
        if (!matches) continue;
        first = input;
        bound.add(findingIdentityCandidate(other)!);
      }
      const task = ids.find(
        (id) =>
          tasks.has(id) &&
          !bound.has(id) &&
          (!candidates.has(id) || bound.size === 1),
      );
      const conflict =
        bound.size === 1 &&
        ids.some((id) => candidates.has(id) && !bound.has(id));
      if (ids.length === 1 && !task && !conflict) return true;
      const owners = task ? tasks.get(task) : undefined;
      const expected =
        bound.size === 1
          ? [...bound][0]
          : owners
            ? [...owners].join(", ")
            : ids[0];
      if (
        task &&
        ids.length === 1 &&
        (row.identity
          ? independent.has(explicitKey(row))
          : prior.some(
              (other) =>
                other.identity &&
                findingIdentityCandidate(other) === task &&
                independent.has(explicitKey(other)) &&
                sameEvidence(row, other),
            ))
      )
        return true;
      if (draft === submitted)
        throw new Error(
          `scan draft: use deferral.candidate.candidateId (${expected}) for provenance.candidateId and extensions.candidateId. Correct the draft and retry.`,
        );
      // Only raw checkpoint evidence can prove a task alias or exchanged ID.
      const wrong = task ?? (conflict && ids.length === 1 ? ids[0] : undefined);
      if (
        !wrong ||
        !expected ||
        bound.size !== 1 ||
        (owners && (owners.size !== 1 || !owners.has(expected))) ||
        !ids.every((id) => id === wrong || id === expected)
      )
        return ambiguous();
      const same = prior.filter((other) => sameEvidence(row, other));
      const originals = same.filter(
        (other) =>
          boundRows.get(other) === first &&
          findingIdentityCandidate(other) === expected,
      );
      const anchors = new Set(
        originals.filter((other) => other.identity).map(scanFindingIdentity),
      );
      const unanchored = same.some(
        (other) =>
          !other.identity &&
          isDeepStrictEqual(new Set(ids), new Set(idsOf(other))),
      );
      const generated =
        projections.has(draft) &&
        isDeepStrictEqual(row.identity, {
          anchor: semanticIdentifier(wrong, wrong),
        });
      if (
        !unanchored ||
        !originals.length ||
        anchors.size > 1 ||
        (row.identity && !generated)
      )
        return ambiguous();
      const warning =
        "Recovered a conflicting ID from the original candidate checkpoint.";
      if (replay && !replay.warnings.includes(warning))
        replay.warnings.push(warning);
      return false;
    });
  }
  restoreStandardAnchors(authored, projections, submitted, ambiguous);
}

function restoreStandardAnchors(
  authored: CanonicalDraft[],
  projections: Set<CanonicalDraft>,
  submitted: CanonicalDraft | undefined,
  ambiguous: () => false,
) {
  // An omitted identity must not follow a candidate ID to another site.
  // Match each correction to earlier authored anchors, including when a
  // crash left just the raw checkpoint and no new projection.
  const anchored = new Map<string, Map<string, CanonicalFinding>>();
  const previousIds = new Set<string>();
  const repairs = new Map<string, CanonicalFinding[]>();
  for (const draft of authored) {
    const changes = new Map<string, string>();
    const restore = new Map<CanonicalFinding, CanonicalFinding["identity"]>();
    let ambiguousExchange = false;
    for (const row of draft.findings) {
      const id = findingIdentityCandidate(row);
      if (!id || !previousIds.has(id)) continue;
      const site = anchored.get(candidateSite(row));
      if (!site) continue;
      const matches = matchCandidates(row, site);
      // Multiple reports of one candidate still use ordinary sibling matching.
      if (matches.every((prior) => findingIdentityCandidate(prior) === id))
        continue;
      if (matches.length !== 1) {
        if (!row.identity) {
          if (draft === submitted)
            throw new Error(
              "scan draft: ambiguous candidate identity. Supply the original identity.anchor and instance for each sibling.",
            );
          ambiguousExchange = true;
          restore.set(row, undefined);
        }
        continue;
      }
      const prior = matches[0]!;
      const old = findingIdentityCandidate(prior)!;
      if (changes.has(id)) ambiguousExchange = true;
      changes.set(id, old);
      if (!row.identity) restore.set(row, prior.identity);
    }
    // Count rows which kept their anchors in the exchange as well.
    if (restore.size) {
      const exchanged =
        !ambiguousExchange &&
        isDeepStrictEqual(new Set(changes.keys()), new Set(changes.values()));
      if (!exchanged) {
        if (draft === submitted)
          throw new Error(
            "scan draft: candidate IDs moved between findings. Retry with the original identity.anchor and instance for each finding.",
          );
        ambiguous();
        draft.findings = draft.findings.filter((row) => !restore.has(row));
      }
      for (const [row, identity] of restore) {
        if (exchanged) row.identity = structuredClone(identity);
        if (draft === submitted) continue;
        const key = candidateSite(row);
        const rows = repairs.get(key) ?? [];
        rows.push(row);
        repairs.set(key, rows);
      }
    }
    // A verified correction also establishes the binding for a later retry
    // that may repeat only one side of the exchange.
    for (const row of draft.findings) {
      if (!row.identity) continue;
      const id = findingIdentityCandidate(row);
      if (!id) continue;
      previousIds.add(id);
      const key = candidateSite(row);
      const entries = anchored.get(key) ?? new Map<string, CanonicalFinding>();
      entries.set(scanFindingIdentity(row), row);
      anchored.set(key, entries);
    }
  }
  // Older projections may already carry an anchor assigned by candidate
  // ID. Repair them only from the matching unanchored observation above.
  if (!repairs.size) return;
  for (const draft of projections) {
    draft.findings = draft.findings.filter((row) => {
      const key = candidateSite(row);
      const matchesRow = (other: CanonicalFinding) =>
        findingIdentityCandidate(other) === findingIdentityCandidate(row) &&
        sameEvidence(other, row);
      const matches = repairs.get(key)?.filter(matchesRow);
      if (!matches?.length) return true;
      // An explicit anchor on a separate observation still owns its evidence.
      const original =
        row.identity && anchored.get(key)?.get(scanFindingIdentity(row));
      if (original && matchesRow(original)) return true;
      const identity = matches[0]!.identity;
      if (matches.some((other) => !isDeepStrictEqual(other.identity, identity)))
        return ambiguous();
      if (!identity) return false;
      row.identity = structuredClone(identity);
      return true;
    });
  }
}

function mergeSavedFindings(
  findings: CanonicalFinding[],
  saved: CanonicalFinding[],
  dispositions: DraftSurface[],
) {
  if (!saved.length) return;
  // Match within rules, but preserve the original order across rules for
  // dispositions and nested history.
  const byRule = Map.groupBy(saved, (row) => row.ruleId);
  const byCandidate = firstByCandidateId(dispositions);
  const identifiedMatch = (a: JsonObject, b: JsonObject) =>
    a.identity !== undefined &&
    b.identity !== undefined &&
    sameSavedFinding(a, b);
  // Reserve explicit identities before matching siblings without IDs.
  const assigned = new Set<CanonicalFinding>();
  const unmatched = new Set(saved);
  for (const row of findings) {
    if (row.identity === undefined) continue;
    for (const sibling of byRule.get(row.ruleId) ?? []) {
      if (!identifiedMatch(row, sibling)) continue;
      assigned.add(row);
      unmatched.delete(sibling);
    }
  }
  for (const finding of saved) {
    const id = findingCandidateId(finding);
    const disposition = id === undefined ? undefined : byCandidate.get(id);
    if (disposition) {
      disposition.finding ??= structuredClone(finding);
      continue;
    }
    const siblings = byRule.get(finding.ruleId)!;
    const available = findings.filter(
      (row) => !assigned.has(row) || identifiedMatch(row, finding),
    );
    const matches = available.filter((row) => sameSavedFinding(row, finding));
    const contains = (row: JsonObject) => containsSavedFinding(row, finding);
    const containing = matches.filter(contains);
    const uniqueOwner = (row: JsonObject) =>
      siblings.filter((other) => containsSavedFinding(row, other)).length === 1;
    const revisions = matches.filter((row) => sameSavedRevision(row, finding));
    // A unique match must also be unambiguous in the opposite direction.
    const [match] = matches;
    const direct =
      matches.length === 1 &&
      siblings.filter(
        (row) =>
          (finding.identity === undefined ||
            match.identity === undefined ||
            row.identity !== undefined) &&
          (unmatched.has(row) || identifiedMatch(row, finding)) &&
          sameSavedFinding(row, containing.length ? finding : match),
      ).length === 1;
    let target = direct ? match : undefined;
    if (!target && containing.length === 1 && uniqueOwner(containing[0]))
      target = containing[0];
    if (
      !target &&
      revisions.length === 1 &&
      siblings.filter((s) => sameSavedRevision(s, revisions[0])).length === 1
    )
      target = revisions[0];
    if (target) {
      // An unchanged sibling still owns its previously published identity.
      const reserved =
        target.identity === undefined &&
        matches.some((row) => identifiedMatch(row, finding));
      preserveFindingDetails(target, finding);
      if (reserved) delete target.identity;
      assigned.add(target);
      continue;
    }
    const previous = available
      .values()
      .flatMap((row) => asArray(row.provenance.previousFindings))
      .filter(isObject)
      .find((item) => contains(item) && uniqueOwner(item));
    if (previous) preserveFindingDetails(previous, finding);
    else if (!containing.length) {
      const retained = structuredClone(finding);
      findings.push(retained);
      assigned.add(retained);
    }
  }
}

function sameSavedFinding(left: JsonObject, right: JsonObject): boolean {
  if (left.ruleId !== right.ruleId) return false;
  if (left.identity && right.identity) {
    const a = left.identity as JsonObject;
    const b = right.identity as JsonObject;
    return (
      a.anchor === b.anchor && (a.instance ?? null) === (b.instance ?? null)
    );
  }
  const leftId = findingIdentityCandidate(left);
  const rightId = findingIdentityCandidate(right);
  if (leftId && rightId && leftId !== rightId) return false;
  // Report identifiers distinguish siblings that share the same candidate.
  const reportIds = ["reportId", "ledgerRowId"].map((field) =>
    [left, right].map((finding) => {
      const value = asRecord(finding.extensions)?.[field];
      return isNonEmptyString(value) ? value : undefined;
    }),
  );
  if (
    reportIds.some(([left]) => left) &&
    reportIds.some(([, right]) => right) &&
    (!reportIds.some(([left, right]) => left && right) ||
      reportIds.some(([left, right]) => left && right && left !== right))
  )
    return false;
  const candidate = findingCandidateId(left);
  return (
    (candidate && candidate === findingCandidateId(right)) ||
    locationIdentity(left) === locationIdentity(right)
  );
}

function sameSavedRevision(left: CanonicalFinding, right: CanonicalFinding) {
  const leftOwner = left.provenance.workerId;
  const rightOwner = right.provenance.workerId;
  return (
    (typeof leftOwner !== "string" ||
      typeof rightOwner !== "string" ||
      leftOwner === rightOwner) &&
    left.title === right.title &&
    isDeepStrictEqual(left.locations, right.locations) &&
    sameSavedFinding(left, right)
  );
}

/** Preserve both original sources and details synthesized after those sources. */
export function preserveFindingDetails(
  current: JsonObject,
  previous: JsonObject,
): void {
  if (
    current.identity === undefined &&
    findingIdentitySchema.safeParse(previous.identity).success
  ) {
    current.identity = structuredClone(previous.identity);
  }
  const provenance = requireObject(
    current.provenance,
    "saved finding provenance",
  );
  const oldProvenance = asRecord(previous.provenance) ?? {};
  for (const field of [
    "sourceFindingIds",
    "sourceFindings",
    "previousFindings",
    "originalCandidates",
  ] as const) {
    const values = exactUnion(
      asArray(provenance[field]),
      asArray(oldProvenance[field]),
    );
    if (!values.length) continue;
    if (
      (field === "sourceFindingIds" || field === "sourceFindings") &&
      !findingProvenanceSchema.shape[field].safeParse(values).success
    )
      continue;
    provenance[field] = values;
  }
  if (!containsSavedFinding(current, previous)) {
    const original = withoutPreviousFindings(previous);
    if (
      isObject(original.provenance) &&
      containsSavedValue(
        provenance.sourceFindings,
        original.provenance.sourceFindings,
      )
    )
      delete original.provenance.sourceFindings;
    provenance.previousFindings = exactUnion(
      asArray(provenance.previousFindings),
      [structuredClone(original)],
    );
  }
}

function deferredEntryPresent(
  entries: DraftTask[],
  previous: DraftTask,
  ambiguousIds: Set<string>,
): boolean {
  return entries.some((current) => {
    if (
      current.candidateId &&
      previous.candidateId &&
      current.candidateId !== previous.candidateId
    )
      return false;
    if (isDeepStrictEqual(current, previous)) return true;
    if (
      ambiguousGenericEntry(current, ambiguousIds) ||
      ambiguousGenericEntry(previous, ambiguousIds)
    )
      return false;
    if (typeof current.id === "string" && typeof previous.id === "string")
      return current.id === previous.id;
    return coverageIds(previous).some(
      (id) => current.id === id || current.candidateId === id,
    );
  });
}

function appendDeferred(
  rows: DraftTask[],
  previous: DraftTask[],
  ambiguousIds: Set<string>,
  copy = (row: DraftTask) => row,
) {
  const key = (row: DraftTask) =>
    typeof row.id === "string" ? row.id : undefined;
  const byId = Map.groupBy(rows, key);
  for (const row of previous) {
    const id = key(row);
    const group = byId.get(id) ?? [];
    // Raw checkpoints without assigned IDs can match through a candidate alias.
    const entries = id === undefined || byId.has(undefined) ? rows : group;
    if (deferredEntryPresent(entries, row, ambiguousIds)) continue;
    const added = copy(row);
    rows.push(added);
    group.push(added);
    byId.set(id, group);
  }
}

function coverageEntryPresent(
  entries: unknown[],
  previous: unknown,
  ambiguousIds = new Set<string>(),
): boolean {
  const original =
    typeof previous === "string" ? { question: previous.trim() } : previous;
  return entries.some((entry) => {
    const current =
      typeof entry === "string" ? { question: entry.trim() } : entry;
    if (isObject(current) && isObject(original)) {
      // Distinct records can describe the same candidate's separate proof gaps.
      if (
        typeof current.id === "string" &&
        typeof original.id === "string" &&
        current.id !== original.id
      )
        return false;
      if (
        ambiguousGenericEntry(current, ambiguousIds) ||
        ambiguousGenericEntry(original, ambiguousIds)
      )
        return isDeepStrictEqual(current, original);
      if (
        coverageIds(original).some(
          (id) =>
            id.trim() && (current.id === id || current.candidateId === id),
        )
      ) {
        return true;
      }
      if (
        current.receiptRefs === undefined &&
        Array.isArray(original.receiptRefs) &&
        original.receiptRefs.length === 0
      ) {
        const { receiptRefs: _empty, ...rest } = original;
        return containsSavedValue(current, rest);
      }
    }
    return containsSavedValue(current, original);
  });
}

// A task ID identifies the candidate only when no candidate ID was supplied.
function coverageIds(row: JsonObject): string[] {
  return [row.id, row.candidateId].filter((id) => typeof id === "string");
}

/** Reducers cannot resolve source review by omitting its reviewState records. */
function preserveScanCoverage(
  result: DraftCoverage,
  previous: DraftCoverage,
  ambiguousDeferredIds: Set<string>,
): DraftCoverage {
  appendDeferred(
    result.deferred,
    previous.deferred,
    ambiguousDeferredIds,
    structuredClone,
  );
  for (const field of [
    "surfaces",
    "explicitExclusions",
    "openQuestions",
  ] as const) {
    const ambiguous = field === "surfaces" ? ambiguousDeferredIds : undefined;
    for (const value of previous[field] ?? []) {
      const values: unknown[] = (result[field] ??= []);
      if (!coverageEntryPresent(values, value, ambiguous))
        values.push(structuredClone(value));
    }
  }
  return result;
}

function needsFollowUp(surface: DraftSurface) {
  return surface.disposition === "needs_follow_up";
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function exactUnion<Value>(...groups: Value[][]): Value[] {
  const seen = new Set<string>();
  return groups.flat().filter((value) => {
    const key = contractJson(value);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export function scanFindingIdentity(finding: JsonObject): string {
  const identity = finding.identity as JsonObject | undefined;
  if (identity)
    return JSON.stringify([
      finding.ruleId,
      identity.anchor,
      identity.instance ?? null,
    ]);
  return locationIdentity(finding);
}

function locationIdentity(finding: JsonObject): string {
  const location = (finding.locations as JsonObject[])[0];
  return JSON.stringify([
    finding.ruleId,
    location.path,
    location.startLine,
    location.endLine ?? null,
  ]);
}

function findingIdentityCandidate(finding: JsonObject): string | undefined {
  return [
    asRecord(finding.extensions)?.candidateId,
    asRecord(finding.provenance)?.candidateId,
  ].find(isNonEmptyString);
}

export function findingCandidateId(finding: JsonObject): string | undefined {
  const extensions = asRecord(finding.extensions);
  return [
    asRecord(finding.provenance)?.candidateId,
    extensions?.candidateId,
    extensions?.reportId,
    extensions?.ledgerRowId,
  ].find(isNonEmptyString);
}

/** Return the existing sealed documents only after workbench completion succeeds. */
export async function getCodexSecurityCompletedScan(
  context: ArtifactContext,
  input: CompletedScanInput,
): Promise<CompletedScanResult> {
  const parsed = completedScanInputSchema.parse(input);
  requireBoundScan(context, parsed, false);
  if (context.status !== "complete") {
    throw new Error(
      "completed scan: the selected scan has not completed successfully.",
    );
  }

  const { contract } = await loadSealedContract(context.root, {
    expectedScanId: parsed.scanId,
    expectedManifestDigest: context.sealManifestDigest,
    pluginRoot: context.pluginRoot,
  });
  if (contract.manifest.scan.status !== "completed") {
    throw new Error("completed scan: expected a completed manifest.");
  }
  return {
    scanId: parsed.scanId,
    manifest: contract.manifest,
    findings: contract.findings,
    review: contract.review,
  };
}

/** Admit file-authored drafts through the current contract after removing host fields. */
export function parseCanonicalScanDraft(input: {
  scanId?: string;
  manifest: JsonObject;
  findings: JsonObject;
  reviewState: JsonObject;
}): CanonicalDraft {
  const scan = requireObject(input.manifest.scan, "scan draft manifest.scan");
  const fields = checkpointFields(
    input.scanId,
    scan,
    input.findings,
    input.reviewState,
  );
  return parseCanonicalCheckpoint(structuredClone(fields));
}

function checkpointFields(
  scanId: string | undefined,
  scan: JsonObject,
  findings: JsonObject,
  reviewState: JsonObject,
) {
  for (const id of [scan.id, findings.scanId, reviewState.scanId]) {
    if (id !== undefined && id !== scanId) {
      throw new Error(
        "scan draft: canonical documents belong to a different scan.",
      );
    }
  }
  return {
    scanId,
    ...(scan.complete === undefined ? {} : { complete: scan.complete }),
    ...(scan.scope === undefined ? {} : { scope: scan.scope }),
    ...(scan.threatModel === undefined
      ? {}
      : { threatModel: scan.threatModel }),
    findings: findings.findings,
    reviewState,
  };
}

function parseCanonicalCheckpoint(
  input: Record<string, unknown>,
): CanonicalDraft {
  const parsed = parsePersistedCheckpoint(input, canonicalScanDraftInputSchema);
  for (const [index, finding] of parsed.findings.entries()) {
    for (const field of ["locations", "codeEvidence"] as const) {
      for (const [locationIndex, location] of (
        finding[field] ?? []
      ).entries()) {
        if (normalizedScanRelativePath(location.path) === undefined)
          throw new Error(
            `findings[${index}].${field}[${locationIndex}].path: expected a safe scan-relative POSIX path.`,
          );
      }
    }
  }
  return parsed;
}

export function parseScanDraft(
  input: unknown,
  deferredIds = new Set<string>(),
): NormalizedDraft<ScanDraftInput> {
  const parsed = parsePersistedScanDraft(input);
  const ambiguousIds = ambiguousGenericDeferredIds([parsed]);
  for (const row of parsed.reviewState.deferred) {
    if (typeof row.id !== "string") continue;
    if (deferredIds.has(row.id) || ambiguousIds.has(row.id))
      throw new Error(`scan draft: reviewState.deferred repeats ${row.id}.`);
    deferredIds.add(row.id);
  }
  if (
    parsed.complete === false &&
    resolvedDeferred(parsed.reviewState).length > 0
  )
    throw new Error(
      "scan draft: reviewState.resolvedDeferred is allowed only on a terminal draft.",
    );
  return {
    ...parsed,
    reviewState: normalizeReview(parsed.reviewState, submittedJson),
  };
}

export function parseCurrentFindings(
  input: unknown,
  firstIndex = 0,
): ScanDraftInput["findings"] {
  const parsed = scanDraftInputSchema.shape.findings.safeParse(input);
  if (!parsed.success) {
    if (!firstIndex) throw parsed.error;
    throw new z.ZodRealError(
      parsed.error.issues.map((issue) => {
        const [index, ...path] = issue.path;
        return typeof index === "number"
          ? { ...issue, path: [firstIndex + index, ...path] }
          : issue;
      }),
    );
  }
  validateFindingSemantics(parsed.data, firstIndex);
  return parsed.data;
}

/** Validate current draft fields without assigning workbench-owned identities. */
export function parsePersistedScanDraft(input: unknown): ScanDraftInput {
  return parseDraft(input, scanDraftInputSchema);
}

function parseDraft<T extends CanonicalDraft>(
  input: unknown,
  schema: z.ZodType<T>,
): T {
  if (
    isObject(input) &&
    input.reviewState === undefined &&
    input.coverage !== undefined
  ) {
    const { coverage, ...rest } = input;
    input = { ...rest, reviewState: coverage };
  }
  const parsed = schema.parse(input);
  validateFindingSemantics(parsed.findings);
  delete parsed.reviewState.completeness;
  return parsed;
}

// Normalize an owned record. Frozen evidence and caller documents are copied
// at their boundaries so freshly parsed files need no second copy.
function parsePersistedCheckpoint<T extends CanonicalDraft>(
  compatible: Record<string, unknown>,
  schema: z.ZodType<T>,
  workerWarnings?: string[],
  legacyWarnings = workerWarnings,
): T {
  if (legacyWarnings) recoverLegacyWorkerConditions(compatible, legacyWarnings);
  delete compatible.previousParentCheckpoints;
  delete compatible.canonicalParent;
  delete compatible.publication;
  if (isObject(compatible.scope)) {
    delete compatible.scope.includePaths;
    delete compatible.scope.excludePaths;
    if (Object.keys(compatible.scope).length === 0) delete compatible.scope;
  }
  const reviewState = compatible.reviewState ?? compatible.coverage;
  if (isObject(reviewState)) {
    for (const field of [
      "documentType",
      "schemaVersion",
      "scanId",
      "mode",
      "includePaths",
      "excludePaths",
      "receiptRefs",
      "inventoryStrategy",
    ])
      delete reviewState[field];
  }
  if (Array.isArray(compatible.findings)) {
    for (const finding of compatible.findings) {
      if (!isObject(finding)) continue;
      delete finding.findingId;
      delete finding.occurrenceId;
      delete finding.fingerprints;
    }
  }
  try {
    return parseDraft(compatible, schema);
  } catch (cause) {
    if (!workerWarnings || !Array.isArray(compatible.findings)) throw cause;
    // Stopped workers can leave file-authored rows with invalid fields.
    // Check each finding before merging. Keep the raw checkpoint for replay
    // and still require the entire remaining document to pass validation.
    const valid = compatible.findings.filter((row, index) => {
      try {
        parseCurrentFindings([row]);
        return true;
      } catch (error) {
        workerWarnings.push(
          `Skipped malformed finding ${index + 1}: ${(error as Error).message}.`,
        );
        return false;
      }
    });
    if (valid.length === compatible.findings.length) throw cause;
    return parseDraft({ ...compatible, findings: valid }, schema);
  }
}

function requireBoundScan(
  context: ArtifactContext,
  input: CompletedScanInput,
  requireRunning: boolean,
): void {
  if (context.layout !== "scan") {
    throw new Error(
      "scan draft: this operation requires an authoritative parent scan context.",
    );
  }
  requireMatchingScan(context, input);
  if (requireRunning && context.status !== "running") {
    throw new Error(
      "scan draft: only a running workbench scan can accept draft artifacts.",
    );
  }
}

function requireMatchingScan(
  context: ArtifactContext,
  input: CompletedScanInput,
): void {
  if (context.scanId !== input.scanId) {
    throw new Error(
      "scan draft: scanId does not match the authoritative workbench scan.",
    );
  }
  if (
    context.handoffClaimToken !== undefined &&
    context.handoffClaimToken !== input.handoffClaimToken
  ) {
    throw new Error(
      "scan draft: pass the current authoritative handoffClaimToken.",
    );
  }
}

function buildTarget(
  context: ArtifactContext,
  contract: JsonObject,
  trustedTarget: JsonObject,
  trustedScope: JsonObject,
): { target: JsonObject; mode: CoverageMode } {
  const { allowedKinds, targetId, displayName, requiredSnapshotDigest } =
    trustedTarget;
  if (
    !Array.isArray(allowedKinds) ||
    !allowedKinds.length ||
    !allowedKinds.every((kind) => typeof kind === "string")
  )
    throw new Error(
      "scan draft: the authoritative target has no allowed target kind.",
    );

  function requiredText(value: unknown, message: string) {
    if (typeof value !== "string" || !value)
      throw new Error("scan draft: " + message);
    return value;
  }
  const identityError = "the authoritative target identity is incomplete.";
  const target: JsonObject = {
    kind: allowedKinds[0],
    targetId: requiredText(targetId, identityError),
    displayName: requiredText(displayName, identityError),
  };
  if (context.mode !== "diff") {
    if (context.targetRevision && context.targetRevision !== "unversioned")
      target.revision = context.targetRevision;
    if (requiredSnapshotDigest !== undefined)
      target.snapshotDigest = requiredText(
        requiredSnapshotDigest,
        "the authoritative target snapshot digest is invalid.",
      );
    return { target, mode: coverageMode(context, trustedScope) };
  }

  const diff = requireObject(
    contract.diffTarget,
    "scan draft: authoritative diff target",
  );
  const { kind } = diff;
  const revision = (key: "baseRevision" | "headRevision") =>
    requiredText(diff[key], `authoritative diff target is missing ${key}.`);
  const baseRevision = revision("baseRevision");
  const headRevision = revision("headRevision");
  let snapshotDigest: string;
  if (kind === "working_tree")
    snapshotDigest = requiredText(
      diff.contentDigest,
      "authoritative working-tree target has no snapshot digest.",
    );
  else if (kind === "commit" || kind === "range")
    snapshotDigest =
      "codex-security-snapshot/v1:sha256:" +
      sha256Text(
        ["codex-security-diff/v1", kind, baseRevision, headRevision].join("\0"),
      );
  else
    throw new Error(
      "scan draft: the authoritative diff target kind is invalid.",
    );
  return {
    target: { ...target, baseRevision, headRevision, snapshotDigest },
    mode: kind === "range" ? "branch_diff" : kind,
  };
}

function buildScope(
  context: ArtifactContext,
  trustedScope: JsonObject,
  semanticScope?: JsonObject,
) {
  const { requiredIncludePaths, requiredExcludePaths, requestedPath } =
    trustedScope;
  const requested =
    typeof requestedPath === "string" ? requestedPath : (context.scope ?? ".");
  return {
    ...semanticScope,
    includePaths: requireTextArray(requiredIncludePaths, "included scope", [
      requested,
    ]),
    excludePaths: requireTextArray(requiredExcludePaths, "excluded scope"),
  };
}

export function buildFindings<Row extends JsonObject>(
  findings: Row[],
  mode?: string,
) {
  const counts = new Map<string, number>();
  const anchors = findings.map((finding, index) => {
    const fallback = `finding-${index + 1}`;
    const title = finding.title as string;
    const supplied = finding.identity as Finding["identity"] | undefined;
    const anchor =
      supplied === undefined
        ? semanticIdentifier(
            findingIdentityCandidate(finding) ?? title,
            fallback,
          )
        : supplied.anchor;
    const key = `${finding.ruleId}\0${anchor}`;
    counts.set(key, (counts.get(key) ?? 0) + 1);
    return { finding, supplied, key, anchor, title, fallback };
  });

  const identified = anchors.map(
    ({ finding, supplied, key, anchor, title, fallback }) => {
      if (supplied !== undefined) return { ...finding, identity: supplied };
      const identity: Finding["identity"] = { anchor };
      const extensions = asRecord(finding.extensions);
      const sibling = [extensions?.reportId, extensions?.ledgerRowId].find(
        isNonEmptyString,
      );
      if (sibling !== undefined || (counts.get(key) ?? 0) > 1)
        identity.instance = semanticIdentifier(sibling ?? title, fallback);
      return { ...finding, identity };
    },
  );

  // A later authored identity can claim a generated sibling's base.
  const owners = new Map<string, number>();
  const authored = (index: number) => anchors[index].supplied !== undefined;
  const keys = identified.map((finding, index) => {
    const key = scanFindingIdentity(finding);
    const first = owners.get(key);
    if (first === undefined || (authored(index) && !authored(first)))
      owners.set(key, index);
    return key;
  });
  const suffixes = new Map<string, number>();
  return identified.map((finding, index) => {
    if (
      owners.get(keys[index]) === index ||
      (mode !== "deep" && authored(index))
    )
      return finding;
    const { identity } = finding;
    const base = `${identity.instance ?? "saved"}`;
    const distinct = { ...finding, identity: { ...identity, instance: base } };
    // An absent instance and a literal "saved" share the suffix sequence.
    const prefix = scanFindingIdentity(distinct);
    let suffix = suffixes.get(prefix) ?? 2;
    do distinct.identity.instance = `${base}-${suffix++}`;
    while (owners.has(scanFindingIdentity(distinct)));
    suffixes.set(prefix, suffix);
    if (!authored(index)) return distinct;
    const provenance = finding.provenance as JsonObject;
    return {
      ...distinct,
      provenance: {
        ...provenance,
        preservedIdentity:
          provenance.preservedIdentity ?? structuredClone(identity),
      },
    };
  });
}

function buildCoverage(
  context: ArtifactContext,
  mode: CoverageMode,
  semanticCoverage: NormalizedReview,
  scope: ReturnType<typeof buildScope>,
  target: JsonObject,
) {
  // Only the current submission can declare file receipts. Reconciled
  // review state can contain earlier work and must not replay its declarations.
  const { reviewedFiles: _reviewedFiles, ...coverage } = semanticCoverage;
  const { openQuestions } = coverage;

  return {
    ...coverage,
    mode,
    inventoryStrategy: inventoryStrategy(context, scope, target),
    includePaths: scope.includePaths,
    excludePaths: scope.excludePaths,
    ...(openQuestions === undefined
      ? {}
      : {
          openQuestions: openQuestions.map((question) =>
            typeof question === "string"
              ? { question: question.trim() }
              : question,
          ),
        }),
  };
}

function recoverRowIds<Row extends DraftSurface | DraftTask>(
  rows: Row[],
  saved: Row[],
  kind: "surface" | "deferred",
) {
  const reserved = new Set(rows.map((row) => row.id));
  const content = (row: JsonObject) =>
    kind === "surface" ? { ...row, receiptRefs: row.receiptRefs ?? [] } : row;
  return rows.map((row) => {
    if (row.id !== undefined || (kind === "deferred" && carriesCandidate(row)))
      return row;
    const id = saved.find(
      ({ id, ...fields }) =>
        id !== undefined &&
        !reserved.has(id) &&
        isDeepStrictEqual(content(fields), content(row)),
    )?.id;
    if (id === undefined) return row;
    reserved.add(id);
    return { ...row, id };
  });
}

function normalizeSurfaces(
  surfaces: DraftCoverage["surfaces"],
  encode = canonicalJson,
): CoverageSurface[] {
  return assignSurfaceIds(surfaces, undefined, encode).map((surface) => ({
    ...surface,
    receiptRefs: surface.receiptRefs ?? [],
  }));
}

const surfaceFields = Object.keys(draftDefinitions.surface.shape);
const deferredFields = Object.keys(
  draftDefinitions.reviewState.shape.deferred.element.shape,
);

// Used names only grow. Resume a collision search where it left off,
// separately for each reservation rule. Always try the base first so an
// authored surface can still claim its reserved name.
function allocateReviewIds(
  used: Set<string | undefined>,
  reserved?: (id: string) => boolean,
) {
  let next: Map<string, number> | undefined;
  return (base: string, authored = false) => {
    let id = base;
    if (used.has(id) || (!authored && reserved?.(id))) {
      next ??= new Map();
      let suffix = next.get(base) ?? 2;
      do id = `${base}-${suffix++}`;
      while (used.has(id) || reserved?.(id));
      next.set(base, suffix);
    }
    used.add(id);
    return id;
  };
}

// Raw worker checkpoints still need their original receipt values validated.
export function assignSurfaceIds<T extends JsonObject>(
  surfaces: T[],
  historyIds?: ReadonlySet<unknown>,
  encode = canonicalJson,
) {
  const declared = new Set(surfaces.flatMap(coverageIds));
  const assign = allocateReviewIds(
    new Set(),
    (id) => declared.has(id) || !!historyIds?.has(id),
  );
  return surfaces.map((surface) => {
    const id =
      typeof surface.id === "string"
        ? assign(surface.id, true)
        : assign(
            `surface-${sha256Text(encode(surface, surfaceFields)).slice(0, 16)}`,
          );
    return { ...surface, id };
  });
}

export function normalizeDeferred(
  rows: DraftCoverage["deferred"],
  encode = canonicalJson,
) {
  // Reserve later owned identities before deriving any earlier missing ones.
  const ids = new Set(rows.map((item) => item.id));
  const reservedCandidateIds = new Set(rows.map((item) => item.candidateId));
  const named = allocateReviewIds(ids);
  const anonymous = allocateReviewIds(ids, (id) =>
    reservedCandidateIds.has(id),
  );
  return rows.map((item) => {
    if (item.id !== undefined) return { ...item, id: item.id };
    const id =
      typeof item.candidateId === "string"
        ? named(item.candidateId)
        : anonymous(
            `deferred-${sha256Text(encode(item, deferredFields)).slice(0, 16)}`,
          );
    return { ...item, id };
  });
}

function coverageMode(context: ArtifactContext, trustedScope: JsonObject) {
  const includes = trustedScope.requiredIncludePaths;
  const scoped = Array.isArray(includes)
    ? includes.length !== 1 || includes[0] !== "."
    : typeof trustedScope.requestedPath === "string" &&
      trustedScope.requestedPath !== ".";
  if (scoped) return "scoped_path";
  return context.mode === "deep" ? "deep_repository" : "repository";
}

function inventoryStrategy(
  context: ArtifactContext,
  { includePaths }: ReturnType<typeof buildScope>,
  target: JsonObject,
): InventoryStrategy {
  if (context.mode === "diff") return "diff";
  if (includePaths.length !== 1 || includePaths[0] !== ".")
    return "scoped_path";
  if (context.mode === "deep") return "repository";
  if (target.kind === "directory_snapshot") return "directory";
  return "repository";
}

export function validateFindingSemantics(
  findings: CanonicalDraft["findings"],
  firstIndex = 0,
): void {
  for (const [index, finding] of findings.entries()) {
    const context = `scan draft: findings[${firstIndex + index}]`;
    const { severity } = finding;
    if (
      severity.score !== undefined &&
      typeof severity.scoringSystem !== "string"
    )
      throw new Error(
        `${context}.severity.scoringSystem is required with severity.score.`,
      );

    for (const [i, location] of finding.locations.entries()) {
      checkLines(location, `${context}.locations[${i}]`);
    }
    const evidenceIds = new Set<string>();
    for (const [i, evidence] of (finding.codeEvidence ?? []).entries()) {
      const label = `${context}.codeEvidence[${i}]`;
      if (evidenceIds.has(evidence.id))
        throw new Error(`${label}.id duplicates ${evidence.id}.`);
      evidenceIds.add(evidence.id);
      checkLines(evidence, label);
    }

    const attack = asRecord(finding.attackPath);
    for (const [name, section] of [
      ["rootCause", finding.rootCause],
      ["validation", finding.validation],
      ["attackPath", attack],
      ["attackPath.dataflow", attack?.dataflow],
      ["attackPath.reachability", attack?.reachability],
    ] as const) {
      if (!isObject(section)) continue;
      const refs = section.evidenceRefs;
      if (
        refs !== undefined &&
        (!Array.isArray(refs) || refs.some((ref) => !evidenceIds.has(ref)))
      )
        throw new Error(
          `${context}.${name}.evidenceRefs must refer to that finding's existing code-evidence IDs.`,
        );
    }
  }

  function checkLines(
    { startLine, endLine }: { startLine: number; endLine?: number },
    label: string,
  ) {
    if (typeof endLine === "number" && endLine < startLine)
      throw new Error(`${label}.endLine must not precede startLine.`);
  }
}

function requireObject(value: unknown, context: string): JsonObject {
  if (!isObject(value)) throw new Error(`${context} must be an object.`);
  return value;
}

function requireTextArray(
  value: unknown,
  context: string,
  fallback: string[] = [],
): string[] {
  if (value === undefined) return fallback;
  if (
    !Array.isArray(value) ||
    value.some((entry) => typeof entry !== "string" || !entry)
  ) {
    throw new Error(
      `scan draft: authoritative ${context} must contain an array of nonempty paths.`,
    );
  }
  return [...value];
}

export function semanticIdentifier(
  value: string,
  fallback: string,
  mode: "draft" | "recovery" = "draft",
): string {
  const text = value.normalize("NFKD").toLowerCase();
  const otherScript = /(?!\p{Script=Latin})\p{L}/u.test(text);
  // Preserve existing recovery IDs for Latin text.
  if (mode === "recovery" && !otherScript)
    return value
      .toLowerCase()
      .replace(/[^a-z0-9._/-]+/gu, "-")
      .replace(/^[._/-]+|(?<![._/-])[._/-]+$/gu, "");

  const identifier = text
    .replace(/[\u0300-\u036f]/gu, "")
    .replace(/[^a-z0-9._/-]+/gu, "-")
    .replace(/^[^a-z0-9]+|(?<!-)-+$/gu, "");
  // The ASCII slug drops letters from other scripts. Keep accents and
  // separators in the digest to distinguish words and paths.
  if (!otherScript) return identifier || fallback;
  const digest = sha256Text(text.trim().replace(/\s+/gu, " "));
  return `${identifier || "finding"}-${digest.slice(0, 16)}`;
}

function reviewStateFromSummary(scan: JsonObject): JsonObject {
  const review = requireObject(scan.review, "scan review summary");
  if (review.excludedPaths === undefined)
    throw new Error("scan review summary: missing excludedPaths.");
  return draftReviewState({ id: scan.id, scope: {}, review });
}
