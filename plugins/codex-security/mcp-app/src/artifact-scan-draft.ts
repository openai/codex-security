import { workbenchArgs } from "./workbench-arguments.js";
import { AsyncLock } from "./async-lock.js";
import type { JsonObject } from "./types.js";
import { contractJson } from "./contract-json.js";
import {
  normalizedScanRelativePath,
  safeRelativePath,
  sha256Text,
} from "./contract-values.js";
import {
  coverageReceiptComponents,
  validateRetainedCoverage,
  validateWorkerReport,
} from "./coverage-publication.js";
import { asRecord, isNonEmptyString, isRecord as isObject } from "./record.js";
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
  artifactDestination,
  artifactSource,
  ArtifactUnavailable,
  inspectOptionalPath,
  readArtifactJsonObject,
  readArtifactTextWithMetadata,
  replaceArtifactJson,
  replaceArtifactText,
} from "./artifact-io.js";
import { readScanFile } from "./scan-read-root.js";
import { artifactSchemaDocuments } from "./artifact-contracts.js";
import { projectArtifactToolSchema } from "./artifact-schema-loader.js";
import { saveThreatModelDocument } from "./threat-model-document.js";
import { hasReceipt } from "./deep-scan/artifacts.js";
import coverageDocument from "../../schemas/coverage.schema.json" with { type: "json" };
import findingsDocument from "../../schemas/findings.schema.json" with { type: "json" };
import scanManifestDocument from "../../schemas/scan-manifest.schema.json" with { type: "json" };
import { requireFiniteNumbers } from "./helpers/json.js";
import { loadSealedContract } from "./sealed-contract.js";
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

function canonicalFieldSchema(schema: object): z.ZodType {
  return z.fromJSONSchema(schema as Parameters<typeof z.fromJSONSchema>[0]);
}

const deferredFields = coverageDocument.properties.deferred.items.properties;
function provisionalPaths(schema: Record<string, unknown>) {
  const items = schema.items;
  if (!isObject(items) || !Array.isArray(items.oneOf)) return schema;
  return {
    ...schema,
    items: {
      ...items,
      oneOf: items.oneOf.map((branch) =>
        isObject(branch) && branch.$comment === "invalidSealedDeferredPath"
          ? false
          : branch,
      ),
    },
  };
}

const savedModelSchema = z.lazy(() =>
  canonicalFieldSchema({
    ...scanManifestDocument.properties.scan.properties.threatModel,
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
const canonicalScanDraftInputSchema = z.lazy(
  () =>
    fileScanDraftInputSchema.extend({
      scope: canonicalFieldSchema({
        ...scanManifestDocument.properties.scan.properties.scope,
        $defs: scanManifestDocument.$defs,
        required:
          z.toJSONSchema(draftDefinitions.scope, { io: "input" }).required ??
          [],
      }).optional(),
      threatModel: savedModelSchema.optional(),
      findings: canonicalFieldSchema({
        ...findingsDocument.properties.findings,
        $defs: findingsDocument.$defs,
        items: {
          ...findingsDocument.properties.findings.items,
          required: z.toJSONSchema(draftDefinitions.finding, { io: "input" })
            .required,
        },
      }),
      reviewState: draftDefinitions.reviewState.extend({
        surfaces: canonicalFieldSchema({
          ...coverageDocument.properties.surfaces,
          items: {
            ...coverageDocument.properties.surfaces.items,
            required: z.toJSONSchema(draftDefinitions.surface, { io: "input" })
              .required,
          },
        }),
        deferred: canonicalFieldSchema({
          ...coverageDocument.properties.deferred,
          items: {
            ...coverageDocument.properties.deferred.items,
            properties: {
              ...deferredFields,
              paths: provisionalPaths(deferredFields.paths),
            },
            required: z.toJSONSchema(
              draftDefinitions.reviewState.shape.deferred.element,
              { io: "input" },
            ).required,
          },
        }),
        openQuestions: z
          .array(
            z.union([
              z.string(),
              canonicalFieldSchema(
                coverageDocument.properties.openQuestions.items,
              ),
            ]),
          )
          .optional(),
      }),
    }) as z.ZodType<ScanDraftInput>,
);

export interface ScanDraftResult {
  scanId: string;
  findingCount: number;
  surfaceCount: number;
  reviewState: JsonObject;
  operation: "replace";
  status: "draft_written";
  warnings?: string[];
}

/** Keep the receipt compact while making saved work discoverable on resume. */
export function scanDraftToolResponse(
  { reviewState, ...receipt }: ScanDraftResult,
  input: ScanDraftInput,
) {
  const assigned = (
    rows: { id?: string }[],
    normalized: { id?: string }[],
    saved: { id: string }[],
  ) => {
    const savedIds = new Set(saved.map(({ id }) => id));
    return normalized.flatMap(({ id }, index) =>
      id !== undefined && id !== rows[index]!.id && savedIds.has(id)
        ? [{ index, id }]
        : [],
    );
  };
  const omitted = <Row extends { id?: string }>(
    saved: Row[],
    submitted: Row[],
  ) => {
    if (!saved.length) return [];
    const submittedById = new Map(submitted.map((row) => [row.id, row]));
    return saved.filter(
      (row) => !isDeepStrictEqual(submittedById.get(row.id), row),
    );
  };
  const { surfaces, deferred } = input.reviewState;
  const normalizedSurfaces = normalizeSurfaces(surfaces);
  const savedSurfaces =
    reviewState.surfaces as (DraftCoverage["surfaces"][number] & {
      id: string;
    })[];
  const assignedSurfaces = assigned(
    surfaces,
    normalizedSurfaces,
    savedSurfaces,
  );
  const retainedSurfaces = omitted(
    savedSurfaces.filter((row) => row.disposition === "needs_follow_up"),
    normalizedSurfaces,
  );
  const savedDeferred =
    reviewState.deferred as (DraftCoverage["deferred"][number] & {
      id: string;
    })[];
  const normalizedDeferred = normalizeDeferred(deferred);
  const assignedDeferred = assigned(
    deferred,
    normalizedDeferred,
    savedDeferred,
  );
  const retainedDeferred = omitted(savedDeferred, normalizedDeferred);
  return {
    ...receipt,
    deferredCount: savedDeferred.length,
    ...(retainedSurfaces.length ? { retainedSurfaces } : {}),
    ...(retainedDeferred.length ? { retainedDeferred } : {}),
    ...(assignedSurfaces.length ? { assignedSurfaces } : {}),
    ...(assignedDeferred.length ? { assignedDeferred } : {}),
  };
}

export interface CompletedScanResult {
  scanId: string;
  manifest: JsonObject;
  findings: JsonObject;
  review: JsonObject;
}

/** Host-selected Deep aggregate, separate from model-authored draft fields. */
export interface DeepScanPublication {
  coordinatorGeneration?: number;
  resultPath: string | null;
}

interface SavedScanDraft {
  inputCheckpoint?: string;
  snapshot?: JsonObject;
  input: ScanDraftInput;
  modifiedMs: number;
  head?: boolean;
  attempt?: string;
}

type NamedDraft = SavedScanDraft & { name: string; result?: true };

function newestDraftFirst(left: NamedDraft, right: NamedDraft) {
  return (
    right.modifiedMs - left.modifiedMs ||
    Number(right.head ?? false) - Number(left.head ?? false) ||
    Number(right.result ?? false) - Number(left.result ?? false) ||
    right.name.localeCompare(left.name)
  );
}

const pendingWorkerDrafts = new AsyncLock<string>();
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
  const parsed = parseScanDraft(input);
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
      : await preserveScanDraft(context, parsed);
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
    const target = buildTarget(context, contract, trustedTarget);
    const scope = buildScope(context, trustedScope, reconciled.scope);
    const scopedFindings =
      context.mode === "deep" || (scope.excludePaths as string[]).length > 0
        ? findingsWithinScope(
            reconciled.findings,
            scope.includePaths as string[],
            trustedScope.filePaths as string[] | undefined,
            scope.excludePaths as string[],
          )
        : reconciled.findings;
    // Coordinator publication also carries retained historical payloads.
    if (finalDeepDraft && publication === undefined)
      requireFiniteNumbers({ ...parsed, findings: scopedFindings });
    const findings = buildFindings(scopedFindings, context.mode);
    const reviewState = buildCoverage(
      context,
      contract,
      reconciled.reviewState,
      scope,
      target,
    );
    const hasHardening =
      (await readOptionalArtifactTextWithMetadata(
        context,
        ["hardening", "hardening.md"],
        "scan draft hardening portfolio",
      )) !== undefined;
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
    const warnings = [
      ...(preserved.warnings ?? []),
      ...(documentWarnings ?? []),
    ];
    return {
      scanId: reconciled.scanId,
      findingCount: findings.length,
      surfaceCount: (reviewState.surfaces as unknown[]).length,
      reviewState,
      operation: "replace",
      status: "draft_written",
      ...(warnings.length ? { warnings } : {}),
    };
  }
}

/** Save a Standard worker draft in its assigned output directory. */
export async function recordCodexSecurityWorkerScanDraft(
  context: ArtifactContext,
  input: unknown,
): Promise<ScanDraftResult> {
  const parsed = parseScanDraft(input);
  if (context.layout !== "worker") {
    throw new Error(
      "scan draft: this operation requires a bound worker context.",
    );
  }
  if (context.scanId !== parsed.scanId) {
    throw new Error(
      "scan draft: scanId does not match the coordinator-bound worker scan.",
    );
  }

  validateRetainedCoverage(parsed.reviewState);
  for (const surface of parsed.reviewState.surfaces as JsonObject[]) {
    if (isObject(surface.provenance)) delete surface.provenance.scanReceiptRefs;
  }
  const { input: scoped, warnings: preservedWarnings } =
    await pendingWorkerDrafts.run(async () => {
      const preserved = await preserveScanDraft(context, {
        ...parsed,
        findings: findingsWithinScope(
          parsed.findings,
          context.includePaths ?? [context.scope || "."],
          context.filePaths,
          context.excludePaths,
        ),
      });
      const destination = await artifactDestination(
        context,
        ["result.json"],
        "worker scan draft",
      );
      await replaceArtifactJson(destination, preserved.input);
      return preserved;
    }, context.root);
  // Convenience rendering must not delay the next worker checkpoint.
  const documentWarning = await saveThreatModelDocument(
    context,
    scoped.threatModel,
  );

  const warnings = [
    ...(preservedWarnings ?? []),
    ...(documentWarning === undefined ? [] : [documentWarning]),
  ];
  return {
    scanId: parsed.scanId,
    findingCount: scoped.findings.length,
    surfaceCount: (scoped.reviewState.surfaces as unknown[]).length,
    reviewState: scoped.reviewState,
    operation: "replace",
    status: "draft_written",
    ...(warnings.length === 0 ? {} : { warnings }),
  };
}

/** Keep findings with at least one location in the host's requested paths. */
export function findingsWithinScope<Finding extends JsonObject>(
  findings: Finding[],
  includePaths: readonly string[] | ReadonlySet<string>,
  filePaths: readonly string[] = [],
  excludePaths: readonly string[] = [],
): Finding[] {
  const normalize = (scope: string) =>
    posix.normalize(scope).replace(/\/$/u, "");
  // A frozen diff inventory contains only exact paths, including deleted files.
  const diff = "has" in includePaths;
  const included = diff ? includePaths : new Set(includePaths.map(normalize));
  const exclusions = excludePaths.map(normalize);
  const all = !diff && included.has(".");
  if (all && !exclusions.length) return findings;
  const files = new Set(filePaths.map(normalize));
  const directories = diff
    ? []
    : [...included].filter((path) => !files.has(path));
  return findings.filter((finding) =>
    (finding.locations as JsonObject[]).some((location) => {
      const path = diff
        ? safeRelativePath(location.path as string, "finding location")
        : posix.normalize(location.path as string);
      const within = (scope: string) =>
        scope === "." || path === scope || path.startsWith(`${scope}/`);
      return (
        (all || included.has(path) || directories.some(within)) &&
        !exclusions.some(within)
      );
    }),
  );
}

/** Keep the semantic input before any replaceable worker or canonical artifact. */
export async function saveScanDraftCheckpoint(
  context: ArtifactContext,
  input: Omit<ScanDraftInput, "reviewState">,
  updateHead = true,
): Promise<void> {
  const { handoffClaimToken: _claim, ...snapshot } = input;
  const contents = JSON.stringify(snapshot, null, 2) + "\n";
  const name = scanDraftCheckpointName(snapshot);
  const destination = await artifactDestination(
    context,
    ["checkpoints", name],
    "scan checkpoint",
  );
  try {
    const existing = await fs.readFile(destination, "utf8");
    if (existing !== contents)
      throw new Error(
        "scan checkpoint: existing content does not match its digest.",
      );
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    await replaceArtifactText(destination, contents);
  }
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
    projection(
      context: Pick<
        ArtifactContext,
        "includePaths" | "scope" | "excludePaths" | "filePaths"
      >,
    ) {
      const paths = context.includePaths ?? [context.scope || "."];
      if (paths.includes(".") && !context.excludePaths?.length) return;
      return (recorded: JsonObject) => {
        const { handoffClaimToken: _recorded, ...checkpoint } = recorded;
        const findings = findingsWithinScope(
          checkpoint.findings as JsonObject[],
          paths,
          context.filePaths,
          context.excludePaths,
        );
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
  const saved = frozen
    ? frozen.checkpoints.find((file) => file.name === claim.name)
    : await readOptionalArtifactTextWithMetadata(context, [
        "checkpoints",
        claim.name,
      ]);
  if (saved?.contents === claim.contents) return;
  const matches = claim.projection(context);
  if (matches) {
    const recorded = frozen
      ? frozen.checkpoints.some(({ value }) => matches(value))
      : (await readSavedCheckpoints(context, "current")).some(({ snapshot }) =>
          matches(snapshot),
        );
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

function candidateDisposition(
  surface: JsonObject,
): surface is JsonObject & { candidateId: string } {
  return closesCandidate(surface) && typeof surface.candidateId === "string";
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

function sameAuthoredSurface(left: JsonObject, right: JsonObject): boolean {
  const content = (surface: JsonObject) => {
    const { provenance, receiptRefs, ...fields } = surface;
    const { scanReceiptRefs: _hostRefs, ...authoredProvenance } = isObject(
      provenance,
    )
      ? provenance
      : {};
    return {
      ...fields,
      receiptRefs: ((receiptRefs as string[] | undefined) ?? []).map((ref) =>
        posix.normalize(ref),
      ),
      provenance: authoredProvenance,
    };
  };
  return isDeepStrictEqual(content(left), content(right));
}

async function qualifyWorkerReceipts(
  context: ArtifactContext,
  input: ScanDraftInput,
  retainedSurface?: (surface: JsonObject) => JsonObject | undefined,
): Promise<void> {
  const { scanRoot, activePrefix, archivePrefix } = workerPaths(context);
  for (const surface of input.reviewState.surfaces as JsonObject[]) {
    if (!Array.isArray(surface.receiptRefs)) continue;
    const previous = retainedSurface?.(surface);
    const previousRefs = (
      (previous?.receiptRefs as string[] | undefined) ?? []
    ).map((ref) => posix.normalize(ref));
    const previousShared =
      isObject(previous?.provenance) &&
      Array.isArray(previous.provenance.scanReceiptRefs)
        ? previous.provenance.scanReceiptRefs
        : [];
    const shared = new Set<string>();
    surface.receiptRefs = await Promise.all(
      (surface.receiptRefs as string[]).map(async (value) => {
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
        ...(isObject(surface.provenance) ? surface.provenance : {}),
        scanReceiptRefs: exactUnion(
          (surface.receiptRefs as string[]).filter((ref) => shared.has(ref)),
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
  input: ScanDraftInput,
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

export type FrozenDraftFile = {
  value: JsonObject;
  modifiedMs: number;
  contents: string;
};
export type FrozenDraft = {
  archives?: Map<string, FrozenDraft>;
  result?: FrozenDraftFile;
  head?: { checkpoint: string; inputCheckpoint?: string; modifiedMs: number };
  checkpoints: (FrozenDraftFile & { name: string })[];
};

// Older worker results omit empty review arrays. Keep the stored object
// intact for checkpoint and receipt authentication before filling them in.
function replayWorkerInput(value: JsonObject) {
  const key = "reviewState" in value ? "reviewState" : "coverage";
  const review = value[key];
  if (!isObject(review)) return value;
  return {
    ...value,
    [key]: { surfaces: [], explicitExclusions: [], deferred: [], ...review },
  };
}

type DraftRecoveryContext = ArtifactContext & {
  recoverParentFindings?: (document: JsonObject) => Promise<void>;
  skipWorkerResult?: boolean;
  prepareStoppedWorker?: (draft: ScanDraftInput) => void;
};

async function replayDraft(
  context: DraftRecoveryContext,
  frozen: FrozenDraft,
  warnings: string[],
) {
  const parent = context.layout === "scan";
  const { result, head } = frozen;
  const saved = frozen.checkpoints
    .map(({ name, value, modifiedMs }) => {
      const selected = name === head?.checkpoint;
      return {
        name,
        input: parent
          ? parseCanonicalCheckpoint(value)
          : parsePersistedCheckpoint(replayWorkerInput(value)),
        head: selected,
        snapshot: value,
        inputCheckpoint: selected ? head?.inputCheckpoint : undefined,
        modifiedMs: selected ? head!.modifiedMs : modifiedMs,
      };
    })
    .sort(newestDraftFirst);
  let input: ScanDraftInput | undefined;
  if (result) {
    const value = structuredClone(result.value);
    if (!parent) {
      await retainRecordedReceiptOwnership(context, value, frozen);
      recoverFindingRows(value, warnings, true);
    } else await context.recoverParentFindings?.(value);
    input = parent
      ? parseCanonicalCheckpoint(value)
      : parsePersistedCheckpoint(replayWorkerInput(value));
  }
  return { previous: { input, modifiedMs: result?.modifiedMs ?? 0 }, saved };
}

// A terminal Deep draft is a replacement batch. Follow the parent links
// before consulting mtimes. A pending successor can predate its predecessor
// on disk, and an abandoned sibling can have a newer timestamp than both.
function deepReplacement(
  saved: (SavedScanDraft & { name: string; snapshot: JsonObject })[],
  previous: { input?: ScanDraftInput; modifiedMs: number },
) {
  const head = saved.find((entry) => entry.head);
  const byName = new Map(saved.map((entry) => [entry.name, entry]));
  const chain = new Set<string>();
  let ancestor = head?.inputCheckpoint;
  const projections = new Set<string>();
  while (ancestor && !chain.has(ancestor)) {
    chain.add(ancestor);
    const link = byName.get(ancestor)?.snapshot.publication;
    if (!isObject(link)) break;
    if (typeof link.previousCheckpoint === "string")
      projections.add(link.previousCheckpoint);
    ancestor =
      typeof link.previousInputCheckpoint === "string"
        ? link.previousInputCheckpoint
        : undefined;
  }
  const stale =
    previous.input &&
    [...projections].some((name) =>
      isDeepStrictEqual(
        byName.get(name)?.input.findings,
        previous.input!.findings,
      ),
    );
  const committed =
    head && (!previous.input || head.modifiedMs >= previous.modifiedMs || stale)
      ? head
      : previous.input
        ? {
            name: undefined,
            input: previous.input,
            modifiedMs: previous.modifiedMs,
          }
        : undefined;
  const terminals = saved.filter(
    (item) =>
      item.input.complete !== false &&
      !item.head &&
      !chain.has(item.name) &&
      !projections.has(item.name),
  );
  const pending = terminals.find(({ snapshot }) => {
    const link = snapshot.publication;
    return (
      isObject(link) &&
      link.previousCheckpoint === (head?.name ?? null) &&
      link.previousInputCheckpoint === (head?.inputCheckpoint ?? null)
    );
  });
  const chosen = pending ?? committed;
  if (!chosen || chosen.input.complete === false) return;
  const partial = saved.filter(
    (entry) =>
      entry.input.complete === false && entry.modifiedMs >= chosen.modifiedMs,
  );
  const legacy = terminals.filter(
    (entry) => !entry.snapshot.publication && !entry.input.scope,
  );
  if (!pending && !head && !previous.input) return;
  const input = structuredClone(chosen.input);
  input.threatModel ??= previous.input?.threatModel ?? head?.input.threatModel;
  if (!pending)
    for (const other of legacy) {
      // Legacy entries do not establish ancestry. Preserve independently
      // authored reports when a clock alone cannot order their publications.
      for (const row of other.input.findings)
        if (
          !input.findings.some((current) => containsSavedFinding(current, row))
        )
          input.findings.push(row);
    }
  return {
    input,
    partial,
    modifiedMs: chosen.modifiedMs,
    source: chosen.name ? "checkpoints/" + chosen.name : undefined,
  };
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
    const replacement = deepReplacement(saved, previous);
    if (replacement) {
      const { partial, source, modifiedMs } = replacement;
      let input = replacement.input;
      for (const progress of partial.toReversed()) {
        input = (
          await preserveScanDraft(context, progress.input, [
            { input, modifiedMs },
          ])
        ).input;
      }
      return { input, source, modifiedMs, canonical: previous.input };
    }
  }
  let archives =
    context.layout === "worker"
      ? await readArchivedWorkerCheckpoints(context, frozen?.archives)
      : [];
  if (terminalParent) {
    // A terminal parent replaces prior evidence. On a clock tie retain
    // the latest attempt observed by then, plus any subsequent attempts.
    const { modifiedMs, attempt } = terminalParent;
    const attemptOf = (entry: SavedScanDraft) =>
      entry.attempt ? Number(entry.attempt.slice("attempt-".length)) : attempt;
    let latestAttempt = 0;
    for (const entry of [...archives, ...saved])
      if (entry.modifiedMs <= modifiedMs)
        latestAttempt = Math.max(latestAttempt, attemptOf(entry));
    if (previous.input && previous.modifiedMs <= modifiedMs)
      latestAttempt = Math.max(latestAttempt, attempt);
    const keep = (entry: SavedScanDraft) =>
      entry.modifiedMs >= modifiedMs && attemptOf(entry) >= latestAttempt;
    saved = saved.filter(keep);
    archives = archives.filter(keep);
    if (previous.modifiedMs < modifiedMs || attempt < latestAttempt)
      previous = { input: undefined, modifiedMs: 0 };
  }
  // Raw observations have their own wall clock. A committed head replaces
  // previous heads even if an old checkpoint has a later filesystem mtime.
  const head = saved.find((entry) => entry.head);
  const latest = saved[0];
  const useCheckpoint =
    !!latest &&
    (!previous.input ||
      latest.modifiedMs > previous.modifiedMs ||
      (latest.head && latest.modifiedMs === previous.modifiedMs));
  const archived =
    !saved.length && !previous.input ? archives.shift() : undefined;
  const input = useCheckpoint
    ? latest!.input
    : (previous.input ?? archived?.input);
  if (!input) return;
  if (input.scanId !== context.scanId)
    throw new Error("Saved draft belongs to a different scan.");
  const prefix =
    context.layout === "worker" ? workerPaths(context).activePrefix : "";
  const selected = {
    source: useCheckpoint
      ? prefix + "checkpoints/" + latest.name
      : context.layout === "worker"
        ? (archived?.source ?? prefix + "result.json")
        : undefined,
    canonical:
      context.layout === "scan" && previous.input
        ? structuredClone(previous.input)
        : undefined,
    modifiedMs: useCheckpoint
      ? latest!.modifiedMs
      : (archived?.modifiedMs ?? previous.modifiedMs),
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
  if (context.layout === "scan" && !useCheckpoint)
    await applyCustomDecisions(context, input, previousInputs);
  // A published diff already reconciled earlier observations, including
  // collisions and the scope filter. Never re-add discarded candidates.
  if (
    context.layout === "scan" &&
    context.mode === "diff" &&
    head &&
    latest === head &&
    isDeepStrictEqual(previous.input?.findings, head.input.findings) &&
    input.findings.every((row) => row.identity !== undefined)
  )
    return { ...selected, input };
  previousInputs.sort((a, b) => a.modifiedMs - b.modifiedMs);
  if (context.prepareStoppedWorker) {
    // Validate working copies before merging.
    for (const draft of [
      input,
      ...previousInputs.map((item) => item.input),
      ...archives.map((item) => item.input),
    ]) {
      if (draft.reviewState.surfaces.some(closesCandidate))
        await qualifyWorkerReceipts(context, draft, (surface) => surface);
      context.prepareStoppedWorker(draft);
    }
  }
  // If interrupted twice before the host publishes, reproduce the semantic
  // identities it would have allocated at each prior checkpoint.
  if (
    context.layout === "scan" &&
    !previous.input &&
    !head &&
    previousInputs.length
  ) {
    let prior: SavedScanDraft | undefined;
    for (const entry of previousInputs) {
      const value: ScanDraftInput = prior
        ? (await preserveScanDraft(context, entry.input, [prior])).input
        : entry.input;
      prior = {
        input: {
          ...value,
          findings: buildFindings(
            value.findings,
            context.mode,
          ) as ScanDraftInput["findings"],
        },
        modifiedMs: entry.modifiedMs,
      };
    }
    const { input: result } = await preserveScanDraft(context, input, [prior!]);
    return { ...selected, input: result };
  }
  const accepted =
    head && (!previous.input || head.modifiedMs >= previous.modifiedMs)
      ? head.input
      : previous.input;
  if (context.layout === "worker" && accepted && accepted !== input)
    preserveWorkerDecisions(accepted, saved);
  const { input: result } = await preserveScanDraft(
    context,
    input,
    previousInputs,
    archives,
  );
  if (context.layout === "worker" && input.complete !== false) {
    const review = structuredClone(accepted ?? input);
    await qualifyWorkerReceipts(context, review, (surface) => surface);
    result.reviewState = review.reviewState;
  }
  return { ...selected, input: result };
}

// A loose observation may contribute independent findings and revisions,
// but cannot reverse the selected worker's candidate decisions. A surface ID
// can independently name a different candidate.
function preserveWorkerDecisions(
  accepted: ScanDraftInput,
  saved: SavedScanDraft[],
) {
  const reported = new Set(accepted.findings.map(findingCandidateId));
  const rejected = new Set(
    accepted.reviewState.surfaces
      .filter(candidateDisposition)
      .map((surface) => surface.candidateId),
  );
  for (const { input } of saved) {
    if (input === accepted) continue;
    if (rejected.size)
      input.findings = input.findings.filter((row) => {
        const id = findingCandidateId(row);
        return !id || !rejected.has(id) || reported.has(id);
      });
    for (const surface of input.reviewState.surfaces)
      if (candidateDisposition(surface) && reported.has(surface.candidateId))
        surface.disposition = "needs_follow_up";
  }
}

// Only an exact repeat without an authored identity can be removed before
// assigning sibling instances. Host-generated IDs do not distinguish reports.
export function isDuplicateUnidentifiedFinding(
  row: JsonObject,
  seen: Set<string>,
) {
  const {
    identity,
    findingId: _id,
    occurrenceId: _occ,
    fingerprints: _fp,
    ...rest
  } = row;
  const key = JSON.stringify(rest);
  const duplicate = !identity && seen.has(key);
  seen.add(key);
  return duplicate;
}

function recoverFindingRows(
  document: JsonObject,
  warnings: string[],
  worker = false,
) {
  if (!Array.isArray(document.findings)) return;
  const seen = new Set<string>();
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
    if (isDuplicateUnidentifiedFinding(row, seen)) {
      if (!worker)
        warnings.push(
          `Skipped malformed finding ${index + 1}: duplicate logical finding.`,
        );
      return false;
    }
    return true;
  });
}

async function preserveScanDraft(
  context: ArtifactContext,
  input: ScanDraftInput,
  recovering?: SavedScanDraft[],
  savedArchives?: SavedScanDraft[],
): Promise<{
  input: ScanDraftInput;
  previousDigest?: string;
  warnings?: string[];
}> {
  requireFiniteNumbers(input);
  if (context.layout === "worker") validateWorkerReport(input);
  const warnings: string[] = [];
  const currentCheckpointName = scanDraftCheckpointName(input);
  const requiresClosureValidation =
    resolvedDeferred(input.reviewState).length > 0;
  const saveCheckpoint =
    context.layout === "worker" && recovering === undefined;
  const saveObservation = saveCheckpoint && !requiresClosureValidation;
  let result = structuredClone(input);
  let previousState: Awaited<ReturnType<typeof readPreviousScanDraft>>;
  let current: SavedScanDraft[];
  let archived: SavedScanDraft[];
  try {
    previousState = recovering
      ? { modifiedMs: 0 }
      : await readPreviousScanDraft(context);
    if (previousState.input && previousState.input.scanId !== input.scanId)
      throw new Error(
        "scan checkpoint: saved result belongs to a different scan.",
      );
    current =
      recovering ??
      (await readSavedCheckpoints(context, "current", currentCheckpointName));
    archived =
      context.layout === "worker"
        ? (savedArchives ?? (await readArchivedWorkerCheckpoints(context)))
        : [];
  } catch (error) {
    // Failed source reads must still preserve valid submitted progress.
    if (saveObservation) {
      await qualifyWorkerReceipts(context, input);
      await saveScanDraftCheckpoint(context, input, false);
    }
    throw error;
  }
  const previous = previousState.input;
  if (previous) {
    current.unshift({ input: previous, modifiedMs: previousState.modifiedMs });
  }
  current.sort(
    (left, right) =>
      right.modifiedMs - left.modifiedMs ||
      Number(right.head ?? false) - Number(left.head ?? false),
  );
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
    for (const row of source.input.reviewState.surfaces as JsonObject[]) {
      if (!Array.isArray(row.receiptRefs)) continue;
      const shared = row.receiptRefs.length ? recordedScanReceipts(row) : [];
      row.receiptRefs = (row.receiptRefs as string[]).map((ref) => {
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
    for (const row of draft.reviewState.surfaces as JsonObject[]) {
      if (Array.isArray(row.receiptRefs))
        row.receiptRefs = (row.receiptRefs as string[]).map(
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
      input.reviewState.surfaces.flatMap((row) =>
        Array.isArray(row.receiptRefs) ? row.receiptRefs : [],
      ),
    ),
  );
  const savedSources = [...current, ...archived];
  const sources = savedSources.map(({ input }) => input);
  const savedSurfaces = sources.flatMap(
    (source) => source.reviewState.surfaces,
  );
  if (!recovering && context.layout === "scan" && context.mode === "standard")
    reconcileStandardCandidates(savedSources, result);
  const ambiguousSurfaceIds = new Set<string>();
  for (const draft of [result, ...sources]) {
    const seen = new Set<string>();
    for (const surface of draft.reviewState.surfaces as JsonObject[]) {
      if (typeof surface.id !== "string") continue;
      if (seen.has(surface.id)) ambiguousSurfaceIds.add(surface.id);
      seen.add(surface.id);
    }
  }
  // A new disposition resolves fresh evidence before closeout joins prior receipts.
  const sameSavedSurface = (left: JsonObject, right: JsonObject) =>
    (typeof left.id === "string" &&
      left.id === right.id &&
      left.disposition === right.disposition &&
      !ambiguousSurfaceIds.has(left.id)) ||
    sameAuthoredSurface(left, right);
  if (context.layout === "worker") {
    // Retained observations keep saved ownership; fresh observations use this worker.
    await qualifyWorkerReceipts(context, result, (surface) => {
      const previous = savedSurfaces.find(
        (saved) =>
          (typeof surface.id === "string" &&
            surface.id === saved.id &&
            !ambiguousSurfaceIds.has(surface.id)) ||
          sameAuthoredSurface(surface, saved),
      );
      return previous?.disposition === surface.disposition
        ? previous
        : undefined;
    });
    // Persist the resolved ownership in the observation as well as its result.
    input = structuredClone(result);
    if (saveObservation) await saveScanDraftCheckpoint(context, input, false);
  }
  // Older checkpoints can omit IDs already assigned in their published output.
  const savedDeferred = sources.flatMap(
    (source) => source.reviewState.deferred,
  );
  for (const source of sources) {
    const reservedSurfaceIds = new Set(
      source.reviewState.surfaces.flatMap((row) =>
        typeof row.id === "string" ? [row.id] : [],
      ),
    );
    const surfaces = source.reviewState.surfaces.map((row) => {
      if (typeof row.id === "string") return row;
      const matching = savedSurfaces.find(
        ({ id, ...content }) =>
          typeof id === "string" &&
          !reservedSurfaceIds.has(id) &&
          isDeepStrictEqual(
            { ...content, receiptRefs: content.receiptRefs ?? [] },
            { ...row, receiptRefs: row.receiptRefs ?? [] },
          ),
      );
      if (matching === undefined) return row;
      const id = matching.id as string;
      reservedSurfaceIds.add(id);
      return { ...row, id };
    });
    const normalizedSurfaces = normalizeSurfaces(surfaces);
    // Retain explicit duplicate IDs so closure checks can still detect ambiguity.
    source.reviewState.surfaces = surfaces.map((row, index) =>
      typeof row.id === "string" ? row : normalizedSurfaces[index]!,
    );
    const reservedIds = new Set(
      source.reviewState.deferred.flatMap((row) =>
        typeof row.id === "string" ? [row.id] : [],
      ),
    );
    source.reviewState.deferred = normalizeDeferred(
      source.reviewState.deferred.map((row) => {
        if (
          typeof row.id === "string" ||
          "candidateId" in row ||
          "candidate" in row ||
          "finding" in row
        )
          return row;
        const matching = savedDeferred.find(
          ({ id, ...content }) =>
            typeof id === "string" &&
            !reservedIds.has(id) &&
            isDeepStrictEqual(content, row),
        );
        if (matching === undefined) return row;
        const id = matching.id as string;
        reservedIds.add(id);
        return { ...row, id };
      }),
    );
  }
  const ambiguousDeferredIds = ambiguousGenericDeferredIds(sources);
  const keepsGenericWork = (row: JsonObject) =>
    ambiguousGenericEntry(row, ambiguousDeferredIds);
  const retainedFinal =
    input.complete === false
      ? savedSources.find(({ input }) => input.complete !== false)
      : undefined;
  if (retainedFinal) result = structuredClone(retainedFinal.input);
  const retainedScope = sources.find(
    (source) => source.scope !== undefined,
  )?.scope;
  if (result.scope === undefined && retainedScope !== undefined) {
    result.scope = retainedScope;
  }
  const retainedThreatModel = sources.find(
    (source) => source.threatModel !== undefined,
  )?.threatModel;
  if (result.threatModel === undefined && retainedThreatModel !== undefined) {
    result.threatModel = structuredClone(retainedThreatModel);
  }

  const reopenedSurfaces = new Set<JsonObject>();
  if (retainedFinal) {
    const terminalOutcomeIds = completedCandidateIds(retainedFinal.input);
    for (const surface of result.reviewState.surfaces) {
      if (
        terminalOutcomeIds.has((surface.candidateId ?? surface.id) as string) &&
        typeof surface.id === "string"
      )
        terminalOutcomeIds.add(surface.id);
    }
    const closedIds = new Set(
      resolvedDeferred(result.reviewState).map((row) => row.id as string),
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
      (result.reviewState.surfaces as JsonObject[])
        .filter((row) => row.disposition !== "needs_follow_up")
        .flatMap(coverageIds),
    );
    const terminalWorkIds = new Set([
      ...terminalSurfaceIds,
      ...closedIds,
      ...terminalOutcomeIds,
      ...(result.reviewState.deferred as JsonObject[]).flatMap(coverageIds),
    ]);
    const retainedHasOutstandingWork = coverageHasOutstandingWork(
      result.reviewState,
    );
    let acceptProgress = retainedHasOutstandingWork;
    for (const observation of progressSources) {
      const progress = structuredClone(observation);
      const deferred = progress.reviewState.deferred.filter(
        (row) =>
          keepsGenericWork(row) ||
          !terminalOutcomeIds.has((row.candidateId ?? row.id) as string),
      );
      const pending = new Set(deferred);
      const linked = (row: JsonObject, surface: JsonObject) =>
        row.id === surface.id ||
        ((row.surfaceIds as string[] | undefined) ?? []).includes(
          surface.id as string,
        );
      progress.reviewState.surfaces = progress.reviewState.surfaces.filter(
        (surface) =>
          surface.disposition !== "needs_follow_up" ||
          !progress.reviewState.deferred.some(
            (row) => !pending.has(row) && linked(row, surface),
          ) ||
          deferred.some((row) => linked(row, surface)),
      );
      const reopenedIds = new Set(
        deferred.flatMap((row) =>
          coverageIds(row).filter(
            (id) => closedIds.has(id) || terminalSurfaceIds.has(id),
          ),
        ),
      );
      const newWork = [
        ...progress.reviewState.deferred,
        ...progress.reviewState.surfaces.filter(
          (row) => row.disposition === "needs_follow_up",
        ),
      ].some(
        (row) => !terminalWorkIds.has((row.candidateId ?? row.id) as string),
      );
      if (reopenedIds.size > 0 || newWork) acceptProgress = true;
      if (!acceptProgress) {
        // A late progress message cannot reopen a terminal assessment.
        // Retain its independent findings and evidence during recovery.
        if (recovering)
          sources.unshift({
            ...progress,
            reviewState: {
              ...progress.reviewState,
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
        progress.reviewState,
        sources,
        reopenedIds,
        new Set(),
        ambiguousDeferredIds,
        [],
      );
      for (const surface of resolved) reopenedSurfaces.add(surface);
      result.reviewState = preserveScanCoverage(
        {
          ...result.reviewState,
          deferred,
          surfaces: progress.reviewState.surfaces.filter(
            (surface) =>
              (keepsGenericWork(surface) ||
                (!terminalOutcomeIds.has(surface.id as string) &&
                  !terminalOutcomeIds.has(surface.candidateId as string))) &&
              (retainedHasOutstandingWork ||
                surface.disposition !== "needs_follow_up" ||
                !terminalSurfaceIds.has(
                  (surface.candidateId ?? surface.id) as string,
                ) ||
                reopenedIds.has(
                  (surface.candidateId ?? surface.id) as string,
                ) ||
                deferred.some((row) => linked(row, surface))),
          ),
        },
        result.reviewState,
        ambiguousDeferredIds,
      );
      sources.unshift(progress);
    }
  }
  const selectedReceiptsBySurface = new Map<string, Set<string>>();
  for (const selected of [result, ...sources]) {
    const rows = (selected.reviewState.surfaces as JsonObject[]).filter(
      (row) =>
        typeof row.id === "string" && !selectedReceiptsBySurface.has(row.id),
    );
    for (const row of rows)
      selectedReceiptsBySurface.set(
        row.id as string,
        new Set((row.receiptRefs as string[] | undefined) ?? []),
      );
  }
  const currentCandidateIds = completedCandidateIds(result);
  const resolvedCandidateIds = completedCandidateIds(result, sources);
  const { closedDeferredIds, resolvedSurfaces } = reconcileResolvedDeferred(
    result,
    resolvedDeferred(input.reviewState),
    sources,
    savedSources,
    resolvedCandidateIds,
    ambiguousDeferredIds,
    retainedFinal?.input,
  );
  for (const surface of reopenedSurfaces) resolvedSurfaces.add(surface);
  if (saveCheckpoint && requiresClosureValidation)
    await saveScanDraftCheckpoint(context, input, false);

  const resolvedFollowUpSurfaces = sources.flatMap((source) => {
    const pending = source.reviewState.deferred;
    if (
      pending.length === 0 ||
      pending.some((item) => {
        const candidateId = item.candidateId ?? item.id;
        return (
          keepsGenericWork(item) ||
          typeof candidateId !== "string" ||
          !currentCandidateIds.has(candidateId)
        );
      })
    )
      return [];
    return source.reviewState.surfaces.filter(
      (surface) => surface.disposition === "needs_follow_up",
    );
  });

  const preserveDetails = (current: JsonObject, previous: JsonObject) => {
    const reservedIdentity =
      current.identity === undefined &&
      previous.identity !== undefined &&
      result.findings.some(
        (finding) =>
          finding !== current &&
          finding.identity !== undefined &&
          sameSavedFinding(finding, previous),
      );
    preserveFindingDetails(current, previous);
    if (reservedIdentity) delete current.identity;
  };

  for (const source of sources) {
    for (const previous of source.reviewState.surfaces as JsonObject[]) {
      const current = (result.reviewState.surfaces as JsonObject[]).find(
        (surface) =>
          coverageEntryPresent([surface], previous, ambiguousDeferredIds) &&
          (sameSavedSurface(surface, previous) ||
            resolvedSurfaces.has(previous)),
      );
      if (!current) continue;
      // A retry can repair a single broken receipt on an otherwise unchanged
      // review. Keep independent evidence from that archive alongside the fix.
      if (
        Array.isArray(previous.receiptRefs) &&
        previous.receiptRefs.length > 1 &&
        Array.isArray(current.receiptRefs) &&
        current.receiptRefs.length &&
        archived.some((entry) => entry.input === source) &&
        sameAuthoredSurface(
          { ...current, receiptRefs: [] },
          { ...previous, receiptRefs: [] },
        )
      ) {
        const valid: string[] = [];
        let repaired = false;
        for (const ref of previous.receiptRefs as string[]) {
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
      if (!isObject(previous.provenance)) continue;
      const inherited = previous.provenance.scanReceiptRefs;
      if (!Array.isArray(inherited)) continue;
      const refs = new Set(
        ((current.receiptRefs as string[] | undefined) ?? []).map((ref) =>
          posix.normalize(ref),
        ),
      );
      const retained = inherited.filter(
        (ref) => typeof ref === "string" && refs.has(ref),
      );
      if (retained.length === 0) continue;
      const provenance = isObject(current.provenance) ? current.provenance : {};
      current.provenance = {
        ...provenance,
        scanReceiptRefs: exactUnion(
          Array.isArray(provenance.scanReceiptRefs)
            ? provenance.scanReceiptRefs
            : [],
          retained,
        ),
      };
    }
    const deferred = result.reviewState.deferred as JsonObject[];
    const dispositions =
      result.reviewState.surfaces.filter(candidateDisposition);
    const candidateRows = [...deferred, ...dispositions];
    for (const pending of source.reviewState.deferred) {
      const candidateId = pending.candidateId ?? pending.id;
      if (typeof candidateId !== "string") continue;
      const finding = result.findings.find(
        (item) => findingCandidateId(item) === candidateId,
      );
      if (finding) {
        const provenance = finding.provenance as JsonObject;
        if (pending.candidate !== undefined)
          provenance.originalCandidates = exactUnion(
            Array.isArray(provenance.originalCandidates)
              ? provenance.originalCandidates
              : [],
            [pending.candidate],
          );
        if (isObject(pending.finding))
          preserveFindingDetails(finding, pending.finding);
      } else {
        const candidateRow = candidateRows.find(
          (item) =>
            !keepsGenericWork(item) &&
            (item.candidateId ?? item.id) === candidateId,
        );
        if (candidateRow) {
          for (const field of ["candidate", "finding"] as const) {
            if (pending[field] !== undefined)
              candidateRow[field] ??= structuredClone(pending[field]);
          }
        }
      }
    }
    const assignedFindings = new Set<JsonObject>();
    const unmatchedFindings = new Set(
      source.findings.filter((previous) => {
        const matches = result.findings.filter(
          (current) =>
            current.identity !== undefined &&
            previous.identity !== undefined &&
            sameSavedFinding(current, previous),
        );
        for (const current of matches) assignedFindings.add(current);
        return matches.length === 0;
      }),
    );
    for (const finding of source.findings) {
      const candidateId = findingCandidateId(finding);
      const disposition =
        candidateId === undefined
          ? undefined
          : dispositions.find((item) => item.candidateId === candidateId);
      if (disposition) {
        disposition.finding ??= structuredClone(finding);
        continue;
      }
      const available = result.findings.filter(
        (current) =>
          !assignedFindings.has(current) ||
          (current.identity !== undefined &&
            finding.identity !== undefined &&
            sameSavedFinding(current, finding)),
      );
      const matches = available.filter((current) =>
        sameSavedFinding(current, finding),
      );
      const containing = matches.filter((current) =>
        containsSavedFinding(current, finding),
      );
      const revisions = matches.filter((current) =>
        sameSavedRevision(current, finding),
      );
      if (
        matches.length === 1 &&
        source.findings.filter(
          (current) =>
            (finding.identity === undefined ||
              matches[0]!.identity === undefined ||
              current.identity !== undefined) &&
            (current === finding ||
              unmatchedFindings.has(current) ||
              (current.identity !== undefined &&
                finding.identity !== undefined &&
                sameSavedFinding(current, finding))) &&
            sameSavedFinding(
              current,
              containing.length === 1 ? finding : matches[0]!,
            ),
        ).length === 1
      ) {
        preserveDetails(matches[0]!, finding);
        assignedFindings.add(matches[0]!);
      } else if (
        containing.length === 1 &&
        source.findings.filter((previous) =>
          containsSavedFinding(containing[0]!, previous),
        ).length === 1
      ) {
        // An unchanged sibling still owns its previously published identity.
        preserveDetails(containing[0]!, finding);
        assignedFindings.add(containing[0]!);
      } else if (
        revisions.length === 1 &&
        source.findings.filter((current) =>
          sameSavedRevision(current, revisions[0]!),
        ).length === 1
      ) {
        preserveDetails(revisions[0]!, finding);
        assignedFindings.add(revisions[0]!);
      } else if (
        !available.some((current) => {
          const history = (current.provenance as JsonObject).previousFindings;
          return (
            Array.isArray(history) &&
            history.some((previous) => {
              if (
                !isObject(previous) ||
                !containsSavedFinding(previous, finding) ||
                source.findings.filter((sibling) =>
                  containsSavedFinding(previous, sibling),
                ).length !== 1
              )
                return false;
              preserveFindingDetails(previous, finding);
              return true;
            })
          );
        }) &&
        containing.length === 0
      ) {
        const retained = structuredClone(finding);
        result.findings.push(retained);
        assignedFindings.add(retained);
      }
    }
    const resolvedIds = new Set(
      [
        ...result.findings.map(findingCandidateId),
        ...dispositions
          .filter((item) => !keepsGenericWork(item))
          .map((item) => item.candidateId ?? item.id),
      ].filter((value): value is string => typeof value === "string"),
    );
    const pendingIds = new Set(
      deferred
        .filter((item) => !keepsGenericWork(item))
        .map((item) => item.candidateId ?? item.id),
    );
    const previousCoverage = {
      ...source.reviewState,
      deferred: source.reviewState.deferred.filter((item) => {
        const candidateId = item.candidateId ?? item.id;
        return (
          (keepsGenericWork(item) ||
            typeof candidateId !== "string" ||
            !resolvedIds.has(candidateId)) &&
          !closedDeferredIds.has(item.id as string)
        );
      }),
      surfaces: source.reviewState.surfaces.filter((surface) => {
        if (resolvedSurfaces.has(surface)) return false;
        const candidateId = surface.candidateId ?? surface.id;
        return (
          (keepsGenericWork(surface) ||
            typeof candidateId !== "string" ||
            (!resolvedIds.has(candidateId) &&
              (surface.disposition === "needs_follow_up" ||
                !pendingIds.has(candidateId)))) &&
          !coverageEntryPresent(
            result.reviewState.surfaces as unknown[],
            surface,
            ambiguousDeferredIds,
          ) &&
          !(
            surface.disposition === "needs_follow_up" &&
            coverageEntryPresent(resolvedFollowUpSurfaces, surface)
          )
        );
      }),
      openQuestions:
        result.complete === false ? source.reviewState.openQuestions : [],
    };
    result.reviewState.surfaces = exactUnion(
      result.reviewState.surfaces,
      previousCoverage.surfaces,
    );
    result.reviewState = preserveScanCoverage(
      result.reviewState,
      previousCoverage,
      ambiguousDeferredIds,
    );
  }
  result.reviewState.deferred = normalizeDeferred(result.reviewState.deferred);
  result.reviewState.surfaces = normalizeSurfaces(result.reviewState.surfaces);
  if (context.layout === "worker") {
    // Older checkpoints predate the coordinator's requested-path binding.
    result.findings = findingsWithinScope(
      result.findings,
      context.includePaths ?? [context.scope || "."],
      context.filePaths,
      context.excludePaths,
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
    result.reviewState.surfaces.flatMap((row) => row.receiptRefs ?? []),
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
    (result.reviewState.surfaces as JsonObject[]).flatMap((row) =>
      ((row.receiptRefs as string[] | undefined) ?? []).filter((ref) =>
        selectedReceiptsBySurface.get(row.id as string)?.has(ref),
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
  for (const row of result.reviewState.surfaces as JsonObject[]) {
    for (const ref of (row.receiptRefs as string[] | undefined) ?? []) {
      const normalized = receiptName(ref);
      const key = normalized.toLowerCase();
      const origin = archivedReceipts.get(ref);
      if (
        !origin &&
        selectedReceiptsBySurface.get(row.id as string)?.has(ref)
      ) {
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
          (surface.receiptRefs as string[] | undefined)?.includes(ref),
        );
        const unchangedDisposition = sources.some((saved) =>
          (saved.reviewState.surfaces as JsonObject[]).some(
            (surface) =>
              surface.id === row.id &&
              surface.disposition === row.disposition &&
              (surface.receiptRefs as string[] | undefined)?.includes(ref),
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
        const firstBrokenSource = sources.findIndex((saved) =>
          (saved.reviewState.surfaces as JsonObject[]).some(
            (surface) =>
              surface.id === row.id &&
              (surface.receiptRefs as string[] | undefined)?.includes(ref),
          ),
        );
        for (const candidate of [
          input,
          ...sources.slice(0, firstBrokenSource),
        ]) {
          if (
            candidate.complete === false ||
            (!unchangedDisposition &&
              !resolvedDeferred(candidate.reviewState).some((closure) =>
                closedDeferredIds.has(closure.id as string),
              ))
          )
            continue;
          const replacement = (
            candidate.reviewState.surfaces as JsonObject[]
          ).find(
            (surface) =>
              surface.id === row.id &&
              surface.disposition === row.disposition &&
              surface.disposition !== "needs_follow_up",
          );
          const refs = replacement?.receiptRefs as string[] | undefined;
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
            row.receiptRefs = (row.receiptRefs as string[]).map((value) =>
              value === ref ? origin : value,
            );
            continue;
          }
          throw replacementError;
        }
        row.receiptRefs = (row.receiptRefs as string[]).filter(
          (value) => value !== ref,
        );
        warnings.push(
          `Replaced ${error instanceof ArtifactUnavailable ? "missing" : "invalid"} ${origin ? "archived" : "saved"} coverage receipt ${ref}: ${error.message}`,
        );
        continue;
      }
      if (origin && recovering) {
        row.receiptRefs = (row.receiptRefs as string[]).map((value) =>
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
  result = (
    context.layout === "scan"
      ? canonicalScanDraftInputSchema
      : scanDraftInputSchema
  ).parse(result);
  if (saveCheckpoint) await saveScanDraftCheckpoint(context, result);
  return {
    input: result,
    previousDigest: previousState.digest,
    ...(warnings.length ? { warnings } : {}),
  };
}

function completedCandidateIds(
  result: ScanDraftInput,
  sources: ScanDraftInput[] = [],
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

function genericDeferred(row: JsonObject): boolean {
  return (
    typeof row.candidateId !== "string" &&
    !("candidate" in row) &&
    !("finding" in row)
  );
}

function ambiguousGenericEntry(
  row: JsonObject,
  identities: Set<string>,
): boolean {
  return (
    typeof row.id === "string" && identities.has(row.id) && genericDeferred(row)
  );
}

function ambiguousGenericDeferredIds(sources: ScanDraftInput[]): Set<string> {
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
  result: ScanDraftInput,
  requestedClosures: NonNullable<DraftCoverage["resolvedDeferred"]>,
  sources: ScanDraftInput[],
  savedSources: SavedScanDraft[],
  resolvedCandidateIds: Set<string>,
  ambiguousIds: Set<string>,
  retainedFinal?: ScanDraftInput,
): { closedDeferredIds: Set<string>; resolvedSurfaces: Set<JsonObject> } {
  const activeDeferred = result.reviewState.deferred;
  // Legacy aliases cannot identify which independent task was completed.
  // Keep generic work separate from candidate outcomes and ambiguous closures.
  for (const source of sources) {
    for (const row of source.reviewState.deferred) {
      if (
        ambiguousGenericEntry(row, ambiguousIds) &&
        !activeDeferred.some((current) => isDeepStrictEqual(current, row))
      )
        activeDeferred.push(structuredClone(row));
    }
  }
  const observedIds = new Set(activeDeferred.flatMap(coverageIds));
  // Equal timestamps cannot prove that a closure followed pending work.
  const pendingByTime = new Map<string, Set<string>>();
  const tiedPending = new Map<ScanDraftInput, Set<string>>();
  for (const source of savedSources) {
    const key = JSON.stringify([source.attempt, source.modifiedMs]);
    const pending = pendingByTime.get(key) ?? new Set<string>();
    for (const row of source.input.reviewState.deferred) {
      pending.add(row.id as string);
      if (typeof row.candidateId === "string") pending.add(row.candidateId);
    }
    pendingByTime.set(key, pending);
    tiedPending.set(source.input, pending);
  }
  const historical = sources.flatMap((source) => source.reviewState.deferred);
  const candidateRows = historical.filter((row) => !genericDeferred(row));
  const candidateIds = new Set(candidateRows.flatMap(coverageIds));
  const closures = new Map<
    string,
    NonNullable<DraftCoverage["resolvedDeferred"]>[number]
  >();
  const previouslyClosed = new Set<string>();
  const closureSources = new Map<string, ScanDraftInput>();
  for (const source of sources) {
    // Keep the first saved state for each ID so reopened work stays pending.
    for (const row of source.reviewState.deferred) {
      observedIds.add(row.id as string);
      if (typeof row.candidateId === "string") observedIds.add(row.candidateId);
    }
    if (source.complete === false) continue;
    for (const closure of resolvedDeferred(source.reviewState)) {
      const id = closure.id as string;
      previouslyClosed.add(id);
      if (
        !candidateIds.has(id) &&
        !observedIds.has(id) &&
        !tiedPending.get(source)?.has(id)
      ) {
        closures.set(id, closure);
        closureSources.set(id, source);
      }
      observedIds.add(id);
    }
  }
  const requested = new Set<string>();
  for (const closure of requestedClosures) {
    const id = closure.id as string;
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
    if (candidateIds.has(id)) {
      if (
        candidateRows
          .filter((row) => row.id === id || row.candidateId === id)
          .every((row) =>
            resolvedCandidateIds.has((row.candidateId ?? row.id) as string),
          )
      ) {
        // The ordinary candidate outcome resolves this work; keep closures generic-only.
        closures.delete(id);
        continue;
      }
      throw new Error(
        `scan draft: reviewState.resolvedDeferred cannot close candidate ${id}; record its finding or disposition.`,
      );
    }
    if (
      !closureSources.has(id) &&
      !historical.some((row) => row.id === id || row.candidateId === id)
    )
      throw new Error(
        `scan draft: reviewState.resolvedDeferred names no saved generic deferral: ${id}.`,
      );
    if (activeDeferred.some((row) => row.id === id || row.candidateId === id))
      throw new Error(
        `scan draft: resolved deferred work is still active: ${id}.`,
      );
  }
  if (closures.size > 0) {
    result.reviewState.resolvedDeferred = [...closures.values()].map(
      (closure) => structuredClone(closure),
    );
  } else {
    delete result.reviewState.resolvedDeferred;
  }
  const closedDeferredIds = new Set(closures.keys());
  const reopenedIds = new Set(
    [...activeDeferred, ...historical]
      .map((row) => row.id as string)
      .filter(
        (id) =>
          previouslyClosed.has(id) &&
          !closedDeferredIds.has(id) &&
          !candidateIds.has(id),
      ),
  );
  const inherited = [
    ...new Set([
      ...closureSources.values(),
      ...sources.filter((source) =>
        source.reviewState.deferred.some((row) =>
          reopenedIds.has(row.id as string),
        ),
      ),
    ]),
  ];
  const resolvedSurfaces = reconcileDeferredSurfaces(
    result.reviewState,
    sources,
    closedDeferredIds,
    resolvedCandidateIds,
    ambiguousIds,
    inherited,
    savedSources,
    retainedFinal,
    reopenedIds,
  );
  return { closedDeferredIds, resolvedSurfaces };
}

function reconcileDeferredSurfaces(
  reviewState: JsonObject,
  sources: ScanDraftInput[],
  closedDeferredIds: Set<string>,
  resolvedCandidateIds: Set<string>,
  ambiguousDeferredIds: Set<string>,
  inherited: ScanDraftInput[],
  savedSources: SavedScanDraft[] = [],
  retainedFinal?: ScanDraftInput,
  reopenedIds: Set<string> = new Set(),
): Set<JsonObject> {
  const resolved = new Set<JsonObject>();
  const workIds = new Set([...closedDeferredIds, ...reopenedIds]);
  if (workIds.size === 0) return resolved;
  const current = reviewState.surfaces as JsonObject[];
  const inheritedSurfaces = inherited.flatMap((source) =>
    source.reviewState.surfaces.map((surface) => ({
      surface,
      source,
    })),
  );
  const observations = new Map(
    savedSources.map((source) => [source.input, source]),
  );
  const carriesCandidate = (surface: JsonObject) =>
    "candidateId" in surface || "candidate" in surface || "finding" in surface;
  const latestDeferred = [...(reviewState.deferred as JsonObject[])];
  for (const source of sources) {
    for (const row of source.reviewState.deferred) {
      if (!deferredEntryPresent(latestDeferred, row, ambiguousDeferredIds))
        latestDeferred.push(row);
    }
  }
  const pending = latestDeferred.filter(
    (row) =>
      !closedDeferredIds.has(row.id as string) &&
      (ambiguousGenericEntry(row, ambiguousDeferredIds) ||
        !resolvedCandidateIds.has((row.candidateId ?? row.id) as string)),
  );
  for (const { surface: original, source: inheritedSource } of [
    ...current.map((surface) => ({
      surface,
      source: retainedFinal,
    })),
    ...inheritedSurfaces,
  ]) {
    const saved = !current.includes(original);
    let surface = saved ? structuredClone(original) : original;
    if (typeof surface.id !== "string" || carriesCandidate(surface)) continue;
    const id = surface.id;
    const sameSurface = (other: JsonObject) => other.id === id;
    const currentMatches = current.filter(sameSurface);
    if (saved ? currentMatches.length > 0 : currentMatches.length !== 1)
      continue;
    const matches = sources.map((source) => ({
      source,
      surfaces: source.reviewState.surfaces.filter(sameSurface),
      deferred: source.reviewState.deferred,
    }));
    if (
      matches.some(
        ({ surfaces }) =>
          surfaces.length > 1 || surfaces.some(carriesCandidate),
      )
    )
      continue;
    if (inheritedSource) {
      const latest = matches.find(({ surfaces }) => surfaces.length > 0)!;
      const latestObservation = observations.get(latest.source);
      const pendingAtSameTime =
        latestObservation &&
        matches.find(({ source, surfaces }) => {
          const observation = observations.get(source);
          return (
            observation?.attempt === latestObservation.attempt &&
            observation?.modifiedMs === latestObservation.modifiedMs &&
            surfaces[0]?.disposition === "needs_follow_up"
          );
        });
      surface = structuredClone((pendingAtSameTime ?? latest).surfaces[0]!);
    }
    const previousSurfaces = matches.flatMap(({ surfaces }) => surfaces);
    if (
      surface.disposition !== "needs_follow_up" &&
      pending.some(
        (row) =>
          row.id === id ||
          ((row.surfaceIds as string[] | undefined) ?? []).includes(id),
      )
    ) {
      const followUp = previousSurfaces.find(
        (row) => row.disposition === "needs_follow_up",
      );
      if (!followUp) continue;
      surface = {
        ...structuredClone(followUp),
        receiptRefs: surface.receiptRefs,
      };
    }
    const linked = matches.some(
      ({ surfaces, deferred }) =>
        surfaces.length > 0 &&
        deferred.some(
          (row) =>
            workIds.has(row.id as string) &&
            (row.id === id ||
              ((row.surfaceIds as string[] | undefined) ?? []).includes(id)),
        ),
    );
    if (!linked) continue;
    surface.receiptRefs = exactUnion(
      (surface.receiptRefs as unknown[] | undefined) ?? [],
      previousSurfaces.flatMap(
        (row) => (row.receiptRefs as unknown[] | undefined) ?? [],
      ),
    );
    if (saved) current.push(surface);
    else current[current.indexOf(original)] = surface;
    for (const previous of previousSurfaces) {
      if (
        surface.disposition === "needs_follow_up" ||
        previous.disposition === "needs_follow_up"
      )
        resolved.add(previous);
    }
  }
  return resolved;
}

async function readCheckpointHead(
  context: ArtifactContext,
  kind: "current" | "archived",
): Promise<
  | { checkpoint: string; inputCheckpoint?: string; modifiedMs: number }
  | undefined
> {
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
  context: ArtifactContext,
  kind: "current" | "archived",
  excludedCheckpoint?: string,
): Promise<Array<SavedScanDraft & { name: string; snapshot: JsonObject }>> {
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

  const checkpoints: Array<
    SavedScanDraft & { name: string; snapshot: JsonObject }
  > = [];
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
    let input: ScanDraftInput;
    try {
      if (context.layout === "scan") input = parseCanonicalCheckpoint(draft);
      else input = parsePersistedCheckpoint(draft);
    } catch (cause) {
      throw new Error(`${label} ${entry.name}: ${(cause as Error).message}`, {
        cause,
      });
    }
    if (kind === "archived") requireMatchingScan(context, input);
    else if (input.scanId !== context.scanId) {
      throw new Error(
        "scan checkpoint: current checkpoint belongs to a different scan.",
      );
    }
    checkpoints.push({
      input,
      snapshot: draft,
      inputCheckpoint:
        entry.name === checkpointHead ? head?.inputCheckpoint : undefined,
      modifiedMs:
        entry.name === checkpointHead ? head!.modifiedMs : saved.modifiedMs,
      head: entry.name === checkpointHead,
      name: entry.name,
    });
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

function scanDraftCheckpointName(input: JsonObject): string {
  const { handoffClaimToken: _claim, ...snapshot } = input;
  return sha256Text(JSON.stringify(snapshot)) + ".json";
}

async function readPreviousScanDraft(
  context: DraftRecoveryContext,
  warnings?: string[],
  hasCheckpoint = false,
): Promise<{ input?: ScanDraftInput; digest?: string; modifiedMs: number }> {
  if (context.layout === "worker") {
    const saved = await readOptionalArtifactTextWithMetadata(context, [
      "result.json",
    ]);
    let input: ScanDraftInput | undefined;
    if (saved !== undefined) {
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
      input = parsePersistedCheckpoint(replayWorkerInput(stored));
    }
    return {
      input,
      modifiedMs: saved?.modifiedMs ?? 0,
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
    input: parseCanonicalScanDraft({
      scanId: context.scanId,
      manifest,
      findings,
      reviewState,
    }),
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
  input: ScanDraftInput,
): Promise<{
  input: ScanDraftInput;
  previousDigest?: string;
  warnings?: string[];
}> {
  if (input.threatModel !== undefined) return { input };
  const { contents, digest } = await readPreviousScanDocuments(context);
  const previous =
    contents[0] === undefined
      ? undefined
      : requireObject(
          parseJsonObject(contents[0], "previous scan draft manifest").scan,
          "previous scan draft.scan",
        );
  return {
    input:
      previous?.threatModel === undefined
        ? input
        : scanDraftInputSchema.parse({
            ...input,
            threatModel: previous.threatModel,
          }),
    previousDigest: digest,
  };
}

async function readArchivedWorkerCheckpoints(
  context: ArtifactContext,
  frozen?: Map<string, FrozenDraft>,
): Promise<(SavedScanDraft & { source: string })[]> {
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

  const archived: (SavedScanDraft & { source: string })[] = [];
  const attempts = (
    await fs.readdir(canonicalAttemptsRoot, { withFileTypes: true })
  )
    .filter(
      (entry) =>
        entry.isDirectory() &&
        /^attempt-\d+$/u.test(entry.name) &&
        (!frozen || frozen.has(entry.name)),
    )
    .sort(
      (left, right) =>
        Number(/^attempt-(\d+)$/.exec(right.name)?.[1] ?? -1) -
          Number(/^attempt-(\d+)$/.exec(left.name)?.[1] ?? -1) ||
        right.name.localeCompare(left.name),
    );
  for (const attempt of attempts) {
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
    if (frozen) {
      const { saved, previous } = await replayDraft(
        attemptContext,
        frozen.get(attempt.name)!,
        [],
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
        let result: ScanDraftInput | undefined;
        try {
          const stored = parseJsonObject(
            saved.contents,
            "archived scan result",
          );
          await retainRecordedReceiptOwnership(attemptContext, stored);
          result = parsePersistedCheckpoint(replayWorkerInput(stored));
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
      for (const surface of draft.input.reviewState.surfaces as JsonObject[]) {
        if (!Array.isArray(surface.receiptRefs)) continue;
        const refs = scanReceiptList(surface);
        // Malformed ownership must not grant access to shared receipts.
        const shared = refs && new Set(refs);
        const receipts = await Promise.all(
          (surface.receiptRefs as string[]).map(async (value) => {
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

async function readOptionalArtifactTextWithMetadata(
  context: ArtifactContext,
  components: readonly string[],
  label = "previous scan draft",
) {
  try {
    return await readArtifactTextWithMetadata(context, components, label);
  } catch (error) {
    if (error instanceof ArtifactUnavailable) return undefined;
    throw error;
  }
}

function parseJsonObject(contents: string, label: string): JsonObject {
  let parsed: unknown;
  try {
    parsed = JSON.parse(contents);
  } catch {
    throw new Error(`${label}: stored JSON is malformed.`);
  }
  return requireObject(parsed, `${label}: stored JSON`);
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

type DraftFinding = ScanDraftInput["findings"][number];

function candidateSite(row: JsonObject) {
  return JSON.stringify([
    row.ruleId,
    (row.locations as JsonObject[])
      .map(({ path, startLine, endLine }) =>
        JSON.stringify([path, startLine, endLine ?? startLine]),
      )
      .sort(),
    asRecord(row.provenance)?.workerId,
    asRecord(row.extensions)?.reportId,
    asRecord(row.extensions)?.ledgerRowId,
  ]);
}

function candidateEvidence(row: JsonObject) {
  const { identity, provenance, extensions, ...content } = row;
  const { candidateId, ...tracking } = asRecord(extensions) ?? {};
  const {
    candidateId: owner,
    originalCandidates,
    previousFindings,
    ...source
  } = asRecord(provenance) ?? {};
  return { content, tracking, source };
}

function sameEvidence(left: JsonObject, right: JsonObject) {
  return isDeepStrictEqual(candidateEvidence(left), candidateEvidence(right));
}

// Multiple candidates can share an entire source range. An explicit instance
// distinguishes siblings even if their titles coincide or change on retry.
function matchCandidates(row: DraftFinding, site: Map<string, DraftFinding>) {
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
  submitted?: ScanDraftInput,
  replay?: { warnings: string[]; stopped: boolean },
): void {
  const tasks = new Map<string, Set<string>>();
  const candidates = new Set<string>();
  const boundRows = new Map<DraftFinding, ScanDraftInput>();
  // Only authored checkpoints establish identity. Workbench projections
  // carry a coverage mode and may already have host-generated anchors.
  const authored: ScanDraftInput[] = [];
  const projections = new Set<ScanDraftInput>();
  for (const { input, snapshot } of saved) {
    if (snapshot && !asRecord(snapshot.reviewState ?? snapshot.coverage)?.mode)
      authored.push(input);
    else projections.add(input);
  }
  authored.reverse();
  const drafts = saved.map(({ input }) => input);
  if (submitted) drafts.unshift(submitted);
  function idsOf(row: JsonObject) {
    const candidate = asRecord(row.provenance)?.candidateId;
    const tracking = asRecord(row.extensions)?.candidateId;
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
  const explicitKey = (row: JsonObject) =>
    JSON.stringify([
      findingIdentityCandidate(row),
      scanFindingIdentity(row),
      asRecord(row.provenance)?.workerId,
      asRecord(row.extensions)?.reportId,
      asRecord(row.extensions)?.ledgerRowId,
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
      const extensions = asRecord(row.extensions);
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
      let first: ScanDraftInput | undefined;
      for (const other of prior) {
        const input = boundRows.get(other);
        if (!input) continue;
        if (first && input !== first) break;
        const matches =
          row.identity && other.identity
            ? scanFindingIdentity(row) === scanFindingIdentity(other)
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
  authored: ScanDraftInput[],
  projections: Set<ScanDraftInput>,
  submitted: ScanDraftInput | undefined,
  ambiguous: () => false,
) {
  // An omitted identity must not follow a candidate ID to another site.
  // Match each correction to earlier authored anchors, including when a
  // crash left just the raw checkpoint and no new projection.
  const anchored = new Map<string, Map<string, DraftFinding>>();
  const previousIds = new Set<string>();
  const repairs = new Map<string, DraftFinding[]>();
  for (const draft of authored) {
    const changes = new Map<string, string>();
    const restore = new Map<DraftFinding, DraftFinding["identity"]>();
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
      const entries = anchored.get(key) ?? new Map<string, DraftFinding>();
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
      const matchesRow = (other: DraftFinding) =>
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

function sameSavedFinding(left: JsonObject, right: JsonObject): boolean {
  if (left.ruleId !== right.ruleId) return false;
  if (left.identity && right.identity)
    return scanFindingIdentity(left) === scanFindingIdentity(right);
  const leftExplicitCandidate = findingIdentityCandidate(left);
  const rightExplicitCandidate = findingIdentityCandidate(right);
  if (
    leftExplicitCandidate &&
    rightExplicitCandidate &&
    leftExplicitCandidate !== rightExplicitCandidate
  )
    return false;
  // Report identifiers distinguish siblings that share the same candidate.
  const reportIds = ["reportId", "ledgerRowId"].map((field) =>
    [left, right].map((finding) => {
      const value = (finding.extensions as JsonObject | undefined)?.[field];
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
  const leftCandidate = findingCandidateId(left);
  if (leftCandidate && leftCandidate === findingCandidateId(right)) return true;
  return (
    scanFindingIdentity({ ...left, identity: undefined }) ===
    scanFindingIdentity({ ...right, identity: undefined })
  );
}

function sameSavedRevision(left: JsonObject, right: JsonObject): boolean {
  const leftOwner = (left.provenance as JsonObject | undefined)?.workerId;
  const rightOwner = (right.provenance as JsonObject | undefined)?.workerId;
  return (
    (typeof leftOwner !== "string" ||
      typeof rightOwner !== "string" ||
      leftOwner === rightOwner) &&
    left.title === right.title &&
    isDeepStrictEqual(left.locations, right.locations) &&
    sameSavedFinding(left, right)
  );
}

function withoutPreviousFindings(finding: JsonObject): JsonObject {
  const result = structuredClone(finding);
  if (isObject(result.provenance)) delete result.provenance.previousFindings;
  return result;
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
  const oldProvenance = isObject(previous.provenance)
    ? previous.provenance
    : {};
  for (const field of [
    "sourceFindingIds",
    "sourceFindings",
    "previousFindings",
    "originalCandidates",
  ] as const) {
    const values = exactUnion(
      Array.isArray(provenance[field]) ? provenance[field] : [],
      Array.isArray(oldProvenance[field]) ? oldProvenance[field] : [],
    );
    const fieldSchema =
      field === "sourceFindingIds" || field === "sourceFindings"
        ? findingProvenanceSchema.shape[field]
        : undefined;
    if (
      values.length &&
      (!fieldSchema || fieldSchema.safeParse(values).success)
    )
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
      Array.isArray(provenance.previousFindings)
        ? provenance.previousFindings
        : [],
      [original],
    );
  }
}

function containsSavedFinding(
  current: JsonObject,
  previous: JsonObject,
): boolean {
  const currentOwner = (current.provenance as JsonObject | undefined)?.workerId;
  const previousOwner = (previous.provenance as JsonObject | undefined)
    ?.workerId;
  if (!isDeepStrictEqual(currentOwner, previousOwner)) return false;
  const original = withoutPreviousFindings(previous);
  if (current.identity === undefined) delete original.identity;
  return containsSavedValue(current, original);
}

function containsSavedValue(current: unknown, previous: unknown): boolean {
  if (Array.isArray(previous)) {
    return (
      Array.isArray(current) &&
      previous.every((value) =>
        current.some((entry) => containsSavedValue(entry, value)),
      )
    );
  }
  if (isObject(previous)) {
    return (
      isObject(current) &&
      Object.entries(previous).every(
        ([key, value]) =>
          Object.hasOwn(current, key) &&
          containsSavedValue(current[key], value),
      )
    );
  }
  return current === previous;
}

function deferredEntryPresent(
  entries: JsonObject[],
  previous: JsonObject,
  ambiguousIds: Set<string>,
): boolean {
  // Recovery can replay a raw checkpoint before the host assigns its IDs.
  return entries.some(
    (current) =>
      isDeepStrictEqual(current, previous) ||
      (!ambiguousGenericEntry(current, ambiguousIds) &&
        !ambiguousGenericEntry(previous, ambiguousIds) &&
        (typeof current.id === "string" && typeof previous.id === "string"
          ? current.id === previous.id
          : coverageIds(previous).some(
              (id) => current.id === id || current.candidateId === id,
            ))),
  );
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

function coverageIds(row: JsonObject): string[] {
  return [row.id, row.candidateId].filter((id) => typeof id === "string");
}

/** Reducers cannot resolve source review by omitting its reviewState records. */
function preserveScanCoverage(
  reviewState: DraftCoverage,
  previous: DraftCoverage,
  ambiguousDeferredIds: Set<string>,
): DraftCoverage {
  const result = structuredClone(reviewState);
  for (const row of previous.deferred) {
    if (!deferredEntryPresent(result.deferred, row, ambiguousDeferredIds))
      result.deferred.push(structuredClone(row));
  }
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

function coverageHasOutstandingWork(reviewState: JsonObject): boolean {
  return (
    ((reviewState.deferred as unknown[] | undefined) ?? []).length > 0 ||
    ((reviewState.surfaces as JsonObject[] | undefined) ?? []).some(
      (surface) => surface.disposition === "needs_follow_up",
    )
  );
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
  const location = (finding.locations as JsonObject[])[0]!;
  return JSON.stringify([
    finding.ruleId,
    location.path,
    location.startLine,
    location.endLine ?? null,
  ]);
}

function findingIdentityCandidate(finding: JsonObject): string | undefined {
  return [
    (finding.extensions as JsonObject | undefined)?.candidateId,
    (finding.provenance as JsonObject | undefined)?.candidateId,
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
}): ScanDraftInput {
  const scan = requireObject(input.manifest.scan, "scan draft manifest.scan");
  for (const scanId of [
    scan.id,
    input.findings.scanId,
    input.reviewState.scanId,
  ]) {
    if (scanId !== undefined && scanId !== input.scanId) {
      throw new Error(
        "scan draft: canonical documents belong to a different scan.",
      );
    }
  }
  return parseCanonicalCheckpoint({
    scanId: input.scanId,
    ...(scan.complete === undefined ? {} : { complete: scan.complete }),
    ...(scan.scope === undefined ? {} : { scope: scan.scope }),
    ...(scan.threatModel === undefined
      ? {}
      : { threatModel: scan.threatModel }),
    findings: input.findings.findings,
    reviewState: input.reviewState,
  });
}

function parseCanonicalCheckpoint(
  input: Record<string, unknown>,
): ScanDraftInput {
  const parsed = parsePersistedCheckpoint(input, canonicalScanDraftInputSchema);
  for (const [index, finding] of parsed.findings.entries()) {
    for (const field of ["locations", "codeEvidence"] as const) {
      for (const [locationIndex, location] of (
        (finding[field] as JsonObject[] | undefined) ?? []
      ).entries()) {
        if (normalizedScanRelativePath(location.path as string) === undefined)
          throw new Error(
            `findings[${index}].${field}[${locationIndex}].path: expected a safe scan-relative POSIX path.`,
          );
      }
    }
  }
  return parsed;
}

export function parseScanDraft(input: unknown): ScanDraftInput {
  const parsed = parsePersistedScanDraft(input);
  const deferredIds = new Set<string>();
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
  parsed.reviewState.deferred = normalizeDeferred(parsed.reviewState.deferred);
  parsed.reviewState.surfaces = normalizeSurfaces(parsed.reviewState.surfaces);
  return parsed;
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
export function parsePersistedScanDraft(
  input: unknown,
  schema: z.ZodType<ScanDraftInput> = scanDraftInputSchema,
): ScanDraftInput {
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

function parsePersistedCheckpoint(
  input: Record<string, unknown>,
  schema: z.ZodType<ScanDraftInput> = fileScanDraftInputSchema,
): ScanDraftInput {
  const compatible = structuredClone(input);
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
  return parsePersistedScanDraft(compatible, schema);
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
): JsonObject {
  const allowedKinds = trustedTarget.allowedKinds;
  if (
    !Array.isArray(allowedKinds) ||
    !allowedKinds.length ||
    !allowedKinds.every((kind) => typeof kind === "string")
  ) {
    throw new Error(
      "scan draft: the authoritative target has no allowed target kind.",
    );
  }
  if (
    typeof trustedTarget.targetId !== "string" ||
    !trustedTarget.targetId ||
    typeof trustedTarget.displayName !== "string" ||
    !trustedTarget.displayName
  ) {
    throw new Error(
      "scan draft: the authoritative target identity is incomplete.",
    );
  }

  const target: JsonObject = {
    kind: allowedKinds[0],
    targetId: trustedTarget.targetId,
    displayName: trustedTarget.displayName,
  };
  if (context.mode === "diff") {
    const diffTarget = requireObject(
      contract.diffTarget,
      "scan draft: authoritative diff target",
    );
    for (const field of ["baseRevision", "headRevision"] as const) {
      const value = diffTarget[field];
      if (typeof value !== "string" || !value) {
        throw new Error(
          `scan draft: authoritative diff target is missing ${field}.`,
        );
      }
      target[field] = value;
    }
    if (diffTarget.kind === "working_tree") {
      if (
        typeof diffTarget.contentDigest !== "string" ||
        !diffTarget.contentDigest
      ) {
        throw new Error(
          "scan draft: authoritative working-tree target has no snapshot digest.",
        );
      }
      target.snapshotDigest = diffTarget.contentDigest;
    } else if (diffTarget.kind === "commit" || diffTarget.kind === "range") {
      const digest = createHash("sha256")
        .update("codex-security-diff/v1\0")
        .update(diffTarget.kind)
        .update("\0")
        .update(target.baseRevision as string)
        .update("\0")
        .update(target.headRevision as string)
        .digest("hex");
      target.snapshotDigest = `codex-security-snapshot/v1:sha256:${digest}`;
    } else {
      throw new Error(
        "scan draft: the authoritative diff target kind is invalid.",
      );
    }
  } else {
    if (context.targetRevision && context.targetRevision !== "unversioned") {
      target.revision = context.targetRevision;
    }
    if (trustedTarget.requiredSnapshotDigest !== undefined) {
      if (
        typeof trustedTarget.requiredSnapshotDigest !== "string" ||
        !trustedTarget.requiredSnapshotDigest
      ) {
        throw new Error(
          "scan draft: the authoritative target snapshot digest is invalid.",
        );
      }
      target.snapshotDigest = trustedTarget.requiredSnapshotDigest;
    }
  }
  return target;
}

function buildScope(
  context: ArtifactContext,
  trustedScope: JsonObject,
  semanticScope?: JsonObject,
): JsonObject {
  const includePaths = trustedScope.requiredIncludePaths;
  const excludePaths = trustedScope.requiredExcludePaths;

  return {
    ...semanticScope,
    includePaths:
      includePaths === undefined
        ? [
            typeof trustedScope.requestedPath === "string"
              ? trustedScope.requestedPath
              : (context.scope ?? "."),
          ]
        : requireTextArray(
            includePaths,
            "scan draft: authoritative included scope",
          ),
    excludePaths:
      excludePaths === undefined
        ? []
        : requireTextArray(
            excludePaths,
            "scan draft: authoritative excluded scope",
          ),
  };
}

export function buildFindings(
  findings: JsonObject[],
  mode?: string,
): JsonObject[] {
  const anchorCounts = new Map<string, number>();
  const anchors = findings.map((finding, index) => {
    const identitySource =
      findingIdentityCandidate(finding) ?? (finding.title as string);
    const anchor =
      finding.identity === undefined
        ? semanticIdentifier(identitySource, `finding-${index + 1}`)
        : ((finding.identity as JsonObject).anchor as string);
    const ruleScopedAnchor = `${finding.ruleId}\0${anchor}`;
    anchorCounts.set(
      ruleScopedAnchor,
      (anchorCounts.get(ruleScopedAnchor) ?? 0) + 1,
    );
    return anchor;
  });

  const identified: JsonObject[] = findings.map((finding, index) => {
    if (finding.identity !== undefined) return { ...finding };
    const identity: JsonObject = { anchor: anchors[index] };
    const extensions = finding.extensions as JsonObject | undefined;
    const siblingSource = [extensions?.reportId, extensions?.ledgerRowId].find(
      isNonEmptyString,
    );
    const ruleScopedAnchor = `${finding.ruleId}\0${identity.anchor}`;
    if (
      siblingSource !== undefined ||
      (anchorCounts.get(ruleScopedAnchor) ?? 0) > 1
    ) {
      identity.instance = semanticIdentifier(
        siblingSource ?? (finding.title as string),
        `finding-${index + 1}`,
      );
    }
    return {
      ...finding,
      identity,
    };
  });
  // Keep generated identities distinct without replacing an authored identity.
  const authored = new Set(
    findings
      .filter((finding) => finding.identity !== undefined)
      .map(scanFindingIdentity),
  );

  // Keep both findings when workers reuse an ID.
  // Add a numeric suffix to make each ID unique.
  const reserved = new Set(identified.map(scanFindingIdentity));
  const used = new Set<string>();
  return identified.map((finding, index) => {
    const explicit = findings[index]!.identity !== undefined;
    if (mode !== "deep" && explicit) return finding;
    const key = scanFindingIdentity(finding);
    if (!used.has(key) && (explicit || !authored.has(key))) {
      used.add(key);
      return finding;
    }
    const identity = finding.identity as JsonObject;
    const baseInstance = identity.instance ?? "saved";
    let suffix = 2;
    const distinct: JsonObject & { identity: JsonObject } = {
      ...finding,
      identity: { ...identity },
    };
    do {
      distinct.identity.instance = `${baseInstance}-${suffix}`;
      suffix += 1;
    } while (
      reserved.has(scanFindingIdentity(distinct)) ||
      used.has(scanFindingIdentity(distinct))
    );
    if (explicit) {
      const provenance = finding.provenance as JsonObject;
      distinct.provenance = {
        ...provenance,
        preservedIdentity:
          provenance.preservedIdentity ?? structuredClone(identity),
      };
    }
    used.add(scanFindingIdentity(distinct));
    return distinct;
  });
}

function buildCoverage(
  context: ArtifactContext,
  contract: JsonObject,
  semanticCoverage: JsonObject,
  scope: JsonObject,
  target: JsonObject,
): JsonObject {
  const openQuestions = semanticCoverage.openQuestions as
    Array<string | JsonObject> | undefined;

  return {
    ...semanticCoverage,
    mode: coverageMode(context, contract),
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

function normalizeSurfaces(surfaces: DraftCoverage["surfaces"]) {
  const normalized = assignSurfaceIds(surfaces);
  for (const surface of normalized) surface.receiptRefs ??= [];
  return normalized;
}

// Raw worker checkpoints still need their original receipt values validated.
export function assignSurfaceIds<T extends JsonObject>(
  surfaces: T[],
  historyIds?: ReadonlySet<unknown>,
) {
  const reservedSurfaceIds = new Set(surfaces.flatMap(coverageIds));
  const surfaceIds = new Set<string>();
  return surfaces.map((surface) => {
    const explicitId = typeof surface.id === "string";
    const baseId = explicitId
      ? (surface.id as string)
      : `surface-${sha256Text(JSON.stringify(surface)).slice(0, 16)}`;
    let id = baseId;
    if (surfaceIds.has(id) || (!explicitId && reservedSurfaceIds.has(id))) {
      let suffix = 2;
      do {
        id = `${baseId}-${suffix}`;
        suffix += 1;
      } while (
        surfaceIds.has(id) ||
        reservedSurfaceIds.has(id) ||
        historyIds?.has(id)
      );
    }
    surfaceIds.add(id);
    return { ...surface, id };
  });
}

function normalizeDeferred(
  rows: DraftCoverage["deferred"],
): DraftCoverage["deferred"] {
  // Reserve later owned identities before deriving any earlier missing ones.
  const ids = new Set(rows.map((item) => item.id));
  const reservedCandidateIds = new Set(rows.map((item) => item.candidateId));
  return rows.map((item) => {
    if (typeof item.id === "string") return item;

    const candidateId = item.candidateId;
    const baseId =
      typeof candidateId === "string"
        ? candidateId
        : `deferred-${sha256Text(JSON.stringify(item)).slice(0, 16)}`;
    let id = baseId;
    let suffix = 2;
    while (
      ids.has(id) ||
      (typeof candidateId !== "string" && reservedCandidateIds.has(id))
    ) {
      id = `${baseId}-${suffix}`;
      suffix += 1;
    }
    ids.add(id);
    return { ...item, id };
  });
}

function coverageMode(context: ArtifactContext, contract: JsonObject): string {
  if (context.mode === "diff") {
    const kind = (contract.diffTarget as JsonObject).kind as string;
    return kind === "range" ? "branch_diff" : kind;
  }

  const trustedScope = contract.scope as JsonObject;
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
  scope: JsonObject,
  target: JsonObject,
): string {
  if (context.mode === "diff") return "diff";
  const includePaths = scope.includePaths as string[];
  if (includePaths.length !== 1 || includePaths[0] !== ".")
    return "scoped_path";
  if (context.mode === "deep") return "repository";
  if (target.kind === "directory_snapshot") return "directory";
  return "repository";
}

export function validateFindingSemantics(
  findings: ScanDraftInput["findings"],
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

function requireTextArray(value: unknown, context: string): string[] {
  if (
    !Array.isArray(value) ||
    value.some((entry) => typeof entry !== "string" || !entry)
  ) {
    throw new Error(`${context} must contain an array of nonempty paths.`);
  }
  return [...value];
}

function semanticIdentifier(value: string, fallback: string): string {
  const identifier = value
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/gu, "")
    .toLowerCase()
    .replace(/[^a-z0-9._/-]+/gu, "-")
    .replace(/^[^a-z0-9]+|-+$/gu, "");
  return identifier || fallback;
}

function reviewStateFromSummary(scan: JsonObject): JsonObject {
  const review = requireObject(scan.review, "scan review summary");
  return {
    scanId: scan.id,
    surfaces: [],
    deferred: [],
    explicitExclusions: (review.excludedPaths as string[]).map((pattern) => ({
      pattern,
      reason: "Excluded from review",
    })),
  };
}
