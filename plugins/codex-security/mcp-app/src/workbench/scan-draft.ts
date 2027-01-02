import { recordCheckpointUpdates } from "./finding-updates";
import { budgetStop } from "./completion-stop";
import { hash } from "node:crypto";
import { existsSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import * as z from "zod/v4";
import { draftDigest } from "../artifact-scan-draft";
import {
  canonicalManifestBytes,
  contractJson,
  parseContractJson,
} from "../contract-json";
import { portableRelativePath } from "../contract-values";
import type {
  CoverageDocument,
  FindingsDocument,
  ScanManifest,
} from "../models";
import { asRecord, isRecord, isStringList } from "../record";
import {
  bindFinalizationInputs,
  bindScanDraft,
  checkpointReviewState,
  prepareScanFinalization,
  publishScanModel,
} from "../scan-finalization";
import { manifestIsSealed, draftReviewState } from "../sealed-contract";
import {
  openArtifactRoot,
  openScanReadRoot,
  type FileVersions,
} from "../scan-read-root";
import { isReservedArtifactPath } from "../reserved-artifacts";
import {
  completionScan,
  requestedFindingScope,
  verifyManifestBinding,
  workbenchCompletionBinding,
  type CompletionScan,
} from "./completion-binding";
import { withScanCompletionLock } from "./completion-lock";
import { withWorkbenchDatabase, workbenchDatabasePath } from "./database";
import { requireGeneration } from "./deep-coordinator";
import { timestamp } from "./deep-workers";
import { requireDependencyChainReview } from "./dependency-chain-review";
import { trustedRoot } from "./finding-artifacts";
import { latestResult } from "./reducer-selection";
import {
  requireClaim,
  requireModelOwner,
  requireUuid,
  scanOwner,
} from "./scan-owner";
import { phaseSchema } from "./progress-phases";
import { recordFileReviews } from "./standard-file-review";
import { resumeCliScan } from "./scan-resume";
import { transaction } from "./transaction";

type Root = ReturnType<typeof openScanReadRoot>;
type Document = Record<string, unknown>;
const ids = {
  scanId: z.string(),
  modelThreadId: z.string().optional(),
  claimToken: z.string().optional(),
};
const save = { artifactPath: z.string(), content: z.base64() };
const draftRequest = z.strictObject({
  ...ids,
  draftPath: z.string(),
  checkpointPath: z.string().optional(),
  expectedDraftDigest: z.string().optional(),
});
const manifestName = "scan-manifest.json";
const documents = [manifestName, "findings.json", "coverage.json"];
const checkpointName = (bytes: Buffer) => hash("sha256", bytes) + ".json";
const encode = (data: unknown) => Buffer.from(contractJson(data));

function document(bytes: Buffer): Document {
  const value = parseContractJson(bytes);
  if (!isRecord(value)) throw new Error("Expected a saved JSON object.");
  return value;
}

async function read(root: Root, name: string) {
  return root.openFile(portableRelativePath(name, "scan file"))?.readAndClose();
}

async function digest(root: Root) {
  return draftDigest(
    await Promise.all(
      documents.map(async (name) => [name, await read(root, name)] as const),
    ),
  );
}

function stageName(dir: string, path: string, checkpoint = false) {
  const name = basename(path);
  if (
    join(dir, "drafts", name) !== path ||
    !(
      checkpoint
        ? /^[0-9a-fA-F-]+\.checkpoint\.json$/u
        : /^[0-9a-fA-F-]+\.json$/u
    ).test(name)
  )
    throw new Error(
      `Scan ${checkpoint ? "checkpoint" : "draft"} must be inside the registered scan drafts directory.`,
    );
  return "drafts/" + name;
}

function deepPublication(
  db: DatabaseSync,
  scan: CompletionScan,
  complete: unknown,
  checkpointComplete: unknown,
  publication: unknown,
) {
  const id = String(scan.id);
  const run = db
    .prepare(
      "SELECT status,manifest_path,coordinator_generation,workflow_version FROM deep_scan_runs WHERE scan_id=?",
    )
    .get(id);
  const selected =
    run?.manifest_path === join(String(scan.scan_dir), manifestName);
  if (publication == null) {
    if (checkpointComplete === false && run?.status === "running" && selected)
      return { checkpointOnly: true };
    if (
      (complete === false && (!run || run.status === "running")) ||
      (run && run.status !== "running" && !selected)
    )
      return {};
  }
  if (!run) throw new Error("Deep Scan run not found.");
  const info = asRecord(publication);
  requireGeneration(
    Number(run.coordinator_generation),
    info?.coordinatorGeneration as number | undefined,
  );
  if (publication == null) {
    if (selected && run.status !== "running")
      throw new Error(
        "Deep Scan is terminal; drafts cannot replace its publication.",
      );
    return {};
  }
  if (!info || info.resultPath !== latestResult(db, id))
    throw new Error(
      "Deep Scan aggregate belongs to a superseded publication selection.",
    );
  return {
    acknowledge: ["deep-scan-mcp/v1", "deep-security-scan/v1"].includes(
      String(run.workflow_version),
    ),
  };
}

async function checkpoint(root: Root, name: unknown, scanId: string) {
  if (typeof name !== "string" || !/^[a-f0-9]{64}\.json$/u.test(name))
    throw new Error("Invalid checkpoint name.");
  const contents = await read(root, "checkpoints/" + name);
  if (!contents || checkpointName(contents) !== name)
    throw new Error("Changed scan checkpoint.");
  const input = document(contents);
  if (input.scanId !== scanId)
    throw new Error("Checkpoint belongs to another scan.");
  return input;
}

function checkpointNames(root: Root, folder: string) {
  try {
    return root
      .readDirectory(folder)
      .map(({ name }) => name.toString())
      .filter((name) => /^[a-f0-9]{64}\.json$/u.test(name));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    return [];
  }
}

// Append leads only to a published draft that still represents all saved work.
async function matchingCheckpointCoverage(root: Root, scanId: string) {
  async function saved(path: string) {
    const file = root.openFile(path);
    if (!file) throw new Error("Missing saved scan file: " + path);
    try {
      const modified = file.stat().mtimeNs;
      return { value: document(await file.readAndClose()), modified };
    } finally {
      file.close();
    }
  }

  const manifest = await saved(manifestName);
  const scan = manifest.value.scan;
  if (!isRecord(scan)) throw new Error("Expected a saved scan object.");
  if (scan.preservedSources && Object.keys(scan.preservedSources).length)
    return;
  const results = await saved("findings.json");
  const { findings } = results.value;
  if (!Array.isArray(findings))
    throw new Error("Expected a saved findings array.");
  const legacy =
    "coverageRef" in scan || (!("reviewState" in scan) && !("review" in scan));
  const separate = legacy ? await saved("coverage.json") : undefined;
  const review =
    separate?.value ??
    draftReviewState({
      ...scan,
      scope: scan.scope ?? { includePaths: [], excludePaths: [] },
    });
  let published = manifest.modified;
  if (results.modified < published) published = results.modified;
  if (separate && separate.modified < published) published = separate.modified;

  // A writer can stop after persisting a checkpoint but before switching
  // the head or replacing either canonical document.
  const headBytes = await read(root, "checkpoint-head.json");
  const head = headBytes && document(headBytes);
  const names = new Set(checkpointNames(root, "checkpoints"));
  function verifyHead(value: Document) {
    if (
      !names.has(value.checkpoint as string) ||
      ("inputCheckpoint" in value &&
        !names.has(value.inputCheckpoint as string))
    )
      throw new Error("Invalid saved checkpoint head.");
  }
  if (head) verifyHead(head);
  for (const name of checkpointNames(root, "checkpoint-heads")) {
    const { value } = await saved("checkpoint-heads/" + name);
    verifyHead(value);
    const observed = value.observedAtNs;
    if (typeof observed !== "string" || !/^-?\d+$/u.test(observed))
      throw new Error("Checkpoint head has no observation time.");
    if (BigInt(observed) > published) return;
  }

  let selected: (Document & { reviewState: Document }) | undefined;
  for (const name of names) {
    const { value, modified } = await saved("checkpoints/" + name);
    if (!("reviewState" in value)) {
      value.reviewState = value.coverage;
      delete value.coverage;
    }
    if (
      value.scanId !== scanId ||
      !Array.isArray(value.findings) ||
      !isRecord(value.reviewState)
    )
      throw new Error("Invalid saved scan checkpoint.");
    if (modified > published) return;
    if (name === head?.checkpoint)
      selected = { ...value, reviewState: value.reviewState };
  }
  if (!selected) return review;
  // Inline reviews omit recovery metadata such as the inventory strategy.
  // Compare the projected reviews but carry the full checkpoint into the append.
  const original = selected.reviewState;
  selected.reviewState = checkpointReviewState(original);
  const current: Document = {
    scanId,
    findings,
    reviewState: checkpointReviewState(review),
  };
  for (const key of ["scope", "complete", "threatModel"])
    if (key in scan) current[key] = scan[key];
  if (isDeepStrictEqual(selected, current)) return { ...review, ...original };
}

// Retrying the same input should not extend a Deep checkpoint chain. An
// intervening pending input makes the current head a predecessor again.
async function admitDeepInput(
  root: Root,
  id: string,
  input: Document,
  projected: string,
) {
  const head = await read(root, "checkpoint-head.json");
  const previous = head ? document(head) : {};
  if (head) await checkpoint(root, previous.checkpoint, id);
  if (previous.inputCheckpoint != null) {
    const accepted = await checkpoint(root, previous.inputCheckpoint, id);
    const { publication: _a, ...a } = accepted;
    const { publication: _b, ...b } = input;
    if (previous.checkpoint === projected && isDeepStrictEqual(a, b)) {
      let pending = false;
      for (const entry of root.readDirectory("checkpoints")) {
        const name = entry.name.toString();
        if (!/^[a-f0-9]{64}\.json$/u.test(name)) continue;
        const row = await checkpoint(root, name, id);
        if (
          asRecord(row.publication)?.previousInputCheckpoint ===
          previous.inputCheckpoint
        ) {
          pending = true;
          break;
        }
      }
      if (!pending) return encode(accepted);
    }
  }
  return encode({
    ...input,
    publication: {
      previousCheckpoint: previous.checkpoint ?? null,
      previousInputCheckpoint: previous.inputCheckpoint ?? null,
    },
  });
}

function recordProgress(
  db: DatabaseSync,
  id: string,
  phase: "discovery" | "reporting",
) {
  const earlier = phaseSchema.options.slice(
    0,
    phaseSchema.options.indexOf(phase),
  );
  const now = timestamp();
  try {
    transaction(db, "BEGIN IMMEDIATE", () => {
      const changed = db
        .prepare(
          `UPDATE scans SET phase=?,updated_at=? WHERE id=? AND status='running'
        AND phase IN (SELECT value FROM json_each(?))`,
        )
        .run(phase, now, id, JSON.stringify(earlier));
      if (changed.changes)
        db.prepare(
          `UPDATE scan_progress SET phase_items_total=0,phase_items_completed=0,
        phase_progress_unit=NULL,updated_at=? WHERE scan_id=?`,
        ).run(now, id);
    });
  } catch (error) {
    console.error(
      "Could not save scan progress:",
      error instanceof Error ? error.message : error,
    );
  }
}

// A Standard save can arrive after the reviewer acknowledged a lead but
// before the comparison runs. An explicit review supersedes the pending one.
async function preservePendingLeads(
  root: Root,
  previous: Document,
  scan: ScanManifest["scan"],
  findings: FindingsDocument,
  checkpointPath?: string,
) {
  const extensions = asRecord(scan.extensions);
  if (extensions?.leadReview !== undefined) return;
  const review = asRecord(asRecord(previous.extensions)?.leadReview);
  if (
    review?.status !== "incomplete" ||
    !isStringList(review.pendingComparison)
  )
    return;
  scan.extensions = { ...extensions, leadReview: review };

  // Plugin checkpoints already reconcile saved rows. A direct write can
  // contain just Standard's findings, so retain only the missing pending sites.
  if (checkpointPath !== undefined) return;
  const missing = new Set<unknown>(review.pendingComparison);
  for (const row of findings.findings) missing.delete(row.identity?.instance);
  if (!missing.size) return;
  const bytes = await read(root, "findings.json");
  const saved = bytes && document(bytes);
  if (saved?.scanId !== scan.id || !Array.isArray(saved.findings))
    throw new Error("Missing findings for pending lead review.");
  for (const row of saved.findings) {
    if (row.provenance?.lead && missing.delete(row.identity?.instance))
      findings.findings.push(row);
  }
}

async function writeDraft(
  db: DatabaseSync,
  root: Root,
  scan: CompletionScan,
  request: z.infer<typeof draftRequest>,
  previous: Document | undefined,
) {
  const id = String(scan.id),
    dir = String(scan.scan_dir),
    deep = scan.mode === "deep";
  const name = stageName(dir, request.draftPath);
  const staged = await read(root, name);
  if (!staged) throw new Error("Missing staged scan draft.");
  const draft = document(staged);
  const manifest = draft.manifest as ScanManifest,
    findings = draft.findings as FindingsDocument;
  let coverage = (draft.reviewState ?? draft.coverage) as CoverageDocument;
  if (draft.requireMatchingCheckpoint) {
    const original = await matchingCheckpointCoverage(root, id);
    if (!original) return { scanId: id, status: "checkpoint_conflict" };
    coverage = { ...original, ...coverage };
  }
  const now = timestamp();
  const bound = bindScanDraft(
    manifest,
    findings,
    coverage,
    workbenchCompletionBinding(scan, now),
  );
  if (!deep && previous?.id === id)
    await preservePendingLeads(
      root,
      previous,
      manifest.scan,
      findings,
      request.checkpointPath,
    );
  const projected = encode(bound);
  const projectedName = checkpointName(projected);
  let bytes: Buffer | undefined;
  let input: Document | undefined;
  if (request.checkpointPath !== undefined) {
    bytes = await read(root, stageName(dir, request.checkpointPath, true));
    if (!bytes) throw new Error("Missing staged scan checkpoint.");
    input = document(bytes);
    if (input.scanId !== id)
      throw new Error("Staged scan checkpoint belongs to another scan.");
  }
  const { complete } = manifest.scan;
  if (scan.include_dependencies && complete !== false)
    requireDependencyChainReview(coverage);
  const { checkpointOnly, acknowledge } = deep
    ? deepPublication(
        db,
        scan,
        complete,
        input ? input.complete : complete,
        draft.deepScanPublication,
      )
    : {};
  const acceptance = acknowledge
    ? { ...document(staged), checkpoint: input ?? null }
    : undefined;
  const receipt = name.replace(/\.json$/u, ".accepted.json");
  const status = { scanId: id, status: "draft_written" };
  if (acknowledge) {
    const saved = await read(root, receipt);
    if (saved) {
      const accepted = document(saved);
      if (
        accepted.status === status.status &&
        isDeepStrictEqual(accepted.input, acceptance)
      ) {
        if (accepted.draftDigest !== (await digest(root)))
          throw new Error(
            "scan_draft_conflict: canonical scan results changed after publication.",
          );
        return {
          ...status,
          ...(accepted.warnings ? { warnings: accepted.warnings } : {}),
        };
      }
    }
  }
  if (
    request.expectedDraftDigest !== undefined &&
    request.expectedDraftDigest !== (await digest(root))
  )
    throw new Error(
      "scan_draft_conflict: canonical scan results changed; reconcile the saved checkpoint again.",
    );
  // File declarations belong to this submission only. Never replay them
  // from a saved checkpoint, even if the receipt transaction fails.
  const review =
    scan.mode === "standard" ? asRecord(input?.reviewState) : undefined;
  const reviewedFiles = review?.reviewedFiles;
  if (review && reviewedFiles !== undefined) {
    delete review.reviewedFiles;
    bytes = encode(input);
  }
  if (deep && input)
    bytes = await admitDeepInput(root, id, input, projectedName);
  const existing = await read(root, "checkpoints/" + projectedName);
  if (existing && !existing.equals(projected))
    throw new Error("Changed projected checkpoint.");
  const canonical = new Map([
    ["findings.json", Buffer.from(contractJson(findings, true, false) + "\n")],
    [manifestName, Buffer.from(contractJson(manifest, true, false) + "\n")],
  ]);
  // Admission, digest checks and both serializations must precede publication.
  root.verifyOutputs();
  const inputName = bytes && checkpointName(bytes);
  if (bytes) root.publishFile("checkpoints/" + inputName, bytes);
  if (checkpointOnly && bytes) return status;
  if (!existing) root.publishFile("checkpoints/" + projectedName, projected);
  if (checkpointOnly) return status;
  root.publishFile(
    "checkpoint-head.json",
    encode({
      checkpoint: projectedName,
      inputCheckpoint: deep ? inputName : undefined,
    }),
  );
  for (const [name, content] of canonical) root.publishFile(name, content);
  root.publishFile("coverage.json", null);
  if (deep && complete !== false)
    db.prepare(
      "UPDATE deep_scan_runs SET manifest_path=? WHERE scan_id=? AND status='running'",
    ).run(join(dir, manifestName), id);
  const warnings: string[] = [];
  let recorded = false;
  if (reviewedFiles !== undefined) {
    try {
      recorded = await recordFileReviews(db, scan, reviewedFiles, now);
    } catch (error) {
      warnings.push(
        "Skipped this batch of file review receipts: " +
          (error instanceof Error ? error.message : String(error)),
      );
    }
  }
  publishScanModel(root, manifest, warnings);
  const diagnostic = warnings.length ? { warnings } : {};
  if (acceptance) {
    const accepted = encode({
      status: status.status,
      input: acceptance,
      draftDigest: draftDigest(
        documents.map((name) => [name, canonical.get(name)]),
      ),
      ...diagnostic,
    });
    try {
      root.publishFile(receipt, accepted);
    } catch (error) {
      if (!(error as NodeJS.ErrnoException).code) throw error;
    }
  }
  const modelOnly =
    complete === false &&
    !!manifest.scan.threatModel &&
    !findings.findings.length &&
    !coverage.surfaces?.length &&
    !coverage.deferred?.length &&
    !recorded;
  if (!modelOnly && (!deep || complete !== false))
    recordCheckpointUpdates(db, scan, bound);
  if (scan.mode === "standard" && !modelOnly)
    recordProgress(db, id, complete === false ? "discovery" : "reporting");
  return { ...status, ...diagnostic };
}

function saveFile(
  root: Root,
  dir: string,
  path: string,
  content: string,
  scanId?: string,
) {
  const relative = portableRelativePath(path, "scan-local output");
  if (scanId) {
    const key = relative.toLowerCase();
    if (
      !(
        key === "report_validation.md" ||
        /^(?:artifacts|findings|hardening)\//u.test(key)
      ) ||
      isReservedArtifactPath(key)
    )
      throw new Error(
        "Use the typed scan tools for canonical artifacts and checkpoints.",
      );
  }
  root.publishFile(
    relative,
    Buffer.from(content, "base64"),
    false,
    undefined,
    "parent",
  );
  return { ...(scanId ? { scanId } : {}), path: join(dir, relative) };
}

// Only a new typed draft may replace an agent-authored seal. Recheck the
// saved session and the files because resume can happen long after rejection.
async function canReplaceDraft(
  db: DatabaseSync,
  scan: CompletionScan,
  bytes: Buffer,
  versions: FileVersions,
) {
  if (scan.mode !== "standard") return false;
  const manifest = document(bytes);
  if (bytes.equals(canonicalManifestBytes(manifest))) return false;
  const resume = await resumeCliScan(db, String(scan.id), true);
  if (!("scanId" in resume)) return false;
  const binding = workbenchCompletionBinding(scan, timestamp(), manifest);
  const prepared = await prepareScanFinalization(String(scan.scan_dir), {
    completionBinding: binding,
    expectedCoverageMode: binding.coverageMode,
    findingScope: requestedFindingScope(scan),
  });
  if (
    !prepared?.wasSealed ||
    prepared.inputDigests.get(manifestName) !== hash("sha256", bytes)
  )
    return false;
  verifyManifestBinding(scan, prepared.manifest);
  await bindFinalizationInputs(prepared, versions);
  return true;
}

export async function scanWriteCommand(
  state: string,
  command: "write-scan-draft" | "save-scan-artifact" | "save-artifact",
  payload: unknown,
) {
  if (
    process.platform !== "win32" &&
    process.platform !== "darwin" &&
    (process.platform !== "linux" || !existsSync("/proc/self/fd"))
  )
    throw new Error(
      "Secure scan artifact writes are unavailable on this system.",
    );
  if (command === "save-artifact") {
    const { artifactRoot, artifactPath, content } = z
      .strictObject({ ...save, artifactRoot: z.string() })
      .parse(payload);
    const root = openArtifactRoot(artifactRoot);
    try {
      return saveFile(root, artifactRoot, artifactPath, content);
    } finally {
      root.close();
    }
  }
  const req =
    command === "write-scan-draft"
      ? draftRequest.parse(payload)
      : z.strictObject({ ...ids, ...save }).parse(payload);
  const id = requireUuid(req.scanId, "scan-id");
  return withWorkbenchDatabase(workbenchDatabasePath(state), {}, (db) => {
    return withScanCompletionLock(state, id, async () => {
      const owner = scanOwner(db, id);
      requireModelOwner(owner, req.modelThreadId);
      requireClaim(
        owner,
        req.claimToken,
        command === "write-scan-draft"
          ? "Scan draft is owned by another continuation."
          : "Scan artifacts are owned by another continuation.",
      );
      const scan = completionScan(db, id);
      if (
        scan.status !== "running" ||
        scan.seal_manifest_digest !== null ||
        budgetStop(scan)
      )
        throw new Error(
          command === "write-scan-draft"
            ? "The scan stopped; its saved checkpoint was retained without replacing sealed results."
            : "The scan stopped; its artifacts cannot be modified.",
        );
      const dir = String(scan.scan_dir);
      if (!dir.isWellFormed() || resolve(dir) !== dir)
        throw new Error("Expected a canonical UTF-8 scan directory.");
      const versions: FileVersions = new Map();
      const root = openScanReadRoot(dir, true, versions);
      try {
        if (!trustedRoot(dir, root))
          throw new Error("Expected a trusted scan directory.");
        const current = await read(root, manifestName);
        const previous = current && asRecord(document(current).scan);
        if (
          current &&
          manifestIsSealed(previous ?? {}) &&
          (!("draftPath" in req) ||
            !(await canReplaceDraft(db, scan, current, versions)))
        )
          throw new Error(
            "The scan is sealed; its artifacts cannot be modified.",
          );
        return "draftPath" in req
          ? await writeDraft(db, root, scan, req, previous)
          : saveFile(root, dir, req.artifactPath, req.content, id);
      } finally {
        root.close();
      }
    });
  });
}
