import { hash } from "node:crypto";
import { existsSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import * as z from "zod/v4";
import { draftDigest } from "../artifact-scan-draft";
import { contractJson, parseContractJson } from "../contract-json";
import { portableRelativePath } from "../contract-values";
import type {
  CoverageDocument,
  FindingsDocument,
  ScanManifest,
} from "../models";
import { asRecord, isRecord } from "../record";
import {
  bindScanDraft,
  manifestIsSealed,
  publishScanModel,
} from "../scan-finalization";
import { openScanReadRoot } from "../scan-read-root";
import reservedPaths from "../../../scripts/reserved_artifact_paths.json";
import {
  completionScan,
  workbenchCompletionBinding,
  type CompletionScan,
} from "./completion-binding";
import { withScanCompletionLock } from "./completion-lock";
import { openWorkbenchDatabase, workbenchDatabasePath } from "./database";
import { requireGeneration } from "./deep-coordinator";
import { timestamp } from "./deep-workers";
import { trustedRoot } from "./finding-artifacts";
import {
  requireClaim,
  requireModelOwner,
  requireUuid,
  scanOwner,
} from "./scan-owner";
import { phaseSchema } from "./scan-progress";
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
const defer = { requiresCompatibility: true };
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

function latestResult(db: DatabaseSync, id: string) {
  let latest = -1n,
    selected = null;
  for (const row of db
    .prepare(
      `SELECT json_quote(result_manifest_path) AS path FROM deep_scan_workers
    WHERE scan_id=? AND kind='dedup' AND status='succeeded' AND result_manifest_path!=''
    ORDER BY coalesce(completed_at,'') DESC,id DESC`,
    )
    .all(id)) {
    const path: string = JSON.parse(String(row.path));
    const output = dirname(path);
    const label = basename(
      basename(output) === "output" ? dirname(output) : output,
    );
    const iteration = BigInt(/^dedup-(\d+)$/u.exec(label)?.[1] ?? "0");
    if (iteration > latest) {
      latest = iteration;
      selected = path;
    }
  }
  return selected;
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

async function writeDraft(
  db: DatabaseSync,
  root: Root,
  scan: CompletionScan,
  request: z.infer<typeof draftRequest>,
  pluginRoot?: string,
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
  const coverage = (draft.reviewState ?? draft.coverage) as CoverageDocument;
  const projected = encode(
    bindScanDraft(
      manifest,
      findings,
      coverage,
      workbenchCompletionBinding(scan, timestamp(), undefined, pluginRoot),
    ),
  );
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
    !coverage.deferred?.length;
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
      reservedPaths.some(
        (reserved) => key === reserved || key.startsWith(reserved + "/"),
      )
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

export async function scanWriteCommand(
  state: string,
  command: "write-scan-draft" | "save-scan-artifact" | "save-artifact",
  payload: unknown,
  pluginRoot?: string,
) {
  if (
    process.platform !== "darwin" &&
    (process.platform !== "linux" || !existsSync("/proc/self/fd"))
  )
    return defer;
  if (command === "save-artifact") {
    const { artifactRoot, artifactPath, content } = z
      .strictObject({ ...save, artifactRoot: z.string() })
      .parse(payload);
    if (!artifactRoot.isWellFormed() || resolve(artifactRoot) !== artifactRoot)
      return defer;
    const root = openScanReadRoot(artifactRoot, true);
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
  const db = await openWorkbenchDatabase(workbenchDatabasePath(state));
  try {
    return await withScanCompletionLock(state, id, async () => {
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
      if (scan.status !== "running" || scan.seal_manifest_digest !== null)
        throw new Error(
          command === "write-scan-draft"
            ? "The scan stopped; its saved checkpoint was retained without replacing sealed results."
            : "The scan stopped; its artifacts cannot be modified.",
        );
      const dir = String(scan.scan_dir);
      if (!dir.isWellFormed() || resolve(dir) !== dir) return defer;
      const root = openScanReadRoot(dir, true);
      try {
        if (!trustedRoot(dir, root))
          throw new Error("Expected a trusted scan directory.");
        const current = await read(root, manifestName);
        if (current && manifestIsSealed(asRecord(document(current).scan) ?? {}))
          throw new Error(
            "The scan is sealed; its artifacts cannot be modified.",
          );
        return "draftPath" in req
          ? await writeDraft(db, root, scan, req, pluginRoot)
          : saveFile(root, dir, req.artifactPath, req.content, id);
      } finally {
        root.close();
      }
    });
  } finally {
    db.close();
  }
}
