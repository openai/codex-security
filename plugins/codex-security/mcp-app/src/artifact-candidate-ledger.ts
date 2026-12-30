import { join } from "node:path";
import { asRecord } from "./record.js";
import { withSqliteLock } from "./sqlite.js";
import { withScanCompletionLock } from "./workbench/completion-lock.js";
import { statePath } from "./workbench/state-path.js";
import {
  createScanArtifactContext,
  type RunArtifactWorkbench,
} from "./artifact-context.js";
import type * as z from "zod/v4";
import {
  artifactDestination,
  inspectOptionalPath,
  readArtifactJsonl,
  replaceArtifactJsonl,
  requireArtifactRoot,
  type ArtifactContext,
} from "./artifact-io.js";
import { artifactSchemaDocuments } from "./artifact-contracts.js";

export const candidateValidationsInputSchema =
  artifactSchemaDocuments["tools/candidate-validations"].$defs.input;
const ledgerLabel = "Compact candidate ledger";

export interface CandidateWriteRequest {
  runWorkbench: RunArtifactWorkbench;
  signal: AbortSignal;
}

export async function withCandidateLedgerLock<T>(
  context: ArtifactContext,
  request: CandidateWriteRequest | undefined,
  write: () => Promise<T>,
) {
  if (context.layout === "scan" && context.scanId) {
    const { scanId, modelThreadId, handoffClaimToken } = context;
    return withScanCompletionLock(
      statePath(context.pluginRoot).stateDirectory,
      scanId,
      async () => {
        // Stop or handoff may have won while this request was waiting.
        if (request) {
          const current = await createScanArtifactContext(
            scanId,
            request.runWorkbench,
            {
              requireRunning: true,
              modelThreadId,
              handoffClaimToken,
            },
          );
          request.signal.throwIfAborted();
          if (current.root !== context.root)
            throw new Error("Candidate ledger scan directory changed.");
        }
        return write();
      },
      request?.signal,
    );
  }
  // Standalone callers have no workbench scan ID.
  const root = await requireArtifactRoot(context.root, ledgerLabel);
  const lock = join(root, ".candidate-ledger.lock.sqlite");
  const entry = await inspectOptionalPath(lock);
  if (entry && (!entry.isFile() || entry.nlink !== 1))
    throw new Error("Candidate ledger lock must be a regular, unshared file.");
  return withSqliteLock(lock, write, request?.signal);
}

/** Complete one existing validation phase while retaining eligible attack-path evidence. */
export async function recordCodexSecurityCandidateValidations(
  context: ArtifactContext,
  input: Pick<z.infer<typeof candidateValidationsInputSchema>, "validations">,
  request?: CandidateWriteRequest,
) {
  if (context.layout !== "scan") {
    throw new Error(
      "Candidate validation requires a scan-bound artifact context.",
    );
  }

  return withCandidateLedgerLock(context, request, async () => {
    const candidates = await readCandidateLedger(context, ledgerLabel);
    const pending = new Set(candidates.keys());
    for (const { candidateId, validation } of input.validations) {
      const row = candidates.get(candidateId);
      if (!row)
        throw new Error(`Validation names unknown candidate ${candidateId}.`);
      if (!pending.delete(candidateId))
        throw new Error(`Validation repeats candidate ${candidateId}.`);
      row.validation = validation;
      if (!isAttackPathEligible(validation.disposition)) delete row.attack_path;
    }
    if (pending.size)
      throw new Error(
        `Validation must include every existing candidate; missing ${[...pending].join(", ")}.`,
      );
    return replaceCandidateLedger(context, "candidate_validations", candidates);
  });
}

export const candidateAttackPathsInputSchema =
  artifactSchemaDocuments["tools/candidate-attack-paths"].$defs.input;

/** Add attack-path judgments to eligible canonical Deep candidate rows. */
export async function recordCodexSecurityCandidateAttackPaths(
  context: ArtifactContext,
  input: Pick<z.infer<typeof candidateAttackPathsInputSchema>, "attackPaths">,
  request?: CandidateWriteRequest,
) {
  if (context.layout !== "scan") {
    throw new Error(
      "Candidate attack-path analysis requires a scan-bound artifact context.",
    );
  }

  return withCandidateLedgerLock(context, request, async () => {
    const candidates = await readCandidateLedger(context, "Candidate ledger");
    const seen = new Set<string>();
    for (const { candidateId, attackPath } of input.attackPaths) {
      const candidate = candidates.get(candidateId);
      if (!candidate) {
        throw new Error(
          `Candidate attack-path update refers to unknown candidate ${candidateId}.`,
        );
      }
      if (!isAttackPathEligible(asRecord(candidate.validation)?.disposition))
        throw new Error(
          `Candidate ${candidateId} must have a reportable or deferred validation before attack-path analysis.`,
        );
      if (seen.has(candidateId))
        throw new Error(
          `Candidate attack-path update repeats candidate ${candidateId}.`,
        );
      seen.add(candidateId);
      candidate.attack_path = attackPath;
    }

    const missing = [];
    for (const [id, row] of candidates)
      if (
        !seen.has(id) &&
        isAttackPathEligible(asRecord(row.validation)?.disposition)
      )
        missing.push(id);
    if (missing.length)
      throw new Error(
        `Attack-path analysis must include every reportable or deferred candidate; missing ${missing.join(", ")}.`,
      );

    return replaceCandidateLedger(
      context,
      "candidate_attack_paths",
      candidates,
      seen.size,
    );
  });
}

function isAttackPathEligible(disposition: unknown) {
  return disposition === "reportable" || disposition === "deferred";
}

export const candidateLedgerPath = [
  "artifacts",
  "02_discovery",
  "candidate_ledger.jsonl",
] as const;
const rowSchema =
  artifactSchemaDocuments["definitions/discovery-candidate"].$defs
    .discoveryCandidate;

export async function readCandidateLedger(
  context: ArtifactContext,
  label: string,
) {
  const rows = await readArtifactJsonl(
    context,
    candidateLedgerPath,
    label,
    rowSchema,
  );
  const candidates = new Map<string, (typeof rows)[number]>();
  for (const row of rows) {
    if (candidates.has(row.candidate_id))
      throw new Error(`${label} repeats candidate ${row.candidate_id}.`);
    candidates.set(row.candidate_id, row);
  }
  return candidates;
}

// Rows are private to one read. Publish them in ledger order only after all
// requested updates and coverage requirements have passed validation.
async function replaceCandidateLedger<
  Kind extends "candidate_validations" | "candidate_attack_paths",
>(
  context: ArtifactContext,
  kind: Kind,
  rows: Awaited<ReturnType<typeof readCandidateLedger>>,
  rowsWritten = rows.size,
) {
  const destination = await artifactDestination(
    context,
    candidateLedgerPath,
    ledgerLabel,
  );
  await replaceArtifactJsonl(destination, [...rows.values()]);
  return { kind, operation: "replace" as const, rowsWritten };
}
