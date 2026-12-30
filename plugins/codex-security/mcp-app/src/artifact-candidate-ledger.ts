import { asRecord } from "./record.js";
import { validateParsedJson } from "./validate-json.js";
import type * as z from "zod/v4";
import {
  artifactDestination,
  readArtifactJsonl,
  replaceArtifactJsonl,
  type ArtifactContext,
} from "./artifact-io.js";
import { artifactSchemaDocuments } from "./artifact-contracts.js";

export const candidateValidationsInputSchema =
  artifactSchemaDocuments["tools/candidate-validations"].$defs.input;
const ledgerLabel = "Compact candidate ledger";

/** Complete one existing validation phase while retaining eligible attack-path evidence. */
export async function recordCodexSecurityCandidateValidations(
  context: ArtifactContext,
  input: Pick<z.infer<typeof candidateValidationsInputSchema>, "validations">,
) {
  if (context.layout !== "scan") {
    throw new Error(
      "Candidate validation requires a scan-bound artifact context.",
    );
  }

  const candidates = await readCandidateLedger(context, ledgerLabel);
  const pending = new Set(candidates.keys());
  for (const { candidateId, validation } of input.validations) {
    const row = candidates.get(candidateId);
    if (!row)
      throw new Error(`Validation names unknown candidate ${candidateId}.`);
    if (!pending.delete(candidateId))
      throw new Error(`Validation repeats candidate ${candidateId}.`);
    validateParsedJson(validation, "candidate validation", "numbers");
    row.validation = validation;
    if (!isAttackPathEligible(validation.disposition)) delete row.attack_path;
  }
  if (pending.size)
    throw new Error(
      `Validation must include every existing candidate; missing ${[...pending].join(", ")}.`,
    );
  return replaceCandidateLedger(context, "candidate_validations", candidates);
}

export const candidateAttackPathsInputSchema =
  artifactSchemaDocuments["tools/candidate-attack-paths"].$defs.input;

/** Add attack-path judgments to eligible canonical Deep candidate rows. */
export async function recordCodexSecurityCandidateAttackPaths(
  context: ArtifactContext,
  input: Pick<z.infer<typeof candidateAttackPathsInputSchema>, "attackPaths">,
) {
  if (context.layout !== "scan") {
    throw new Error(
      "Candidate attack-path analysis requires a scan-bound artifact context.",
    );
  }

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
    validateParsedJson(attackPath, "candidate attack path", "numbers");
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

export async function readCandidateRows(
  context: ArtifactContext,
  label: string,
  keep?: () => boolean,
) {
  const seen = new Set<string>();
  return readArtifactJsonl(
    context,
    candidateLedgerPath,
    label,
    rowSchema,
    (row) => {
      if (seen.has(row.candidate_id))
        throw new Error(`${label} repeats candidate ${row.candidate_id}.`);
      seen.add(row.candidate_id);
      return !keep || keep();
    },
  );
}

async function readCandidateLedger(context: ArtifactContext, label: string) {
  const rows = await readCandidateRows(context, label);
  return new Map(rows.values().map((row) => [row.candidate_id, row] as const));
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
  await replaceArtifactJsonl(destination, rows.values());
  return { kind, operation: "replace" as const, rowsWritten };
}
