import { asRecord } from "./record.js";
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

/** Complete one existing validation phase without changing discovery or attack-path data. */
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
    row.validation = validation;
  }
  if (pending.size)
    throw new Error(
      `Validation must include every existing candidate; missing ${[...pending].join(", ")}.`,
    );
  return replaceCandidateLedger(context, "candidate_validations", candidates);
}

const attackPathDefinitions =
  artifactSchemaDocuments["tools/candidate-attack-paths"].$defs;
export const candidateAttackPathsInputSchema = attackPathDefinitions.input;
type CandidateAttackPathRecord = z.infer<
  typeof attackPathDefinitions.attackPath
>;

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

  const updates = new Map<string, CandidateAttackPathRecord>();
  for (const { candidateId, attackPath } of input.attackPaths) {
    if (updates.has(candidateId)) {
      throw new Error(
        `Candidate attack-path update repeats candidate ${candidateId}.`,
      );
    }
    updates.set(candidateId, attackPath);
  }

  const candidates = await readCandidateLedger(context, "Candidate ledger");

  for (const [candidateId, attackPath] of updates) {
    const candidate = candidates.get(candidateId);
    if (!candidate) {
      throw new Error(
        `Candidate attack-path update refers to unknown candidate ${candidateId}.`,
      );
    }
    if (!isAttackPathEligible(candidate)) {
      throw new Error(
        `Candidate ${candidateId} must have a reportable or deferred validation before attack-path analysis.`,
      );
    }
    if (attackPath) candidate.attack_path = attackPath;
  }

  const missing = [...candidates.values()]
    .filter(isAttackPathEligible)
    .map((candidate) => candidate.candidate_id)
    .filter((candidateId) => !updates.has(candidateId));
  if (missing.length > 0) {
    throw new Error(
      `Attack-path analysis must include every reportable or deferred candidate; missing ${missing.join(", ")}.`,
    );
  }

  return replaceCandidateLedger(
    context,
    "candidate_attack_paths",
    candidates,
    updates.size,
  );
}

function isAttackPathEligible(candidate: Record<string, unknown>): boolean {
  const disposition = asRecord(candidate.validation)?.disposition;
  return disposition === "reportable" || disposition === "deferred";
}

const components = [
  "artifacts",
  "02_discovery",
  "candidate_ledger.jsonl",
] as const;
const { discoveryCandidate, normalizedDiscoveryLocation } =
  artifactSchemaDocuments["definitions/discovery-candidate"].$defs;
const rowSchema = discoveryCandidate.extend({
  candidate_id: discoveryCandidate.shape.candidate_id.regex(
    /\S/u,
    "Must contain non-whitespace text",
  ),
  locations: normalizedDiscoveryLocation
    .refine(({ start_line, end_line }) => end_line >= start_line, {
      message: "end_line must be greater than or equal to start_line",
      path: ["end_line"],
    })
    .array()
    .min(1),
});

async function readCandidateLedger(
  context: ArtifactContext,
  duplicateLabel: string,
) {
  const rows = await readArtifactJsonl(
    context,
    components,
    ledgerLabel,
    rowSchema,
  );
  const candidates = new Map<string, (typeof rows)[number]>();
  for (const row of rows) {
    if (candidates.has(row.candidate_id))
      throw new Error(
        `${duplicateLabel} repeats candidate ${row.candidate_id}.`,
      );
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
    components,
    ledgerLabel,
  );
  await replaceArtifactJsonl(destination, [...rows.values()]);
  return { kind, operation: "replace" as const, rowsWritten };
}
