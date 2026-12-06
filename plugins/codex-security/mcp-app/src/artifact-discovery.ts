import { createRequire } from "node:module";
import { Worker } from "node:worker_threads";
import { asRecord } from "./record.js";
import {
  stableJson,
  type CandidateNormalizationInput,
  type normalizeCandidateBatch,
} from "./helpers/normalize-candidates.js";
import type { CandidateDiffTarget } from "./helpers/candidate-sources.js";
import type * as z from "zod/v4";
import type { ArtifactContext } from "./artifact-context.js";
import {
  artifactDestination,
  type ArtifactPage,
  paginateArtifactRows,
  readArtifactJsonl,
  artifactSourcePath,
  replaceArtifactText,
} from "./artifact-io.js";
import { artifactSchemaDocuments } from "./artifact-contracts.js";

const discoveryComponents = ["artifacts", "02_discovery"] as const;
const discoveryLabel = "discovery candidates";
const definitions =
  artifactSchemaDocuments["definitions/discovery-candidate"].$defs;
export type RawDiscoveryLocationRole = z.infer<typeof definitions.locationRole>;
export type RawDiscoveryLocation = z.infer<
  typeof definitions.rawDiscoveryLocation
>;
export type RawDiscoveryCandidate = z.infer<
  typeof definitions.rawDiscoveryCandidate
>;
export const compactDiscoveryCandidateSchema = definitions.discoveryCandidate;
export type CompactDiscoveryCandidate = z.infer<
  typeof compactDiscoveryCandidateSchema
>;
export const {
  workbenchRecordDiscoveryCandidatesInput:
    workbenchDiscoveryCandidatesInputSchema,
  workbenchListCandidatesInput: workbenchListCodexSecurityCandidatesInputSchema,
} = artifactSchemaDocuments["tools/discovery-candidates"].$defs;
export type DiscoveryCandidatesInput = Pick<
  z.infer<typeof workbenchDiscoveryCandidatesInputSchema>,
  "candidates"
>;

/**
 * Normalize in memory and replace the bound canonical candidate ledger.
 * The MCP registry validates the request before invoking this writer.
 */
export async function recordCodexSecurityDiscoveryCandidates(
  input: DiscoveryCandidatesInput,
  context: ArtifactContext,
) {
  const { candidates } = input;
  const inventoryComponents = [...discoveryComponents, "in_scope_files.txt"];
  const inventory = await artifactSourcePath(
    context,
    inventoryComponents,
    "discovery review inventory",
  );
  const destination = await artifactDestination(
    context,
    [...discoveryComponents, "candidate_ledger.jsonl"],
    discoveryLabel,
  );
  const workerData: CandidateNormalizationInput = {
    repoRoot: context.repoRoot,
    scopePath: inventory,
    diffTarget:
      context.mode === "diff" ? candidateDiffTarget(context) : undefined,
    candidates,
  };
  // Inventory traversal and source reads must not block other MCP requests.
  const rows = await new Promise<
    Awaited<ReturnType<typeof normalizeCandidateBatch>>
  >((resolve, reject) => {
    const worker = new Worker(
      createRequire(import.meta.url).resolve("./helpers.mjs"),
      { workerData },
    );
    worker.once("message", resolve);
    worker.once("error", reject);
    worker.once("exit", (code) =>
      reject(new Error(`Candidate normalizer exited with code ${code}.`)),
    );
  });
  await replaceArtifactText(
    destination,
    rows.map((row) => `${stableJson(row)}\n`).join(""),
  );
  return { operation: "replace" as const, candidatesRecorded: rows.length };
}

function candidateDiffTarget(context: ArtifactContext): CandidateDiffTarget {
  const { kind, baseRevision, headRevision } =
    asRecord(context.targetContract?.diffTarget) ?? {};
  if (
    (kind !== "working_tree" && kind !== "commit" && kind !== "range") ||
    typeof baseRevision !== "string" ||
    !baseRevision ||
    typeof headRevision !== "string" ||
    !headRevision
  ) {
    throw new Error(
      "discovery candidates: the diff scan has no authoritative change set.",
    );
  }
  return { kind, baseRevision, headRevision };
}

/** Read the actual compact ledger, including records added by later shared phases. */
export async function listCodexSecurityCandidates(
  input: ArtifactPage,
  context: ArtifactContext,
) {
  // The MCP registry validates paging before invoking this reader.
  const rows = await readArtifactJsonl(
    context,
    [...discoveryComponents, "candidate_ledger.jsonl"],
    discoveryLabel,
    compactDiscoveryCandidateSchema,
  );
  return paginateArtifactRows(rows, input, discoveryLabel);
}
