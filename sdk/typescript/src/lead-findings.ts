import { createHash, randomUUID } from "node:crypto";
import { rm } from "node:fs/promises";
import { join, posix } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { contractHelper } from "./bundled-plugin.js";
import type { JsonObject } from "./config.js";
import { deriveFindingIdentity, readScanFile } from "./contract.js";
import { IncompleteScanError, errorMessage } from "./errors.js";
import type { Finding } from "./models.js";
import { matchScanFindingsInternal } from "./scan-comparison.js";
import { workbenchArgs } from "./workbench-arguments.js";

export type DraftFinding = Partial<Finding> &
  Pick<Finding, "ruleId" | "title" | "locations">;

function duplicateKey({ ruleId, identity, locations }: DraftFinding) {
  const ranges = locations.map(({ path, startLine, endLine }) => [
    posix.normalize(path),
    startLine,
    endLine ?? startLine,
  ]);
  // The same title and location can describe different controls.
  return JSON.stringify([
    ruleId,
    ranges.sort(),
    identity?.anchor,
    identity?.instance,
  ]);
}

function groupExactMatches(standard: DraftFinding[], leads: DraftFinding[]) {
  const seen = new Map(standard.map((row) => [duplicateKey(row), row]));
  const candidates: DraftFinding[] = [];
  const citations = [];
  for (const row of leads) {
    const key = duplicateKey(row);
    const prior = seen.get(key);
    if (!prior) {
      candidates.push(row);
      seen.set(key, row);
    }
    const lead = row.provenance?.["lead"];
    if (lead) citations.push({ finding: prior ?? row, lead });
  }
  return { candidates, citations };
}

type CompareLeads = (prompt: string, schema: object) => Promise<string>;

async function matchLeads(
  standard: DraftFinding[],
  leads: DraftFinding[],
  compare: CompareLeads,
  signal?: AbortSignal,
) {
  const pathsByFinding = new Map(
    [...standard, ...leads].map((row) => [
      row,
      row.locations.map(({ path }) => posix.normalize(path)),
    ]),
  );
  const files = (row: DraftFinding) => pathsByFinding.get(row)!;
  const shared = new Set(standard.flatMap(files)).intersection(
    new Set(leads.flatMap(files)),
  );
  const matches = new Map<DraftFinding, DraftFinding[]>();
  if (!shared.size) return matches;

  const byId = new Map<string, DraftFinding>();
  const overlapping = (rows: DraftFinding[], side: string) =>
    rows.flatMap((row, index) => {
      if (!files(row).some((file) => shared.has(file))) return [];
      const occurrenceId = `${side}-${index}`;
      byId.set(occurrenceId, row);
      return [{ ...row, occurrenceId }];
    });
  const result = await matchScanFindingsInternal(
    {
      before: overlapping(standard, "standard"),
      after: overlapping(leads, "lead"),
    },
    { signal },
    { surface: "sdk", compareCatalogue: compare },
  );
  for (const match of result.matches) {
    const originals = match.beforeOccurrenceIds.map((id) => byId.get(id)!);
    for (const id of match.afterOccurrenceIds) {
      const lead = byId.get(id)!;
      const paths = new Set(files(lead));
      const kept = originals.filter((row) =>
        files(row).some((path) => paths.has(path)),
      );
      if (kept.length) matches.set(lead, kept);
    }
  }
  return matches;
}

export interface LeadDraft {
  scanDir: string;
  scanId: string;
  customValidation?: boolean;
  warn?(message: string): void;
  workbench(args: string[], input?: string): Promise<JsonObject>;
  signal?: AbortSignal;
}

async function readDraft({ scanDir, signal }: LeadDraft) {
  // write-scan-draft checks these original bytes under the completion lock.
  const digest = createHash("sha256");
  async function read(name: string) {
    const bytes = await readScanFile(scanDir, name, name, signal);
    digest.update(`${name}\0present\0`).update(bytes).update("\0");
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  }
  const manifest = await read("scan-manifest.json");
  const { scan } = manifest;
  const sealed =
    scan.artifacts != null &&
    (!Array.isArray(scan.artifacts) || scan.artifacts.length > 0);
  if (
    scan.complete === false ||
    (scan.status && scan.status !== "completed") ||
    sealed
  )
    return;
  const findings = await read("findings.json");
  const reviewState = scan.reviewState ?? (await read("coverage.json"));
  if (scan.reviewState) digest.update("coverage.json\0missing\0");
  const expectedDraftDigest = digest.digest("hex");
  return { draft: { manifest, findings, reviewState }, expectedDraftDigest };
}

async function writeDraft(
  options: LeadDraft,
  expectedDraftDigest: string,
  draft: JsonObject,
) {
  const { scanDir, scanId, signal, workbench } = options;
  const artifactPath = `drafts/${randomUUID()}.json`;
  const draftPath = join(scanDir, artifactPath);
  await workbench(
    workbenchArgs("save-artifact", { artifactRoot: scanDir, artifactPath }),
    JSON.stringify({ ...draft, requireMatchingCheckpoint: true }),
  );
  try {
    signal?.throwIfAborted();
    const result = await workbench(
      workbenchArgs("write-scan-draft", {
        scanId,
        draftPath,
        expectedDraftDigest,
      }),
    );
    if (result["status"] === "checkpoint_conflict") {
      // Custom validation rewrites the draft before normal recovery can run.
      const conflict = "The Standard draft and its saved checkpoint disagree.";
      if (options.customValidation)
        throw new IncompleteScanError(
          `${conflict} Cannot validate a stale draft.`,
        );
      options.warn?.(
        `${conflict} Skipped lead findings to recover Standard's work.`,
      );
      return false;
    }
    return true;
  } finally {
    await rm(draftPath, { force: true }).catch(() => {});
  }
}

function assignValidationSurface(finding: DraftFinding) {
  const id = `lead-${randomUUID()}`;
  finding.extensions = {
    ...finding.extensions,
    customValidationSurfaceIds: [id],
  };
  return {
    id,
    label: finding.title,
    disposition: "reported",
    receiptRefs: [],
  };
}

export async function appendLeadFindings(
  options: LeadDraft,
  leads: DraftFinding[],
  compare?: CompareLeads,
) {
  const { scanId, signal, workbench, warn, customValidation } = options;
  const savedDraft = await readDraft(options);
  if (!savedDraft) {
    warn?.(
      "Could not append lead findings to an incomplete or sealed Standard report.",
    );
    return false;
  }
  const { draft, expectedDraftDigest } = savedDraft;
  const { scan } = draft.manifest;
  const helper = await contractHelper();
  const standard: DraftFinding[] = helper.parseCanonicalScanDraft({
    scanId,
    ...draft,
  }).findings;

  let standardInScope = standard;
  if (scan.mode !== "repository" || scan.scope?.excludePaths?.length) {
    // Compare only in-scope findings. Keep the full Standard draft for
    // custom validation and let the workbench apply its final filter.
    const locations = [...standard, ...leads].map((row) => row.locations);
    const { included } = await workbench(
      workbenchArgs("check-finding-scope", { scanId }),
      JSON.stringify(locations),
    );
    if (!Array.isArray(included) || included.length !== locations.length)
      throw new Error("Missing finding scope decisions.");
    standardInScope = standard.filter((_, i) => included[i]);
    leads = leads.filter((_, i) => included[standard.length + i]);
  }

  const { candidates, citations } = groupExactMatches(standardInScope, leads);
  let citationTargets = new Map<DraftFinding, DraftFinding[]>();
  if (compare && candidates.length) {
    try {
      citationTargets = await matchLeads(
        standardInScope,
        candidates,
        compare,
        signal,
      );
    } catch (error) {
      signal?.throwIfAborted();
      warn?.(
        `Could not check for duplicate lead findings: ${errorMessage(error)}`,
      );
    }
  }

  // Independent teams may choose the same anchor at different sites.
  // Use the workbench's sibling IDs, leaving the original draft intact.
  const unmatched = candidates.filter((row) => !citationTargets.has(row));
  const additions: DraftFinding[] = helper
    .buildFindings([...standard, ...unmatched], { independentWorkers: true })
    .slice(standard.length);
  unmatched.forEach((row, i) => citationTargets.set(row, [additions[i]!]));

  const savedCitations: Record<string, unknown[]> =
    scan.extensions?.corroboratingLeads ?? {};
  let corroboratingLeads: typeof savedCitations | undefined;
  for (const { finding, lead } of citations) {
    for (const kept of citationTargets.get(finding) ?? [finding]) {
      if (!kept.identity || isDeepStrictEqual(lead, kept.provenance?.["lead"]))
        continue;
      const { findingId } = deriveFindingIdentity(
        scanId,
        scan.target.targetId,
        kept.ruleId,
        kept.identity,
      );
      const previous = (corroboratingLeads ?? savedCitations)[findingId] ?? [];
      if (previous.some((value) => isDeepStrictEqual(value, lead))) continue;
      corroboratingLeads ??= { ...savedCitations };
      corroboratingLeads[findingId] = [...previous, lead];
    }
  }
  if (!additions.length && !corroboratingLeads) return false;

  // Keep the original documents and host IDs, which the semantic parser omits.
  draft.findings.findings = [...draft.findings.findings, ...additions];
  if (corroboratingLeads)
    scan.extensions = { ...scan.extensions, corroboratingLeads };
  if (customValidation && additions.length) {
    const surfaces = additions.map(assignValidationSurface);
    draft.reviewState = {
      ...draft.reviewState,
      surfaces: [...draft.reviewState.surfaces, ...surfaces],
    };
  }
  helper.parseCanonicalScanDraft({ scanId, ...draft });
  return writeDraft(options, expectedDraftDigest, draft);
}
