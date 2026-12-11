import { createHash, randomUUID } from "node:crypto";
import { rm } from "node:fs/promises";
import { join, posix } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { contractHelper } from "./bundled-plugin.js";
import type { JsonObject } from "./config.js";
import { deriveFindingIdentity, readScanFile } from "./contract.js";
import { errorMessage } from "./errors.js";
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

function groupLeads(standard: DraftFinding[], leads: DraftFinding[]) {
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

export type CompareLeads = (prompt: string, schema: object) => Promise<string>;

async function matchLeads(
  standard: DraftFinding[],
  leads: DraftFinding[],
  compare: CompareLeads,
  signal?: AbortSignal,
) {
  const files = (row: DraftFinding) =>
    row.locations.map(({ path }) => posix.normalize(path));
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
  if (
    scan.complete === false ||
    (scan.status && scan.status !== "completed") ||
    (scan.artifacts != null &&
      !(Array.isArray(scan.artifacts) && !scan.artifacts.length))
  )
    return;
  const findings = await read("findings.json");
  const reviewState = scan.reviewState ?? (await read("coverage.json"));
  if (scan.reviewState) digest.update("coverage.json\0missing\0");
  const expectedDraftDigest = digest.digest("hex");
  return { manifest, findings, reviewState, expectedDraftDigest };
}

async function writeDraft(
  { scanDir, scanId, signal, workbench }: LeadDraft,
  expectedDraftDigest: string,
  merged: JsonObject,
) {
  const artifactPath = `drafts/${randomUUID()}.json`;
  const draftPath = join(scanDir, artifactPath);
  await workbench(
    workbenchArgs("save-artifact", { artifactRoot: scanDir, artifactPath }),
    JSON.stringify(merged),
  );
  try {
    signal?.throwIfAborted();
    await workbench(
      workbenchArgs("write-scan-draft", {
        scanId,
        draftPath,
        expectedDraftDigest,
      }),
    );
  } finally {
    await rm(draftPath, { force: true }).catch(() => {});
  }
}

export async function appendLeadFindings(
  options: LeadDraft,
  leads: DraftFinding[],
  compare?: CompareLeads,
) {
  const { scanId, signal, workbench, warn, customValidation } = options;
  const draft = await readDraft(options);
  if (!draft) {
    warn?.(
      "Could not append lead findings to an incomplete or sealed Standard report.",
    );
    return false;
  }
  const { manifest, findings, reviewState, expectedDraftDigest } = draft;
  const { scan } = manifest;
  const helper = await contractHelper();
  const standard: DraftFinding[] = helper.parseCanonicalScanDraft({
    scanId,
    manifest,
    findings,
    reviewState,
  }).findings;

  let inScope = standard;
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
    inScope = standard.filter((_, i) => included[i]);
    leads = leads.filter((_, i) => included[standard.length + i]);
  }
  const { candidates, citations } = groupLeads(inScope, leads);
  let citationTargets = new Map<DraftFinding, DraftFinding[]>();
  if (compare && candidates.length) {
    try {
      citationTargets = await matchLeads(inScope, candidates, compare, signal);
    } catch (error) {
      signal?.throwIfAborted();
      warn?.(
        `Could not check for duplicate lead findings: ${errorMessage(error)}`,
      );
    }
  }
  // Independent teams may choose the same anchor at different sites.
  // Use the workbench's sibling IDs, leaving the original draft intact.
  const fresh = candidates.filter((row) => !citationTargets.has(row));
  const additions: DraftFinding[] = helper
    .buildFindings([...standard, ...fresh], { independentWorkers: true })
    .slice(standard.length);
  fresh.forEach((row, i) => citationTargets.set(row, [additions[i]!]));
  const saved: Record<string, unknown[]> =
    scan.extensions?.corroboratingLeads ?? {};
  let corroboratingLeads: typeof saved | undefined;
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
      const previous = (corroboratingLeads ?? saved)[findingId] ?? [];
      if (previous.some((value) => isDeepStrictEqual(value, lead))) continue;
      corroboratingLeads ??= { ...saved };
      corroboratingLeads[findingId] = [...previous, lead];
    }
  }
  if (!additions.length && !corroboratingLeads) return false;
  // Keep the original documents and host IDs, which the semantic parser omits.
  const merged = {
    manifest: { ...manifest, scan: { ...scan } },
    findings: {
      ...findings,
      findings: [...findings.findings, ...additions],
    },
    reviewState,
  };
  if (corroboratingLeads)
    merged.manifest.scan.extensions = {
      ...scan.extensions,
      corroboratingLeads,
    };
  if (customValidation && additions.length) {
    const surfaces = additions.map((finding) => {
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
    });
    merged.reviewState = {
      ...reviewState,
      surfaces: [...reviewState.surfaces, ...surfaces],
    };
  }
  helper.parseCanonicalScanDraft({ scanId, ...merged });
  await writeDraft(options, expectedDraftDigest, merged);
  return true;
}
