import { hash, randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { rm } from "node:fs/promises";
import { join, posix } from "node:path";
import { contractHelper } from "./bundled-plugin.js";
import type { JsonObject } from "./config.js";
import { draftObject, parseDraftObject, readScanFile } from "./contract.js";
import type { DependencySourceCounts } from "./dependency-tools.js";
import { IncompleteScanError, errorMessage } from "./errors.js";
import type { Finding } from "./models.js";
import type { ContractHelpers, ParsedFinding } from "./contract-helpers.js";
import { asRecord, canonicalJson, isArray } from "./record.js";
import { atOrAboveSeverity } from "./scan-settings.js";
import { matchScanFindingsInternal } from "./scan-comparison.js";
import { workbenchArgs } from "./workbench-arguments.js";

export type DraftFinding = ParsedFinding & Pick<Finding, "identity">;

function duplicateKey({
  ruleId,
  identity,
  locations,
  provenance,
}: ParsedFinding) {
  const original = provenance["lead"]
    ? asRecord(provenance["preservedIdentity"])
    : undefined;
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
    (original ?? identity)?.["instance"],
  ]);
}

// Give even a single site the same ID it would get alongside siblings. A
// positional suffix can transfer an earlier dismissal to the surviving site.
export function siteInstance(finding: ParsedFinding) {
  return "site-" + hash("sha256", duplicateKey(finding)).slice(0, 24);
}

function identifySite(reviews: DraftFinding[]): DraftFinding {
  const finding = reviews[0]!;
  const { identity, provenance } = finding;
  const site = {
    ...finding,
    identity: { ...finding.identity, instance: siteInstance(finding) },
    provenance: {
      ...provenance,
      preservedIdentity: provenance["preservedIdentity"] ?? identity,
      originalSeverity: provenance["originalSeverity"] ?? finding.severity,
    },
  };
  if (reviews.length > 1) corroborate(site, reviews.slice(1));
  return site;
}

function assessment(finding: ParsedFinding) {
  const { provenance, severity, locations, codeEvidence, summary } = finding;
  const lead = asRecord(provenance["lead"]);
  if (lead)
    return {
      ...lead,
      severity: provenance["originalSeverity"] ?? severity,
      locations,
      codeEvidence,
      summary,
      ...(Array.isArray(lead["chain"]) && {
        affectedControl: {
          ruleId: finding.ruleId,
          identity: { ...finding.identity, instance: siteInstance(finding) },
        },
        attackPath: finding.attackPath,
        validation: finding.validation,
        remediation: finding.remediation,
        remediationTests: finding.remediationTests,
      }),
    };
}

// Both exact and semantic matches retain each reviewer’s application rating.
// Until validation revises it, CI uses the highest supported application severity.
function corroborate(kept: ParsedFinding, reviews: DraftFinding[]) {
  const { provenance } = kept;
  const existing = provenance["corroboratingLeads"];
  const evidence: unknown[] = isArray(existing) ? [...existing] : [];
  const seen = new Set(evidence.map(canonicalJson));
  const primary = assessment(kept);
  if (primary) seen.add(canonicalJson(primary));
  const prior = evidence.length;
  for (const row of reviews) {
    const value = assessment(row);
    if (!value) continue;
    const key = canonicalJson(value);
    if (seen.has(key)) continue;
    seen.add(key);
    evidence.push(value);
    provenance["originalSeverity"] ??= kept.severity;
    if (
      row.severity.level !== kept.severity.level &&
      atOrAboveSeverity(kept.severity.level)(row)
    )
      kept.severity = row.severity;
  }
  if (prior === evidence.length) return false;
  provenance["corroboratingLeads"] = evidence;
  return true;
}

type CompareLeads = (prompt: string, schema: object) => Promise<string>;

async function matchLeads(
  standard: ParsedFinding[],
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
  const files = (row: ParsedFinding) => pathsByFinding.get(row)!;
  const shared = new Set(standard.flatMap(files)).intersection(
    new Set(leads.flatMap(files)),
  );
  const matches = new Map<ParsedFinding, ParsedFinding[]>();
  if (!shared.size) return matches;

  const byId = new Map<string, ParsedFinding>();
  const overlapping = (rows: ParsedFinding[], side: string) =>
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
  mode?: "standalone" | "checkpoint";
  customValidation?: boolean;
  forChainReview?: boolean;
  leadReview?: {
    status: "completed" | "incomplete" | "skipped";
    reason?: string;
    dependencies?: DependencySourceCounts;
  };
  warn?(message: string): void;
  workbench(args: string[], input?: string): Promise<JsonObject>;
  signal?: AbortSignal;
}

export async function summarizePriorFindings(findings: ParsedFinding[]) {
  const { chainReferences } = await contractHelper();
  return findings.map((finding) => {
    const { title, summary, locations } = finding;
    const chains = chainReferences(finding);
    return {
      title,
      summary,
      counterEvidence: finding.validation?.counterEvidence,
      locations: locations.map(({ path, startLine }) => ({ path, startLine })),
      ...(chains.length && { chains }),
    };
  });
}

type Draft = Parameters<ContractHelpers["parseCanonicalScanDraft"]>[0];

// The semantic parser validates these rows but omits host IDs in its output.
// Retain the original objects, including older findings without an identity.
function validateDraft(
  helper: ContractHelpers,
  scanId: string,
  draft: Draft,
): asserts draft is Draft & {
  manifest: { scan: Record<string, unknown> };
  findings: { findings: ParsedFinding[] };
  reviewState: { surfaces: unknown[] };
} {
  helper.parseCanonicalScanDraft({ scanId, ...draft });
}

async function readDraft(
  { scanDir, signal, mode }: LeadDraft,
  helper: ContractHelpers,
): Promise<
  { draft: Draft; expectedDraftDigest: string; initial?: boolean } | undefined
> {
  const digest = helper.createDraftDigest();
  if (mode && !existsSync(join(scanDir, "scan-manifest.json"))) {
    // Standard can publish its first draft while the reviewer is submitting.
    for (const name of ["scan-manifest.json", "findings.json", "coverage.json"])
      digest.update(name, undefined);
    return {
      initial: true,
      expectedDraftDigest: digest.finish(),
      draft: {
        manifest: { scan: { complete: mode === "standalone" } },
        findings: { findings: [] },
        reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
      },
    };
  }
  // write-scan-draft checks these original bytes under the completion lock.
  async function read(name: string) {
    const bytes = await readScanFile(scanDir, name, name, signal);
    digest.update(name, bytes);
    return parseDraftObject(bytes, name);
  }
  const manifest = await read("scan-manifest.json");
  const scan = draftObject(manifest["scan"], "manifest.scan");
  const { artifacts } = scan;
  const sealed = Array.isArray(artifacts)
    ? artifacts.length > 0
    : artifacts != null;
  if (
    (scan["complete"] === false && !mode) ||
    (scan["status"] && scan["status"] !== "completed") ||
    sealed
  )
    return;
  const findings = await read("findings.json");
  const reviewState =
    scan["reviewState"] == null
      ? await read("coverage.json")
      : draftObject(scan["reviewState"], "manifest.scan.reviewState");
  if (scan["reviewState"]) digest.update("coverage.json", undefined);
  const expectedDraftDigest = digest.finish();
  return { draft: { manifest, findings, reviewState }, expectedDraftDigest };
}

// Read the interrupted batch before Standard can replace the active draft.
// Earlier reviews and exact matches have no pending comparison.
export async function pendingLeadFindings(options: LeadDraft) {
  const helper = await contractHelper();
  const saved = await readDraft({ ...options, mode: "checkpoint" }, helper);
  if (!saved || saved.initial) return [];
  const { draft } = saved;
  validateDraft(helper, options.scanId, draft);
  const extensions = asRecord(draft.manifest.scan["extensions"]);
  const review = asRecord(extensions?.["leadReview"]);
  const pending = review?.["pendingComparison"];
  if (review?.["status"] !== "incomplete" || !isArray(pending)) return [];
  const sites = new Set(pending);
  return draft.findings.findings.filter(
    (row): row is DraftFinding =>
      !!row.provenance["lead"] &&
      !!row.identity?.instance &&
      sites.has(row.identity.instance) &&
      row.identity.instance === siteInstance(row),
  );
}

async function writeDraft(
  options: LeadDraft,
  {
    draft,
    expectedDraftDigest,
    initial,
  }: NonNullable<Awaited<ReturnType<typeof readDraft>>>,
) {
  const { scanDir, scanId, signal, workbench } = options;
  const artifactPath = `drafts/${randomUUID()}.json`;
  const draftPath = join(scanDir, artifactPath);
  await workbench(
    workbenchArgs("save-artifact", { artifactRoot: scanDir, artifactPath }),
    JSON.stringify({
      ...draft,
      requireMatchingCheckpoint: !initial,
    }),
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
    return result["status"] === "draft_written";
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
  const { scanId, signal, workbench, warn, customValidation, leadReview } =
    options;
  const helper = await contractHelper();
  const savedDraft = await readDraft(options, helper);
  if (!savedDraft) {
    warn?.(
      "Could not append lead findings to an incomplete or sealed Standard report.",
    );
    return false;
  }
  const { draft } = savedDraft;
  validateDraft(helper, scanId, draft);
  const { scan } = draft.manifest;
  if (options.mode === "standalone") scan["complete"] = true;
  let standard = draft.findings.findings;
  let standardInScope = standard;
  if (leads.length || (options.forChainReview && standard.length)) {
    // Use the registered scope for comparison. The draft can have stale exclusions.
    // Preserve the full Standard draft for custom validation and final filtering.
    const locations = [...standard, ...leads].map((row) => row.locations);
    const { included } = await workbench(
      workbenchArgs("check-finding-scope", { scanId }),
      JSON.stringify(locations),
    );
    if (!Array.isArray(included) || included.length !== locations.length)
      throw new Error("Missing finding scope decisions.");
    standardInScope = standard.filter((_, i) => included[i]);
    const scoped = leads.filter((_, i) => included[standard.length + i]);
    if (options.mode === "checkpoint" && scoped.length !== leads.length)
      throw new IncompleteScanError(
        "Cannot checkpoint out-of-scope lead findings.",
      );
    leads = scoped;
  }

  // Never compare a batch with its own checkpoint. Match the entire
  // snapshot so a subsequent Standard revision remains authoritative.
  const groups = Map.groupBy(leads, duplicateKey);
  const provisional = new Map<string, ParsedFinding>();
  if (options.mode !== "checkpoint" && groups.size) {
    for (const row of standardInScope) {
      if (!row.provenance["lead"]) continue;
      const key = duplicateKey(row);
      const batch = groups.get(key);
      if (batch && canonicalJson(identifySite(batch)) === canonicalJson(row))
        provisional.set(key, row);
    }
    const keep = (row: ParsedFinding) =>
      provisional.get(duplicateKey(row)) !== row;
    standard = standard.filter(keep);
    standardInScope = standardInScope.filter(keep);
  }
  const originals = new Map(
    standardInScope.map((row) => [duplicateKey(row), row]),
  );
  const candidates = [...groups].flatMap(([key, rows]) =>
    originals.has(key) ? [] : [rows[0]!],
  );
  let citationTargets = new Map<ParsedFinding, ParsedFinding[]>();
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
      const reason = "Could not check for duplicate lead findings";
      warn?.(`${reason}: ${errorMessage(error)}`);
      if (leadReview && leadReview.status !== "incomplete") {
        leadReview.status = "incomplete";
        leadReview.reason = reason + ".";
      }
    }
  }

  const additions = [];
  const reviewsByFinding = new Map<ParsedFinding, DraftFinding[]>();
  for (const [key, reviews] of groups) {
    const first = reviews[0]!;
    const exact = originals.get(key);
    const targets = exact ? [exact] : citationTargets.get(first);
    if (!targets) {
      additions.push(identifySite(reviews));
      continue;
    }
    const accepted = provisional.get(key);
    if (accepted) {
      const provenance = targets[0]!.provenance;
      const prior = provenance["previousFindings"];
      if (isArray(prior)) prior.push(accepted);
      else provenance["previousFindings"] = [accepted];
    }
    for (const target of targets) {
      const assessments = reviewsByFinding.get(target) ?? [];
      for (const row of reviews) assessments.push(row);
      reviewsByFinding.set(target, assessments);
    }
  }
  let changed = false;
  for (const [finding, reviews] of reviewsByFinding)
    if (corroborate(finding, reviews)) changed = true;
  if (!additions.length && !changed && !leadReview) return false;

  draft.findings.findings = [...standard, ...additions];
  if (leadReview)
    scan["extensions"] = {
      ...asRecord(scan["extensions"]),
      leadReview:
        options.forChainReview && leadReview.status === "completed"
          ? {
              ...leadReview,
              status: "incomplete",
              reason: "Chain review has not finished.",
            }
          : leadReview,
    };
  if (options.mode !== "checkpoint" && customValidation && additions.length) {
    const surfaces = additions.map(assignValidationSurface);
    draft.reviewState = {
      ...draft.reviewState,
      surfaces: [...draft.reviewState.surfaces, ...surfaces],
    };
  }
  helper.parseCanonicalScanDraft({ scanId, ...draft });
  if (!(await writeDraft(options, savedDraft))) return false;
  return [...standardInScope, ...additions];
}
