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

function duplicateKeys({ ruleId, identity, title, locations }: DraftFinding) {
  const ranges = locations.map(({ path, startLine, endLine }) => [
    posix.normalize(path),
    startLine,
    endLine ?? startLine,
  ]);
  const site = [ruleId, ranges.sort(), identity?.instance];
  const keys = [JSON.stringify([site, "title", title])];
  if (identity) keys.push(JSON.stringify([site, "anchor", identity.anchor]));
  return keys;
}

function groupLeads(standard: DraftFinding[], leads: DraftFinding[]) {
  const seen = new Map<string, DraftFinding>();
  for (const row of standard)
    for (const key of duplicateKeys(row)) seen.set(key, row);
  const candidates: DraftFinding[] = [];
  const citations = [];
  for (const row of leads) {
    const identifiers = duplicateKeys(row);
    const prior = identifiers.map((key) => seen.get(key)).find(Boolean);
    if (!prior) {
      candidates.push(row);
      for (const key of identifiers) seen.set(key, row);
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

export async function prepareLeadAppend({
  scanDir,
  scanId,
  customValidation,
  warn,
  workbench,
  signal,
}: {
  scanDir: string;
  scanId: string;
  customValidation?: boolean;
  warn?(message: string): void;
  workbench(args: string[], input?: string): Promise<JsonObject>;
  signal?: AbortSignal;
}) {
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
  const helper = await contractHelper();
  const draft: DraftFinding[] = helper.parseCanonicalScanDraft({
    scanId,
    manifest,
    findings,
    reviewState,
  }).findings;

  return {
    async append(leads: DraftFinding[], compare?: CompareLeads) {
      let original = draft;
      if (scan.mode !== "repository" || scan.scope?.excludePaths?.length) {
        // Compare only in-scope findings. Keep the full Standard draft for
        // custom validation and let the workbench apply its final filter.
        const locations = [...draft, ...leads].map((row) => row.locations);
        const { included } = await workbench(
          workbenchArgs("check-finding-scope", { scanId }),
          JSON.stringify(locations),
        );
        if (!Array.isArray(included) || included.length !== locations.length)
          throw new Error("Missing finding scope decisions.");
        const keep = (_: unknown, i: number) => included[i];
        original = draft.filter(keep);
        leads = leads.filter((_, i) => included[draft.length + i]);
      }
      const { candidates, citations } = groupLeads(original, leads);
      let citationTargets = new Map<DraftFinding, DraftFinding[]>();
      if (compare && candidates.length) {
        try {
          citationTargets = await matchLeads(
            original,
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
      const fresh = candidates.filter((row) => !citationTargets.has(row));
      const additions: DraftFinding[] = helper
        .buildFindings([...draft, ...fresh], { independentWorkers: true })
        .slice(draft.length);
      fresh.forEach((row, i) => citationTargets.set(row, [additions[i]!]));
      const saved: Record<string, unknown[]> =
        scan.extensions?.corroboratingLeads ?? {};
      let corroboratingLeads: typeof saved | undefined;
      for (const { finding, lead } of citations) {
        for (const kept of citationTargets.get(finding) ?? [finding]) {
          if (
            !kept.identity ||
            isDeepStrictEqual(lead, kept.provenance?.["lead"])
          )
            continue;
          const { findingId } = deriveFindingIdentity(
            scanId,
            scan.target.targetId,
            kept.ruleId,
            kept.identity,
          );
          const previous = (corroboratingLeads ?? saved)[findingId] ?? [];
          if (previous.some((value) => isDeepStrictEqual(value, lead)))
            continue;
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
      return true;
    },
  };
}
