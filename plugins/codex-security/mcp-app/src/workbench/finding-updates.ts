import { storedCompletionWarnings } from "./scan-summary";
import { expectedCoverageMode } from "./scan-contract";
import { hash } from "node:crypto";
import { join, relative, sep } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import {
  buildFindings,
  findingCandidateId,
  scanDraftInputSchema,
} from "../artifact-scan-draft";
import { contractJson, parseContractJson } from "../contract-json";
import { deriveFindingIdentity, safeRelativePath } from "../contract-values";
import { restorePublicationIdentity } from "../deep-scan/artifact-validation";
import {
  changedFieldsSchema,
  findingPreviewSchema,
  type findingUpdateSchema,
} from "../finding-update-schema";
import { hasFindingLocations } from "../finding-scope";
import { compareCodePoints } from "../helpers/json";
import { truncateUtf8 } from "../helpers/source-preview";
import type { Finding, ScanManifest } from "../models";
import { asRecord, isRecord } from "../record";
import type { PreparedScanFinalization } from "../scan-finalization";
import { loadSealedContract } from "../sealed-contract";
import {
  completionScan,
  readCompletionFile,
  registeredFindings,
  verifyManifestBinding,
  type CompletionScan,
} from "./completion-binding";
import { scanFindingLimit } from "./finding-page";
import { locationLimit } from "./finding-result";
import { latestResult } from "./reducer-selection";
import { parseRecipe } from "./scan-metadata";
import { resolveScanId } from "./scan-thread";
import { iterateRows } from "./sqlite-rows";
import { transaction } from "./transaction";

const finalWarning =
  "Could not save final finding updates. The feed will replay the indexed result.";

function supportsFeed(scan: CompletionScan, checkpoint = false) {
  if (
    !["standard", "diff", "deep"].includes(String(scan.mode)) ||
    scan.launch_kind === "import"
  )
    return false;
  if (scan.recipe_json === null || scan.launch_kind === "mock") return true;
  const recipe = parseRecipe(String(scan.recipe_json));
  if (checkpoint && recipe.validationMode === "custom") return false;
  // A range registered before the origin marker could also be hosted.
  if (
    scan.diff_target_kind === "range" &&
    !Object.hasOwn(recipe, "_codexSecurityHostedScanId")
  )
    return false;
  return recipe._codexSecurityHostedScanId == null;
}

type Preview = z.infer<typeof findingPreviewSchema>;
type Update = z.infer<typeof findingUpdateSchema>;

// Older occurrence indexes contain just the fields used by the preview.
const indexedPreview = z.object({
  title: z.string(),
  summary: z.string(),
  severity: z.object({ level: z.string() }),
  validation: z.object({ summary: z.string().nullish() }).nullish(),
  locations: z.array(z.object({ path: z.string(), startLine: z.int() })),
});

function preview(finding: z.infer<typeof indexedPreview>): Preview {
  return {
    title: truncateUtf8(finding.title, 512),
    summary: truncateUtf8(finding.summary, 2000),
    severity: finding.severity.level,
    validation: truncateUtf8(finding.validation?.summary ?? "", 3000),
    locations: finding.locations
      .slice(0, locationLimit)
      .map(({ path, startLine }) => ({
        file: truncateUtf8(path, 2048),
        line: startLine,
      })),
  };
}

type Entry = {
  cursor: number;
  finding_id: string;
  candidate_id: string | null;
  kind: Update["kind"];
  preview_json: string;
  fields_json: string;
  changed_json: string | null;
};

function fieldHashes(finding: Finding) {
  const fields = Object.create(null) as Record<string, string>;
  for (let [name, value] of Object.entries(finding)) {
    if (["findingId", "occurrenceId", "fingerprints"].includes(name)) continue;
    // Appending an old revision does not change the current assessment.
    if (name === "provenance" && isRecord(value)) {
      const { previousFindings, ...current } = value;
      value = current;
    }
    // Keep hashes compatible with the original journal's sorted, spaced JSON.
    fields[name] = hash("sha256", contractJson(value, "spaced"));
  }
  return fields;
}

function* changes(
  db: DatabaseSync,
  scanId: string,
  findings: Iterable<Finding>,
  stage: "checkpoint" | "retained" | "final",
  withdraw: (old: Entry) => boolean = () => true,
): Generator<Entry> {
  // SQLite selects the row containing MAX(cursor), unique within the scan.
  const rows = db
    .prepare(
      `SELECT finding_id,candidate_id,kind,preview_json,fields_json,MAX(cursor) AS cursor
     FROM scan_finding_updates WHERE scan_id=? GROUP BY finding_id ORDER BY finding_id`,
    )
    .all(scanId) as Entry[];
  const previous = new Map(rows.map((row) => [row.finding_id, row]));
  let cursor = rows.reduce((last, row) => Math.max(last, row.cursor), 0);
  for (const finding of findings) {
    const id = finding.findingId;
    const old = previous.get(id);
    previous.delete(id);
    // Stopping can invalidate a withdrawal. Restore that reviewed ID without
    // publishing new, potentially unreviewed work or implying a final verdict.
    if (stage === "retained" && old?.kind !== "withdrawn") continue;
    const fields = fieldHashes(finding);
    const observed = old && old.kind !== "withdrawn";
    const prior: unknown = observed ? JSON.parse(old.fields_json) : {};
    if (!isRecord(prior))
      throw new Error("Invalid saved finding field hashes.");
    const changed = observed
      ? [...new Set([...Object.keys(prior), ...Object.keys(fields)])]
          .filter((key) => prior[key] !== fields[key])
          .sort(compareCodePoints)
      : [];
    const kind =
      stage === "final" && old?.kind !== "finalized"
        ? "finalized"
        : !observed
          ? "reviewed"
          : undefined;
    if (!kind && !changed.length) continue;
    const entry = {
      finding_id: id,
      candidate_id: findingCandidateId(finding) ?? null,
      preview_json: JSON.stringify(preview(finding)),
      fields_json: JSON.stringify(fields),
    };
    if (changed.length)
      yield {
        ...entry,
        kind: "updated",
        cursor: ++cursor,
        changed_json: JSON.stringify(changed),
      };
    if (kind) yield { ...entry, kind, cursor: ++cursor, changed_json: null };
  }
  if (stage === "retained") return;
  for (const row of previous.values()) {
    if (row.kind !== "withdrawn" && withdraw(row))
      yield { ...row, kind: "withdrawn", cursor: ++cursor, changed_json: null };
  }
}

// A failed optional append must not invalidate the checkpoint or roll back
// completion. Deep admissions and completion already hold a writer transaction.
function append(
  db: DatabaseSync,
  scanId: string,
  updates: () => Iterable<Entry> | undefined,
  warnings?: string[],
) {
  db.exec("SAVEPOINT finding_updates");
  try {
    const entries = updates();
    if (!entries) return;
    const insert = db.prepare(`INSERT INTO scan_finding_updates
      (scan_id,cursor,finding_id,candidate_id,kind,preview_json,fields_json,changed_json)
      VALUES (:scan_id,:cursor,:finding_id,:candidate_id,:kind,:preview_json,:fields_json,:changed_json)`);
    for (const entry of entries) insert.run({ scan_id: scanId, ...entry });
  } catch (error) {
    db.exec("ROLLBACK TO finding_updates");
    const message = error instanceof Error ? error.message : String(error);
    if (warnings) warnings.push(finalWarning + " " + message);
    else console.error("Could not record live finding updates:", message);
  } finally {
    db.exec("RELEASE finding_updates");
  }
}

const identity = scanDraftInputSchema.shape.findings.element
  .pick({ ruleId: true, identity: true })
  .required()
  .loose();
const reviewed = scanDraftInputSchema.shape.findings.element
  .pick({
    title: true,
    summary: true,
    severity: true,
    locations: true,
  })
  .loose();

type Draft = {
  findings: Record<string, unknown>[];
  scope?: unknown;
  reviewState?: unknown;
};

function checkpoint(
  db: DatabaseSync,
  scan: CompletionScan,
  draft: Draft,
  iteration = false,
) {
  if (
    !supportsFeed(scan, true) ||
    asRecord(draft.scope)?.validationMode === "custom_pending"
  )
    return;
  // A malformed batch must never turn earlier observations into withdrawals.
  for (const row of draft.findings) {
    const { severity, locations } = reviewed.parse(row);
    if (severity.score != null && !severity.scoringSystem)
      throw new Error("Missing severity scoring system.");
    for (const { path, startLine, endLine } of locations) {
      safeRelativePath(path, "finding location");
      if (endLine !== undefined && endLine < startLine)
        throw new Error("Invalid finding location.");
    }
  }
  if (!draft.findings.every(hasFindingLocations))
    throw new Error("Invalid finding locations.");
  const visible = registeredFindings(scan, draft.findings);
  const scanId = String(scan.id);
  const target = String(scan.target_id);
  function identify(row: Record<string, unknown>) {
    const { ruleId, identity: anchor } = identity.parse(row);
    return deriveFindingIdentity(scanId, target, ruleId, anchor);
  }
  const ids = new Set<string>();
  const findings = (iteration ? buildFindings(visible, "deep") : visible).map(
    (row) => {
      const derived = identify(row);
      if (ids.has(derived.findingId))
        throw new Error("Duplicate finding identity.");
      ids.add(derived.findingId);
      return { ...row, ...derived } as Finding;
    },
  );
  if (scan.mode === "deep") return changes(db, scanId, findings, "checkpoint");

  // Ordinary omissions are additive. Retire only explicitly rejected candidates
  // or revisions superseded by an in-scope finding, never independent sources.
  const rejected = new Set<string>(),
    superseded = new Set<string>();
  const surfaces = asRecord(draft.reviewState)?.surfaces;
  if (Array.isArray(surfaces))
    for (const row of surfaces) {
      if (!isRecord(row) || typeof row.candidateId !== "string") continue;
      if (
        row.disposition === "rejected" ||
        row.disposition === "not_applicable"
      )
        rejected.add(row.candidateId);
    }
  const revisions: Record<string, unknown>[] = [...visible];
  while (revisions.length) {
    const previous = asRecord(revisions.pop()!.provenance)?.previousFindings;
    if (!Array.isArray(previous)) continue;
    for (const row of previous.filter(isRecord)) {
      revisions.push(row);
      if (identity.safeParse(row).success)
        superseded.add(identify(row).findingId);
    }
  }
  return changes(
    db,
    scanId,
    findings,
    "checkpoint",
    (old) =>
      (old.candidate_id !== null && rejected.has(old.candidate_id)) ||
      superseded.has(old.finding_id),
  );
}

export function recordCheckpointUpdates(
  db: DatabaseSync,
  scan: CompletionScan,
  draft: Draft,
) {
  append(db, String(scan.id), () => checkpoint(db, scan, draft));
}

export function recordDeepIterationUpdates(
  db: DatabaseSync,
  scanId: string,
  root: string,
  result: string,
) {
  append(db, scanId, () => {
    const run = db
      .prepare("SELECT manifest_path FROM deep_scan_runs WHERE scan_id=?")
      .get(scanId);
    if (run?.manifest_path === join(root, "scan-manifest.json")) return;
    if (latestResult(db, scanId) !== result) return;
    const data = readCompletionFile(
      root,
      relative(root, result).split(sep).join("/"),
    );
    if (!data) return;
    const draft = parseContractJson(data);
    if (
      !isRecord(draft) ||
      draft.scanId !== scanId ||
      draft.complete === false ||
      !Array.isArray(draft.findings) ||
      !draft.findings.every(isRecord)
    )
      return;
    for (const row of draft.findings) restorePublicationIdentity(row);
    return checkpoint(
      db,
      completionScan(db, scanId),
      { ...draft, findings: draft.findings },
      true,
    );
  });
}

export function recordSealedFindingUpdates(
  db: DatabaseSync,
  scan: CompletionScan,
  prepared: PreparedScanFinalization,
  stage: "retained" | "final",
  warnings?: string[],
) {
  const scanId = String(scan.id);
  append(
    db,
    scanId,
    () => {
      if (
        supportsFeed(scan, stage === "retained") &&
        prepared.manifest.scan.scope.validationMode !== "custom_pending"
      )
        return changes(db, scanId, prepared.findings.findings, stage);
    },
    warnings,
  );
}

function update(
  row: Pick<
    Entry,
    "cursor" | "finding_id" | "kind" | "preview_json" | "changed_json"
  >,
) {
  const event: Update = {
    cursor: row.cursor,
    findingId: row.finding_id,
    kind: row.kind,
    ...findingPreviewSchema.parse(JSON.parse(row.preview_json)),
  };
  if (row.changed_json)
    event.changedFields = changedFieldsSchema.parse(
      JSON.parse(row.changed_json),
    );
  return event;
}

// Pre-journal scans lack a record of validation status. A pinned digest is
// sufficient, but an older unpinned result still needs its complete seal.
async function verifiedLegacyResult(scan: CompletionScan) {
  try {
    const dir = String(scan.scan_dir);
    const bytes = readCompletionFile(dir, "scan-manifest.json");
    if (!bytes) return false;
    const digest = "sha256:" + hash("sha256", bytes);
    const manifest = parseContractJson(bytes) as ScanManifest;
    if (manifest.scan.scope.validationMode === "custom_pending") return false;
    if (scan.seal_manifest_digest !== null)
      return (
        digest === scan.seal_manifest_digest && manifest.scan.id === scan.id
      );
    verifyManifestBinding(scan, manifest);
    const { contract } = await loadSealedContract(dir, {
      expectedScanId: String(scan.id),
      expectedManifestDigest: digest,
      profile: "findings-export",
    });
    return contract.mode === expectedCoverageMode(scan);
  } catch {
    return false;
  }
}

function indexedUpdates(
  db: DatabaseSync,
  scanId: string,
  after: number,
  limit: number,
) {
  return db
    .prepare(
      `SELECT id,finding_id,title,severity,summary,details_json
    FROM finding_occurrences WHERE scan_id=? ORDER BY id LIMIT ? OFFSET ?`,
    )
    .all(scanId, limit, after)
    .map((row, index) => {
      let finding: unknown = JSON.parse(String(row.details_json));
      if (isRecord(finding) && !Object.keys(finding).length) {
        // The oldest occurrence index stored the preview in separate columns.
        finding = {
          title: row.title,
          summary: row.summary,
          severity: { level: row.severity },
          locations: db
            .prepare(
              `SELECT relative_path AS path,start_line AS startLine FROM finding_locations
            WHERE occurrence_id=? ORDER BY sort_order LIMIT ?`,
            )
            .all(row.id, locationLimit),
        };
      }
      if (!indexedPreview.validate(finding))
        throw new Error("Invalid indexed finding preview.");
      return {
        cursor: after + index + 1,
        findingId: row.finding_id,
        kind: "finalized",
        ...preview(finding),
      };
    });
}

function* indexedFindings(
  db: DatabaseSync,
  scanId: string,
): Generator<Finding> {
  const indexed = db.prepare(
    "SELECT details_json FROM finding_occurrences WHERE scan_id=? ORDER BY id",
  );
  for (const row of iterateRows(indexed, [scanId]))
    yield JSON.parse(String(row.details_json)) as Finding;
}

const pageRequest = z.strictObject({
  scanId: z.string(),
  afterCursor: z.int().nonnegative().default(0),
  limit: z
    .int()
    .positive()
    .max(
      scanFindingLimit,
      `Finding updates limit cannot exceed ${scanFindingLimit}.`,
    )
    .default(scanFindingLimit),
});

export async function listFindingUpdates(db: DatabaseSync, request: unknown) {
  const { scanId, afterCursor: after, limit } = pageRequest.parse(request);
  // Read status and events under the same snapshot. A terminal page must
  // include the final journal append or the complete indexed fallback.
  const { scan, updates, legacy } = transaction(db, "BEGIN", () => {
    const id = resolveScanId(db, scanId);
    const scan = completionScan(db, id);
    if (!supportsFeed(scan))
      throw new Error(
        "Live finding updates are available for local Standard, diff, and Deep scans.",
      );
    const rows = db
      .prepare(
        `SELECT cursor,finding_id,kind,preview_json,changed_json
      FROM scan_finding_updates WHERE scan_id=? AND cursor>? ORDER BY cursor LIMIT ?`,
      )
      .all(id, after, limit + 1) as Entry[];
    if (scan.status === "complete" && rows.length <= limit) {
      const replay = storedCompletionWarnings(
        scan.completion_warnings_json,
      ).some((warning) => warning.startsWith(finalWarning));
      if (
        !rows.length &&
        !db
          .prepare("SELECT 1 FROM scan_finding_updates WHERE scan_id=? LIMIT 1")
          .get(id)
      ) {
        return {
          scan,
          updates: indexedUpdates(db, id, after, limit + 1),
          legacy: !replay,
        };
      }
      // Failed terminal appends leave the live history untouched. Recreate
      // just the missing suffix, including corrections and withdrawals.
      if (replay)
        for (const row of changes(db, id, indexedFindings(db, id), "final")) {
          if (row.cursor > after) rows.push(row);
          if (rows.length > limit) break;
        }
    }
    return { scan, updates: rows.map(update), legacy: false };
  });
  if (legacy && updates.length && !(await verifiedLegacyResult(scan)))
    updates.length = 0;
  const page = updates.slice(0, limit);
  return {
    scanId: scan.id,
    status: scan.canceled_at ? "canceled" : scan.status,
    updates: page,
    nextCursor: page.at(-1)?.cursor ?? after,
    hasMore: updates.length > limit,
  };
}
