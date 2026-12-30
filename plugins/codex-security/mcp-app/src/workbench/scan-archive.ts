import { randomBytes } from "node:crypto";
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readSync,
  readdirSync,
  renameSync,
  rmdirSync,
  writeSync,
} from "node:fs";
import { expandHome } from "../helpers/resolve-security-md";
import {
  basename,
  dirname,
  join,
  resolve,
  sep,
  toNamespacedPath,
} from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { asRecord, isNonEmptyString } from "../record";
import { isWithin, windowsUnsafePathComponent } from "../windows-path";
import { previousSibling, shortArchivePrefix } from "../scan-archive-path";
import { normalizePath, resolvedPathText } from "../helpers/helper-files";
import { ancestors, windows } from "../helpers/inventory-paths";
import { openScanReadRoot, requireScanParents } from "../scan-read-root";
import { readCompletionFile } from "./completion-binding";
import { completionDocument } from "./completion-parent";
import { recordedCheckoutRoots } from "./repository-scope";
import {
  registerResumeIdentity,
  type ResumeRegistration,
} from "./scan-resume-identity";
import { transaction, type SyncValue } from "./transaction";

export function requireScanDirectory(dir: string) {
  if (windows) {
    const root = openScanReadRoot(dir);
    try {
      root.verify();
    } finally {
      root.close();
    }
    return;
  }
  const info = lstatSync(dir, { throwIfNoEntry: false });
  if (!info?.isDirectory() || resolvedPathText(dir) !== dir)
    throw new Error(
      "Scan directory must be an existing canonical non-symlink directory.",
    );
  const uid = process.geteuid?.();
  if (uid !== undefined && info.uid !== uid)
    throw new Error("Scan directory must be owned by the current user.");
  requireScanParents(dir, uid);
}
export type ArchiveOptions = {
  scanDir: string;
  archiveExisting?: boolean;
  archivedScanDir?: string;
  configuredState?: string;
  confirmOutput?: boolean;
};
export type RestoreArchive = {
  scanDir: string;
  archivedScanDir: string;
  previousScanId?: string;
  configuredState?: string;
};
const invalid =
  "The archived scan must be a previous sibling of the scan directory.";

// Older Windows scans could store the extended spelling of a canonical directory.
function spellings(path: string) {
  return [path, toNamespacedPath(path)] as const;
}

function owner(db: DatabaseSync, dir: string) {
  const rows = db
    .prepare("SELECT id,status FROM scans WHERE scan_dir IN (?,?)")
    .all(...spellings(dir));
  if (rows.length > 1)
    throw new Error("Multiple scans claim the same output directory.");
  return rows[0];
}

export function rebaseArchivePath(dir: string, archive: string, path: string) {
  const key = (p: string) => (windows ? p.toLowerCase() : p);
  const root = spellings(dir).find(
    (base) => key(path.slice(0, base.length)) === key(base),
  );
  if (!root) return;
  const suffix = path.slice(root.length);
  if (suffix && !suffix.startsWith(sep)) return;
  // A verbatim filename ending in a dot or space can have an ordinary sibling.
  return root !== dir && windowsUnsafePathComponent(suffix)
    ? toNamespacedPath(archive) + suffix
    : archive + suffix;
}

// A manual move leaves the database pointing at the empty output directory.
function checkMovedResults(dir: string, scanId: string) {
  const parent = dirname(dir);
  for (const entry of readdirSync(parent, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const sibling = join(parent, entry.name);
    if (!previousSibling(dir, sibling)) continue;
    try {
      const manifest = readCompletionFile(sibling, "scan-manifest.json");
      const bytes = manifest ?? readCompletionFile(sibling, "findings.json");
      if (!bytes) continue;
      const document = completionDocument(bytes);
      const id = manifest ? asRecord(document?.scan)?.id : document?.scanId;
      if (isNonEmptyString(id) && id !== scanId) continue;
    } catch {
      // An unreadable archive may still belong to the previous scan.
    }
    throw new Error(
      `The previous scan may have been moved to ${sibling}. Restore its results to the output directory before using --archive-existing or choose a different output directory.`,
    );
  }
}

function relocate(
  db: DatabaseSync,
  id: string,
  dir: string,
  archive: string,
  now: string,
) {
  db.prepare("UPDATE scans SET scan_dir=?,updated_at=? WHERE id=?").run(
    archive,
    now,
    id,
  );
  db.prepare(
    `UPDATE finding_workflows SET scan_dir=?,
    results_json=CASE WHEN json_extract(results_json,'$.scan.sarifPath') IN (?,?)
      THEN json_set(results_json,'$.scan.sarifPath',?) ELSE results_json END
    WHERE scan_id=? AND scan_dir IN (?,?)`,
  ).run(
    archive,
    ...spellings(join(dir, "exports/results.sarif")),
    join(archive, "exports/results.sarif"),
    id,
    ...spellings(dir),
  );
  // Preserve '..' and match only the old root, even for missing files.
  db.function("archive_path", (input) => {
    if (typeof input !== "string" || (!windows && input.startsWith("//")))
      return input;
    return rebaseArchivePath(dir, archive, normalizePath(input)) ?? input;
  });
  const tables = {
    scan_artifacts: ["path"],
    deep_scan_workers: ["prompt_path", "artifact_dir", "result_manifest_path"],
    deep_scan_runs: [
      "manifest_path",
      "canonical_inventory_path",
      "canonical_finding_report_path",
      "canonical_candidates_path",
      "dedupe_report_path",
      "seed_research_path",
      "work_ledger_path",
      "raw_candidates_path",
      "coverage_ledger_path",
      "findings_dir",
    ],
  };
  for (const [table, columns] of Object.entries(tables)) {
    const updates = columns.map((c) => `${c}=archive_path(${c})`).join(",");
    db.prepare(`UPDATE ${table} SET ${updates} WHERE scan_id=?`).run(id);
  }
}

function protectArchivePaths(
  db: DatabaseSync,
  dir: string,
  sibling?: string,
  configured?: string,
  freshOutput = false,
) {
  const endpoints = sibling ? [dir, sibling] : [dir];
  const contains = (path: string) =>
    endpoints.some((base) => isWithin(base, path));
  const paths = db
    .prepare("PRAGMA database_list")
    .all()
    .filter((row) => row.file)
    .map((row) => dirname(resolvedPathText(String(row.file))));
  const state = configured ?? paths[0];
  const locks = state && resolvedPathText(`${state}/completion-locks`, false);
  if (locks) paths.push(locks);
  if (configured)
    for (const path of ancestors(configured))
      paths.push(resolvedPathText(path, false));
  if (
    paths.some(contains) ||
    (locks && endpoints.some((base) => isWithin(locks, base)))
  )
    throw new Error(
      "Cannot archive or restore output overlapping the workbench state or active database.",
    );
  // Relocation updates only the exact owner of dir. Other scans must stay put.
  const nested = db.prepare(
    "SELECT 1 FROM scans WHERE instr(scan_dir, ?) = 1 LIMIT 1",
  );
  const names = windows ? endpoints.flatMap(spellings) : endpoints;
  if (
    (sibling && owner(db, sibling)) ||
    names.some((base) => nested.get(base + sep))
  )
    throw new Error(
      "Cannot archive or restore output containing another registered scan.",
    );
  // Inspection may proceed without Git, but an incomplete checkout history
  // must never authorize moving an existing directory.
  const checkouts = recordedCheckoutRoots(db);
  if (!checkouts && freshOutput && !sibling) return;
  if (!checkouts)
    throw new Error(
      "Cannot archive or restore output without verifying the saved checkout boundaries.",
    );
  for (const checkout of checkouts) {
    if (contains(checkout))
      throw new Error(
        "Cannot archive or restore output containing a saved checkout.",
      );
  }
}

function confirmChange(dir: string) {
  const before = lstatSync(dir, { bigint: true });
  const response = Buffer.alloc(1);
  writeSync(3, Buffer.from("?"));
  if (readSync(3, response, 0, 1, null) !== 1 || response.toString() !== "!")
    throw new Error("Scan registration canceled before changing the output.");
  const after = lstatSync(dir, { bigint: true });
  if (before.dev !== after.dev || before.ino !== after.ino)
    throw new Error("Scan output changed before it could be archived.");
}

function archiveDestination(dir: string) {
  // Reserve eight suffix bytes to keep legacy archive names compatible.
  const short = Buffer.byteLength(basename(dir) + ".previous-") + 8 > 255;
  const prefix = short
    ? join(dirname(dir), shortArchivePrefix(basename(dir)))
    : dir + ".previous-";
  if (!windows) return mkdtempSync(prefix);
  // Windows mkdtemp fails beyond MAX_PATH and Windows directory renames
  // require an absent destination. The rename itself rejects a racing directory.
  const candidate = prefix + randomBytes(6).toString("base64url");
  if (lstatSync(candidate, { throwIfNoEntry: false }))
    throw new Error("The selected archive destination already exists.");
  return candidate;
}

// Keep the writer lock through relocation and rollback. A supplied archive
// belongs to the caller, so undo only moves performed by this invocation.
export function archiveTransaction<T extends SyncValue>(
  db: DatabaseSync,
  args: ArchiveOptions,
  now: string,
  register: (archive: () => string | undefined) => T,
  resume?: ResumeRegistration,
): T {
  const { scanDir: dir, archiveExisting } = args;
  let moved: string | undefined;
  let undoResume: (() => void) | undefined;
  function archive() {
    let sibling = args.archivedScanDir;
    if (sibling !== undefined) {
      requireScanDirectory(sibling);
      if (!archiveExisting || !previousSibling(dir, sibling))
        throw new Error(invalid);
    }
    const previous = owner(db, dir);
    if (previous && !archiveExisting)
      throw new Error(
        "The scan artifact directory belongs to an existing scan. Use --archive-existing to preserve that scan and start a new one.",
      );
    if (previous?.status === "running")
      throw new Error("Cannot archive the output of a running scan.");
    const occupied = readdirSync(dir).length !== 0;
    if (occupied && (!archiveExisting || sibling))
      throw new Error(
        "The scan artifact directory must be empty before the scan starts.",
      );
    const fresh = !previous && !occupied;
    if (archiveExisting)
      protectArchivePaths(db, dir, sibling, args.configuredState, fresh);
    if (fresh) return sibling;
    if (!sibling) {
      if (
        previous &&
        !occupied &&
        db
          .prepare("SELECT 1 FROM scan_artifacts WHERE scan_id=? LIMIT 1")
          .get(previous.id)
      )
        checkMovedResults(dir, String(previous.id));
      if (args.confirmOutput) confirmChange(dir);
      requireScanDirectory(dir);
      sibling = archiveDestination(dir);
      try {
        renameSync(dir, sibling);
      } catch (error) {
        // Only POSIX owns an empty reservation at this path.
        if (!windows) rmdirSync(sibling);
        throw error;
      }
      moved = sibling;
      mkdirSync(dir, { mode: 0o700 });
      if (!windows) chmodSync(dir, 0o700);
    }
    if (previous) relocate(db, String(previous.id), dir, sibling, now);
    return sibling;
  }
  function restore() {
    undoResume?.();
    if (moved) {
      if (lstatSync(dir, { throwIfNoEntry: false })) rmdirSync(dir);
      renameSync(moved, dir);
    }
  }
  function submit() {
    const result = register(archive);
    if (resume) {
      if (args.confirmOutput && !moved) confirmChange(dir);
      undoResume = registerResumeIdentity(db, dir, resume);
    }
    return result;
  }
  return transaction(db, "BEGIN IMMEDIATE", submit, restore);
}

export function restoreArchive(db: DatabaseSync, args: RestoreArchive) {
  args = {
    ...args,
    scanDir: expandHome(args.scanDir, process.env.HOME),
    archivedScanDir: expandHome(args.archivedScanDir, process.env.HOME),
  };
  if (
    resolve(args.scanDir) !== args.scanDir ||
    resolve(args.archivedScanDir) !== args.archivedScanDir
  )
    throw new Error(invalid);
  return transaction(db, "BEGIN IMMEDIATE", () => {
    const scanDir = resolvedPathText(args.scanDir, false);
    const archivedScanDir = resolvedPathText(args.archivedScanDir, false);
    const result = { scanDir, archivedScanDir };
    if (owner(db, archivedScanDir))
      return { ...result, disposition: "already-recorded" };
    if (owner(db, scanDir)?.id !== args.previousScanId)
      return { ...result, disposition: "ownership-changed" };
    requireScanDirectory(args.archivedScanDir);
    if (scanDir !== args.scanDir || !previousSibling(scanDir, archivedScanDir))
      throw new Error(invalid);
    protectArchivePaths(db, scanDir, archivedScanDir, args.configuredState);
    if (lstatSync(scanDir, { throwIfNoEntry: false })) {
      requireScanDirectory(scanDir);
      // Both rmdir and a POSIX directory rename reject nonempty destinations.
      if (windows) rmdirSync(scanDir);
    }
    renameSync(archivedScanDir, scanDir);
    return { ...result, disposition: "restored" };
  });
}
