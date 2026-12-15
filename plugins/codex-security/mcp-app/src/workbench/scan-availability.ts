import { execFileSync } from "node:child_process";
import { lstatSync } from "node:fs";
import { join, resolve } from "node:path";
import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import { resolvedPathText } from "../helpers/helper-files";
import {
  offlineGitEnvironment,
  protectedHostPathResolver,
} from "../helpers/inventory-git";
import { ancestors } from "../helpers/inventory-paths";
import { databaseEncoding } from "./database";
import { isRecord } from "../record";
import { manifestIsSealed } from "../scan-finalization";
import { readCompletionFile } from "./completion-binding";
import { completionDocument } from "./completion-parent";
import { requireEmptyDrafts } from "./deep-coordinator";
import { unchangedWorkers } from "./retained-workers";
import { savedWorkers } from "./worker-observation";
import { unchangedParent, publicationWarning } from "./frozen-parent";
import { repositoryScope } from "./repository-scope";
import { checkoutFailure } from "./scan-target";

type Row = Record<string, SQLOutputValue>;

function currentRevision(database: DatabaseSync, scan: Row) {
  const path = String(scan.target_path);
  if (scan.target_revision === "unversioned") {
    // Include bare repositories. A newly created Git checkout can invalidate
    // remediation even when the directory's inode has not changed.
    let protectedRoot = path;
    for (const parent of ancestors(path)) {
      const marker = join(parent, ".git");
      const probe = (path: string) =>
        lstatSync(path, { throwIfNoEntry: false });
      const gitDir = probe(marker);
      if (gitDir) protectedRoot = parent;
      if (
        probe(join(parent, "HEAD")) ||
        (gitDir && (!gitDir.isDirectory() || probe(join(marker, "HEAD"))))
      )
        return;
    }
    const git = process.env.CODEX_SECURITY_GIT;
    if (
      git &&
      (resolve(git) !== git ||
        !protectedHostPathResolver(path, [protectedRoot])(git))
    )
      return;
    return "unversioned";
  }

  const scope = repositoryScope(
    database,
    path,
    new TextDecoder(databaseEncoding(database), {
      fatal: true,
      ignoreBOM: true,
    }),
  );
  if (!scope?.checkout || scope.generation !== scan.repository_generation)
    return;
  const head = execFileSync(
    scope.checkout.git,
    [
      "-c",
      "core.fsmonitor=false",
      "-c",
      "i18n.logOutputEncoding=UTF-8",
      "-C",
      path,
      "rev-parse",
      "HEAD",
    ],
    {
      encoding: "utf8",
      env: offlineGitEnvironment(),
      stdio: ["ignore", "pipe", "ignore"],
    },
  );
  return head.replace(/\n$/u, "");
}

export const remediationStatusError =
  "Remediation is available only for successfully completed scans.";

export function remediationReason(database: DatabaseSync, scan: Row) {
  if (scan.status !== "complete") return remediationStatusError;
  const path = String(scan.target_path);
  const failure = checkoutFailure(path, scan.target_inode);
  if (failure !== null) return failure;
  const revision = currentRevision(database, scan);
  if (revision === undefined) return;
  return revision === scan.target_revision
    ? null
    : "Remediation is unavailable because the selected checkout is not at the revision that was scanned. Check out the scanned revision or start a new scan.";
}

// A lone unsealed parent manifest has no review to publish. Never apply
// this shortcut to a checkpoint, saved worker, pinned seal or unreadable file.
export function missingParentFindings(
  database: DatabaseSync,
  id: string,
  dir: string,
) {
  try {
    if (
      database
        .prepare("SELECT 1 FROM deep_scan_workers WHERE scan_id=?")
        .get(id)
    )
      return false;
    requireEmptyDrafts(database, id, dir, [], true);
    const bytes = readCompletionFile(dir, "scan-manifest.json");
    const scan = bytes && completionDocument(bytes)?.scan;
    return (
      isRecord(scan) &&
      !manifestIsSealed(scan) &&
      !("preservedSources" in scan) &&
      !("preservedCheckpointHeads" in scan)
    );
  } catch {
    return false;
  }
}

export function recoveryNeeded(database: DatabaseSync, scan: Row) {
  if (scan.status !== "failed" || scan.canceled_at !== null) return false;
  const warnings = JSON.parse(
    String(scan.completion_warnings_json),
  ) as unknown[];
  if (
    warnings.some(
      (warning) =>
        typeof warning === "string" && warning.startsWith(publicationWarning),
    )
  )
    return true;
  if (
    database
      .prepare(
        "SELECT 1 FROM deep_scan_runs WHERE scan_id=? AND publication_error_message != ''",
      )
      .get(scan.id)
  )
    return true;

  // Only established, unchanged source sets can skip recovery.
  const dir = String(scan.scan_dir);
  if (
    !lstatSync(dir, { throwIfNoEntry: false })?.isDirectory() ||
    resolvedPathText(dir) !== dir
  )
    return false;
  const workers = savedWorkers(database, String(scan.id));
  if (workers.length) {
    if (scan.retained_source_digests_json !== null)
      return unchangedWorkers(database, scan) ? false : undefined;
    requireEmptyDrafts(database, String(scan.id), dir, workers);
    return false;
  }
  if (scan.retained_source_digests_json !== null)
    return unchangedParent(scan) ? false : undefined;
  if (lstatSync(join(dir, "scan-manifest.json"), { throwIfNoEntry: false }))
    return missingParentFindings(database, String(scan.id), dir)
      ? false
      : undefined;
  for (const name of [
    "checkpoint-head.json",
    "checkpoint-heads",
    "checkpoints",
  ])
    if (lstatSync(join(dir, name), { throwIfNoEntry: false })) return;
  return false;
}
