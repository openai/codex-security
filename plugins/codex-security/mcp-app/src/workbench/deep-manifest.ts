import { randomUUID } from "node:crypto";
import { lstatSync } from "node:fs";
import {
  basename,
  dirname,
  join,
  posix,
  relative,
  resolve,
  sep,
} from "node:path";
import { openScanReadRoot } from "../scan-read-root";
import { checkedPath } from "./deep-workers";
import { archiveSource } from "../scan-archive-path";
import { rebaseArchivePath } from "./scan-archive";

// Older archive rows can still name the directory now owned by another scan.
// Relocate the saved paths lexically, even if the archived file is missing.
export function archivedPath(dir: string, path: string): string;
export function archivedPath(dir: string, path: string | null): string | null;
export function archivedPath(dir: string, path: string | null) {
  if (!path || !basename(dir).includes(".previous-") || resolve(path) !== path)
    return path;
  const original = archiveSource(dir, path);
  return original ? (rebaseArchivePath(original, dir, path) ?? path) : path;
}

export function discoveryArtifacts(dir: string, required: boolean) {
  const discovery = join(dir, "artifacts", "02_discovery");
  const inScopeFilesPath = join(discovery, "in_scope_files.txt");
  if (!required && !lstatSync(inScopeFilesPath, { throwIfNoEntry: false }))
    return null;
  const candidateLedgerPath = join(discovery, "candidate_ledger.jsonl");
  try {
    checkedPath(dir, inScopeFilesPath, "Canonical in-scope inventory path");
    checkedPath(dir, candidateLedgerPath, "Canonical candidate ledger path");
  } catch (error) {
    if (required && error instanceof Error)
      throw new Error(
        `Deep Scan cannot finish without canonical discovery artifacts: ${error.message}`,
        { cause: error },
      );
    throw error;
  }
  return { inScopeFilesPath, candidateLedgerPath };
}

export function checkManifest(
  dir: string,
  path: string,
  staged: string | undefined,
  label: string,
) {
  const newFile = staged && !lstatSync(path, { throwIfNoEntry: false });
  checkedPath(dir, newFile ? dirname(path) : path, label, Boolean(newFile));
}

// The caller holds the completion lock until SQLite settles. Move the old
// output aside under the same held root so rollback can restore both files.
export function promoteManifest(dir: string, output: string, staged: string) {
  if (staged === output)
    throw new Error(
      "A staged Deep Scan artifact must not be its published output path.",
    );
  checkedPath(dir, staged, "Staged Deep Scan manifest path");
  const published = relative(dir, output).split(sep).join("/");
  const source = relative(dir, staged).split(sep).join("/");
  const backup = lstatSync(output, { throwIfNoEntry: false })
    ? posix.join(
        posix.dirname(published),
        `.${basename(output)}.${randomUUID()}.backup`,
      )
    : undefined;
  const root = openScanReadRoot(dir, true);
  try {
    if (backup) root.renameFile(published, backup);
    try {
      root.renameFile(source, published);
    } catch (error) {
      if (backup) root.renameFile(backup, published);
      throw error;
    }
  } catch (error) {
    root.close();
    throw error;
  }
  return (committed: boolean) => {
    try {
      if (!committed) {
        root.renameFile(published, source);
        if (backup) root.renameFile(backup, published);
      } else if (backup) root.publishFile(backup, null);
    } finally {
      root.close();
    }
  };
}
