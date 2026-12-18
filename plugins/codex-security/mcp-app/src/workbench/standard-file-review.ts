import { createHash } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { setImmediate } from "node:timers/promises";
import { safeRelativePath } from "../contract-values";
import { isSourceMetadata } from "../helpers/inventory-paths";
import { openScanReadRoot, sameVersion } from "../scan-read-root";
import { checkoutGit, directoryContentDigest } from "./checkout-digest";
import type { CompletionScan } from "./completion-binding";
import { scanCheckoutScope, setupTools } from "./repository-scope";
import { scanContract } from "./scan-contract";
import { checkoutFailure, savedVolume } from "./scan-target";
import {
  directoryScopeResolver,
  gitTreeReader,
  savedScopes,
} from "./source-scopes";
import { transaction } from "./transaction";

// Consult Git's text policy without running any repository-defined filters.
function permitsCrlf(git: string, target: string, path: string) {
  const result = checkoutGit(git, target, [
    "ls-files",
    "--eol",
    "-z",
    "--",
    path,
  ]);
  if (result.status !== 0) return false;
  const [indexed, working, attr] = result.stdout
    .toString()
    .split("\t", 1)[0]
    .split(/\s+/u);
  if (attr === "attr/text") return true;
  if (
    indexed === "i/crlf" ||
    indexed === "i/mixed" ||
    (working !== "w/crlf" && working !== "w/mixed")
  )
    return false;
  if (attr === "attr/text=auto") return true;
  if (attr !== "attr/") return false;
  const config = checkoutGit(git, target, [
    "config",
    "--type=bool-or-str",
    "--get",
    "core.autocrlf",
  ]);
  return (
    config.status === 0 &&
    ["true", "input"].includes(config.stdout.toString().trim().toLowerCase())
  );
}

// Hash exactly the bytes read for the receipt, even when Git normalizes
// line endings in the registered blob. Carry CR across read boundaries.
async function matchingDigest(
  reader: ReturnType<typeof openScanReadRoot>,
  path: string,
  blob: string,
  normalizedSize?: bigint,
) {
  const file = reader.openFile(path);
  if (!file) throw new Error("Cannot read reviewed file: " + path);
  try {
    const before = file.stat();
    const content = createHash("sha256");
    const identity = createHash(blob.length === 40 ? "sha1" : "sha256").update(
      `blob ${normalizedSize ?? before.size}\0`,
    );
    let pending = "";
    for (const chunk of file.chunks(Buffer.allocUnsafe(64 * 1024))) {
      content.update(chunk);
      if (normalizedSize === undefined) identity.update(chunk);
      else {
        const raw = pending + chunk.toString("latin1");
        pending = raw.endsWith("\r") ? "\r" : "";
        identity.update(
          raw.slice(0, raw.length - pending.length).replaceAll("\r\n", "\n"),
          "latin1",
        );
      }
      await setImmediate();
    }
    if (
      identity.update(pending).digest("hex") === blob &&
      sameVersion(before, file.stat())
    )
      return content.digest("hex");
  } finally {
    file.close();
  }
}

function requireScope(
  files: Map<string, string>,
  includes: string[],
  excludes: string[],
) {
  const included = new Set(includes);
  const excluded = new Set(excludes);
  const depth = new Set(
    [...includes, ...excludes].map((path) =>
      path === "." ? 0 : path.split("/").length,
    ),
  );
  for (const path of files.keys()) {
    const parts = path.split("/");
    let allowed = false;
    for (const size of depth) {
      if (size > parts.length) continue;
      const prefix = parts.slice(0, size).join("/") || ".";
      if (excluded.has(prefix)) {
        allowed = false;
        break;
      }
      if (included.has(prefix)) allowed = true;
    }
    if (!allowed)
      throw new Error("Reviewed file is outside the registered scope: " + path);
  }
}

export async function reviewFileDigests(
  database: DatabaseSync,
  scan: CompletionScan,
  paths: unknown,
) {
  if (!Array.isArray(paths))
    throw new Error(
      "reviewedFiles must be a list of repository-relative paths.",
    );
  const files = new Map<string, string>();
  for (const path of paths) {
    if (
      typeof path !== "string" ||
      path !== safeRelativePath(path, "reviewed file") ||
      isSourceMetadata(path)
    )
      throw new Error(
        "Expected a canonical repository-relative path for a reviewed file.",
      );
    files.set(path, "");
  }
  if (!files.size) return files;
  const target = String(scan.target_path);
  const volume = savedVolume(
    database,
    target,
    scan.target_volume_uuid,
    scan.target_revision,
  );
  const verify = () => {
    if (
      checkoutFailure(target, scan.target_inode, scan.target_device, volume) !==
      null
    )
      throw new Error(
        "Cannot verify the registered scan target. Start a new scan.",
      );
  };
  verify();
  const { scope } = scanContract(scan);
  const normalize = (path: string) =>
    safeRelativePath(path, "registered path", true);
  const includes = (scope.requiredIncludePaths ?? []).map(normalize);
  const excludes = scope.requiredExcludePaths.map(normalize);
  if (scan.target_revision === "unversioned") {
    const expected = String(scan.target_snapshot_digest);
    const digest = await directoryContentDigest(
      target,
      [String(scan.scan_dir)],
      "checkout",
      setupTools(target, database).git,
      { expected, reviewedFiles: files },
    );
    if (digest !== expected)
      throw new Error(
        "Reviewed files do not match the registered directory snapshot. Start a new scan.",
      );
    for (const [path, hash] of files)
      if (!hash)
        throw new Error(
          "Reviewed file is not a regular file in the registered snapshot: " +
            path,
        );
    const resolve = directoryScopeResolver(target, files.keys());
    requireScope(files, includes.map(resolve), excludes.map(resolve));
  } else {
    const saved =
      scan.source_scopes_json &&
      savedScopes(
        String(scan.source_scopes_json),
        String(scan.target_revision),
        new Set(includes),
      );
    const checkout = scanCheckoutScope(
      database,
      target,
      scan.target_id,
      scan.repository_generation,
    )?.checkout;
    if (!saved || !saved.scopes.length || !checkout)
      throw new Error(
        "Cannot bind reviewed files to a saved Git tree. Use a clean checkout for file receipts.",
      );
    const { git, root } = checkout;
    const tree = gitTreeReader(git, root);
    const select = (name: string) =>
      tree.select(saved.targetTree, name, target);
    requireScope(
      files,
      saved.scopes.map((scope) => scope.canonicalPath),
      excludes.map((path) => select(path)?.canonicalPath ?? path),
    );
    const reader = openScanReadRoot(target, true);
    try {
      for (const path of files.keys()) {
        const entry = select(path);
        if (entry?.kind !== "file" || entry.canonicalPath !== path)
          throw new Error(
            "Reviewed file is not a regular file in the registered Git tree: " +
              path,
          );
        const blob = entry.objectId;
        let digest = await matchingDigest(reader, path, blob);
        if (!digest && permitsCrlf(git, target, path)) {
          const size = BigInt(
            tree.read("cat-file", "-s", blob).toString().trim(),
          );
          digest = await matchingDigest(reader, path, blob, size);
        }
        if (!digest)
          throw new Error(
            "Reviewed file no longer matches its registered Git blob: " + path,
          );
        files.set(path, digest);
      }
      reader.verify();
    } finally {
      reader.close();
    }
  }
  verify();
  return files;
}

export function recordFileReviews(
  database: DatabaseSync,
  scanId: string,
  files: Map<string, string>,
  timestamp: string,
) {
  transaction(database, "BEGIN IMMEDIATE", () => {
    const insert = database.prepare(`INSERT INTO standard_reviewed_files
      (scan_id, relative_path, content_sha256, closed_at) VALUES (?, ?, ?, ?)
      ON CONFLICT(scan_id, relative_path) DO NOTHING`);
    let added = false;
    for (const [path, digest] of files)
      if (insert.run(scanId, path, digest, timestamp).changes) added = true;
    if (added)
      database
        .prepare("UPDATE scan_progress SET updated_at=? WHERE scan_id=?")
        .run(timestamp, scanId);
  });
}
