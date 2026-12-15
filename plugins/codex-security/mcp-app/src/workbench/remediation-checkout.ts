import { existsSync, lstatSync } from "node:fs";
import { dirname, posix, relative, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { resolvedPathText } from "../helpers/helper-files";
import { ancestors } from "../helpers/inventory-paths";
import { checkoutFailure } from "./scan-target";
import { openScanReadRoot, scanParentProblem } from "../scan-read-root";
import { trackingPortableRelativePath } from "../tracking-contract-compat";
import {
  checkoutGit,
  directoryContentDigest,
  fileHash,
  worktreeContentDigest,
} from "./checkout-digest";
import { databaseEncoding } from "./database";
import { repositoryScope } from "./repository-scope";

const changed =
  "Repository HEAD changed. Regenerate the remediation patch against the current checkout.";
const patchError = "Patch path must identify a scan-local regular file.";

export function readScan(database: DatabaseSync, scanId: string) {
  const query = database.prepare(`
    SELECT target_inode, CAST(json_array(target_path,target_revision,scan_dir,repository_generation)
      AS BLOB) AS data FROM scans WHERE id=?`);
  query.setReadBigInts(true);
  const row = query.get(scanId);
  if (!row) throw new Error("Codex Security scan not found.");
  const decoder = new TextDecoder(databaseEncoding(database), {
    fatal: true,
    ignoreBOM: true,
  });
  const [path, revision, directory, generation] = JSON.parse(
    decoder.decode(row.data as Uint8Array),
  ) as [string, string, string, string | null];
  return {
    path,
    revision,
    directory,
    generation,
    decoder,
    inode: row.target_inode,
  };
}

export async function remediationCheckoutSnapshot(
  database: DatabaseSync,
  scanId: string,
  expectedRevision?: string,
  expectedDigest?: string | null,
): Promise<{ revision: string; digest: string } | undefined> {
  if (process.platform !== "linux" || !existsSync("/proc/self/fd")) return;
  const scan = readScan(database, scanId);
  function verified() {
    const reason = checkoutFailure(scan.path, scan.inode);
    if (reason)
      throw new Error(
        reason.replace("checkout was replaced", "checkout path was replaced"),
      );
    return reason === null;
  }
  if (!verified()) return;
  const revision = expectedRevision || scan.revision;
  let digest;
  if (revision === "unversioned") {
    digest = await directoryContentDigest(scan.path, [scan.directory]);
  } else {
    const scope = repositoryScope(database, scan.path, scan.decoder);
    if (
      !scope?.checkout ||
      !scan.generation ||
      scope.generation !== scan.generation
    )
      return;
    const { git, root } = scope.checkout;
    const head = checkoutGit(git, scan.path, ["rev-parse", "HEAD"]);
    if (head.status !== 0) return;
    if (head.stdout.toString().replace(/\n$/u, "") !== revision)
      throw new Error(changed);
    digest = await worktreeContentDigest(
      git,
      root,
      relative(root, scan.path) || ".",
      expectedDigest,
    );
  }
  if (!digest) return;
  if (!verified()) return;
  if (expectedDigest != null && digest !== expectedDigest)
    throw new Error(
      "Working-tree contents changed. Regenerate the remediation patch against the current checkout.",
    );
  return { revision, digest };
}

export async function requireMatchingPatchDigest(
  database: DatabaseSync,
  scanId: string,
  relative: string | null,
  digest: string | null,
): Promise<true | undefined> {
  if (relative === null || digest === null)
    throw new Error(
      "Generated remediation states require a scan-local patch path and digest.",
    );
  if (
    process.platform !== "darwin" &&
    (process.platform !== "linux" || !existsSync("/proc/self/fd"))
  )
    return;
  if (relative.startsWith("/") || relative.split("/").includes(".."))
    throw new Error(patchError);
  const { directory } = readScan(database, scanId);
  let reader;
  try {
    if (resolvedPathText(directory) !== resolve(directory)) throw new Error();
    reader = openScanReadRoot(directory, true);
  } catch {
    throw new Error(
      "Scan directory must be an existing canonical non-symlink directory.",
    );
  }
  let actual;
  try {
    const uid = process.geteuid!();
    if (reader.verify().uid !== BigInt(uid))
      throw new Error("Scan directory must be owned by the current user.");
    for (const parent of ancestors(dirname(directory))) {
      const problem = scanParentProblem(lstatSync(parent), uid);
      if (problem) throw new Error(`Scan output parent ${problem}.`);
    }
    try {
      const path = trackingPortableRelativePath(
        posix.normalize(relative),
        "Patch path",
      );
      actual = (await fileHash(reader, path)).digest;
      reader.verify();
    } catch {
      throw new Error(patchError);
    }
  } finally {
    reader.close();
  }
  if ("sha256:" + actual.toString("hex") !== digest)
    throw new Error("Patch digest does not match the scan-local patch file.");
  return true;
}
