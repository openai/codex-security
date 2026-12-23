import { hash } from "node:crypto";
import { copyFileSync, mkdtempSync, readSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { resolvedPathText } from "../helpers/helper-files";
import { checkoutFailure, savedVolume } from "./scan-target";
import { openScanReadRoot, requireScanParents } from "../scan-read-root";
import { verifyCompletionFiles } from "./completion-parent";
import { portableRelativePath } from "../contract-values";
import {
  checkoutGit,
  directoryContentDigest,
  fileHash,
  gitSelection,
  worktreeContentDigest,
} from "./checkout-digest";
import { databaseDecoder } from "./database";
import { scanCheckoutScope, setupTools } from "./repository-scope";

const changed =
  "Repository HEAD changed. Regenerate the remediation patch against the current checkout.";
const patchError = "Patch path must identify a scan-local regular file.";
const patchMismatch = "Patch digest does not match the scan-local patch file.";

export function readScan(database: DatabaseSync, scanId: string) {
  const query = database.prepare(`
    SELECT target_device, target_inode, target_volume_uuid, CAST(json_array(target_path,target_revision,scan_dir,repository_generation,target_id)
      AS BLOB) AS data FROM scans WHERE id=?`);
  query.setReadBigInts(true);
  const row = query.get(scanId);
  if (!row) throw new Error("Codex Security scan not found.");
  const decoder = databaseDecoder(database);
  const [path, revision, directory, generation, targetId] = JSON.parse(
    decoder.decode(row.data as Uint8Array),
  ) as [string, string, string, string | null, string | null];
  return {
    path,
    revision,
    directory,
    generation,
    targetId,
    decoder,
    inode: row.target_inode,
    device: row.target_device,
    volume: savedVolume(database, path, row.target_volume_uuid, revision),
  };
}

// Refresh only a private copy. Git normally trusts the assume-unchanged bit,
// which would let changed tracked files escape a committed-diff check.
function verifyAssumedUnchanged(git: string, path: string) {
  const location = checkoutGit(git, path, [
    "rev-parse",
    "--path-format=absolute",
    "--git-path",
    "index",
  ]);
  if (location.status !== 0)
    throw new Error("Could not locate the Git index for the scan target.");
  const directory = mkdtempSync(join(tmpdir(), "codex-security-git-index-"));
  try {
    const index = join(directory, "index");
    copyFileSync(location.stdout.toString().replace(/\n$/u, ""), index);
    const refreshed = checkoutGit(
      git,
      path,
      [
        "-c",
        "core.hooksPath=" + directory,
        "-c",
        "core.splitIndex=false",
        "update-index",
        "--really-refresh",
      ],
      { GIT_INDEX_FILE: index },
    );
    if (refreshed.status === 1)
      throw new Error(
        "A tracked file marked assume-unchanged changed since the scan. Run a new scan before validating its findings.",
      );
    if (refreshed.status !== 0)
      throw new Error("Could not refresh the scan target's Git index.");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

export function prepareCheckoutSnapshot(
  database: DatabaseSync,
  source: string | ReturnType<typeof readScan>,
  expectedRevision?: string,
  expectedDigest?: string | null,
  validation?: {
    headChanged?: string;
    fullCheckout?: boolean;
    replayPaths?: string | null;
  },
) {
  const scan = typeof source === "string" ? readScan(database, source) : source;
  function verified() {
    const reason = checkoutFailure(
      scan.path,
      scan.inode,
      scan.device,
      scan.volume,
    );
    if (reason) throw new Error(reason);
    return reason === null;
  }
  if (!verified()) return;
  const revision = expectedRevision || scan.revision;
  const directoryGit =
    revision === "unversioned"
      ? setupTools(scan.path, database)?.git
      : undefined;
  const scope =
    revision === "unversioned"
      ? undefined
      : scanCheckoutScope(
          database,
          scan.path,
          scan.targetId,
          scan.generation,
          scan.decoder,
        );
  if (revision !== "unversioned" && !scope?.checkout) return;
  return async () => {
    if (!verified()) return;
    // Applying .gitignore can hide reviewed files from the ordinary Git
    // snapshot. Bind only paths missing from that selection, keeping the
    // existing digest when all retained files are still visible. Outside
    // Git the replay list contains only pre-existing parent directories.
    const git = scope?.checkout?.git ?? directoryGit;
    let reviewed: string | undefined;
    if (
      git &&
      validation?.replayPaths &&
      (scope?.checkout ||
        checkoutGit(git, scan.path, ["rev-parse", "--show-toplevel"]).status ===
          0)
    ) {
      const paths: string[] = JSON.parse(validation.replayPaths);
      const visible = gitSelection(git, scan.path);
      const retained = paths.filter(
        (name) => !visible.names.has(name.replace(/\/$/u, "")),
      );
      if (retained.length) {
        reviewed = await directoryContentDigest(
          scan.path,
          [scan.directory],
          "checkout",
          git,
          { retained },
        );
        if (!reviewed) return;
      }
    }
    // Bind the same hidden paths to every ordering of the ordinary snapshot.
    const applied = (digest: string) =>
      reviewed
        ? "codex-security-snapshot/v1:sha256:" +
          hash("sha256", digest + "\0" + reviewed)
        : digest;
    const expected =
      reviewed && expectedDigest
        ? (digest: string) => applied(digest) === expectedDigest
        : expectedDigest;
    let digest;
    if (!scope?.checkout) {
      const check = () => {
        if (
          directoryGit &&
          checkoutGit(directoryGit, scan.path, [
            "rev-parse",
            "--verify",
            "HEAD",
          ]).status === 0
        )
          throw new Error(validation?.headChanged ?? changed);
      };
      check();
      digest = await directoryContentDigest(
        scan.path,
        [scan.directory],
        "checkout",
        directoryGit,
        { expected },
      );
      check();
    } else {
      const { git, root } = scope.checkout;
      const checkHead = () => {
        const head = checkoutGit(git, scan.path, ["rev-parse", "HEAD"]);
        if (head.status !== 0) return false;
        if (head.stdout.toString().trimEnd() !== revision)
          throw new Error(validation?.headChanged ?? changed);
        return true;
      };
      if (!checkHead()) return;
      digest = await worktreeContentDigest(
        git,
        root,
        scope.checkout.relative,
        expected,
      );
      if (!digest || !checkHead()) return;
      if (validation?.fullCheckout) {
        const tracked = checkoutGit(git, scan.path, ["ls-files", "-v", "-z"]);
        if (tracked.status !== 0) return;
        const entries = tracked.stdout.toString("latin1");
        if (/(?:^|\0)[Ss] /u.test(entries))
          throw new Error(
            "Committed-diff scans require a full repository checkout. Sparse checkouts are not supported; materialize skipped tracked files and retry.",
          );
        if (/(?:^|\0)h /u.test(entries)) verifyAssumedUnchanged(git, scan.path);
      }
    }
    if (!digest || !verified()) return;
    return { revision, digest: applied(digest) };
  };
}

export async function remediationCheckoutSnapshot(
  database: DatabaseSync,
  scanId: string,
  expectedRevision?: string,
  expectedDigest?: string | null,
  replayPaths?: string | null,
) {
  const snapshot = await prepareCheckoutSnapshot(
    database,
    scanId,
    expectedRevision,
    expectedDigest,
    { replayPaths },
  )?.();
  if (snapshot && expectedDigest != null && snapshot.digest !== expectedDigest)
    throw new Error(
      "Working-tree contents changed. Regenerate the remediation patch against the current checkout.",
    );
  return snapshot;
}

export type PatchCheck = { verify?: () => void };

export async function requireMatchingPatchDigest(
  database: DatabaseSync,
  scanId: string,
  relative: string | null,
  digest: string | null,
  check?: PatchCheck,
) {
  if (relative === null || digest === null)
    throw new Error(
      "Generated remediation states require a scan-local patch path and digest.",
    );
  const { directory } = readScan(database, scanId);
  if (resolvedPathText(directory) !== resolve(directory))
    throw new Error(
      "Scan directory must be an existing canonical non-symlink directory.",
    );
  const reader = openScanReadRoot(directory, true);
  let actual;
  let bytes;
  try {
    const uid = process.geteuid?.();
    const identity = reader.verify();
    if (uid !== undefined && identity.uid !== BigInt(uid))
      throw new Error("Scan directory must be owned by the current user.");
    if (uid !== undefined) requireScanParents(directory, uid);
    try {
      const path = portableRelativePath(relative, "Patch path");
      if (check) {
        const file = reader.openFile(path);
        if (!file) throw new Error("The reviewed patch file was not found.");
        try {
          // Reject a large replacement before allocating, then reread only the
          // verified extent from the same descriptor. Hash the bytes we use.
          const version = file.stat();
          if (!file.matchesSha256(version, digest))
            throw new Error(patchMismatch);
          bytes = Buffer.allocUnsafe(Number(version.size));
          for (let offset = 0; offset < bytes.length;) {
            const count = readSync(file.descriptor, bytes, {
              offset,
              position: offset,
            });
            if (!count) throw new Error(patchMismatch);
            offset += count;
          }
          const versions = new Map([[path, version]]);
          check.verify = () =>
            verifyCompletionFiles(directory, identity, versions);
        } finally {
          file.close();
        }
        actual = hash("sha256", bytes, "buffer");
      } else actual = (await fileHash(reader, path)).digest;
      reader.verify();
    } catch (cause) {
      if (check) throw cause;
      throw new Error(patchError);
    }
  } finally {
    reader.close();
  }
  if ("sha256:" + actual.toString("hex") !== digest)
    throw new Error(patchMismatch);
  return bytes;
}
