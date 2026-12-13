import { isUtf8 } from "node:buffer";
import { hash } from "node:crypto";
import { lstatSync, readlinkSync, realpathSync, symlinkSync } from "node:fs";
import { cp, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, isAbsolute, join, relative, sep } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { openScanReadRoot } from "../scan-read-root";
import { portableRelativePath } from "../contract-values";
import {
  checkoutGit,
  type CheckoutReplay,
  directoryContentDigest,
  gitSelection,
  worktreeContentDigest,
} from "./checkout-digest";
import {
  prepareCheckoutSnapshot,
  readScan,
  remediationCheckoutSnapshot,
} from "./remediation-checkout";
import type { Attempt } from "./remediation-requests";
import { checkPatchSections } from "./patch-sections";
import { repositoryScope, setupTools } from "./repository-scope";

export function validatePatchBytes(git: string, target: string, patch: Buffer) {
  const env = {
    LC_ALL: "C",
    GIT_NO_REPLACE_OBJECTS: "1",
  };
  const top = checkoutGit(git, target, ["rev-parse", "--show-toplevel"], env);
  const root =
    top.status === 0 ? top.stdout.toString().replace(/\n$/u, "") : target;
  const run = (input: Buffer, ...args: string[]) => {
    const result = checkoutGit(git, root, args, env, input);
    if (result.status === 127 || result.error)
      throw new Error(
        "Validating a new remediation patch requires a trusted Git executable.",
      );
    const reason = result.stderr?.toString().trim() ?? "";
    if (result.status !== 0 || /^error: /m.test(reason))
      throw new Error("Could not parse the remediation patch: " + reason);
    return result.stdout;
  };
  let width: number | undefined;
  const verify = checkPatchSections(
    patch,
    () =>
      (width ??= run(Buffer.alloc(0), "hash-object", "--no-filters", "--stdin")
        .toString()
        .trim().length),
  );
  const apply = ["apply", "--no-index", "--whitespace=nowarn"];
  run(patch, ...apply, "--check", "--exclude=*", "-");
  verify(run(patch, ...apply, "--numstat", "-z", "-"));
}

export function validateNewPatch(
  database: DatabaseSync,
  scanId: string,
  patch: Buffer,
) {
  const { path } = readScan(database, scanId);
  const git = setupTools(path, database)?.git;
  if (!git)
    throw new Error(
      "Validating a new remediation patch requires a trusted Git executable.",
    );
  validatePatchBytes(git, path, patch);
}

function gitDirectory(git: string, source: string, nested = false) {
  // Never fall back to the enclosing repository for a nested checkout.
  const args = nested
    ? ["--resolve-git-dir", join(source, ".git")]
    : ["--absolute-git-dir"];
  const metadata = checkoutGit(git, source, ["rev-parse", ...args]);
  if (metadata.status !== 0) return;
  const path = metadata.stdout.toString().replace(/\n$/u, "");
  if (!isUtf8(metadata.stdout) || !isAbsolute(path))
    throw new Error("Could not inspect the selected Git working tree.");
  return realpathSync.native(path);
}

/** Prove that reversing exactly the reviewed bytes restores the recorded base.
 * Git only modifies a private copy, including for untracked files or dirty bases. */
export async function appliedDigest(
  database: DatabaseSync,
  scanId: string,
  current: Attempt,
) {
  const {
    base_revision: revision,
    base_content_digest: base,
    patch_path: path,
  } = current;
  if (!base || !path) return;
  const scan = readScan(database, scanId);
  const snapshot = await prepareCheckoutSnapshot(
    database,
    scan,
    revision,
    base,
  )?.();
  if (!snapshot) return;
  if (snapshot.digest === base)
    throw new Error(
      "The selected checkout is unchanged; apply the reviewed patch before recording it as applied.",
    );
  const unversioned = revision === "unversioned";
  const checkout = unversioned
    ? undefined
    : repositoryScope(database, scan.path, scan.decoder)?.checkout;
  const git = checkout?.git ?? setupTools(scan.path, database)?.git;
  if (!git || (!unversioned && !checkout)) return;
  const source = checkout?.root ?? scan.path;
  const gitDir = gitDirectory(git, source);
  if (checkout && !gitDir)
    throw new Error("Could not inspect the selected Git working tree.");
  let scope = relative(source, scan.path).split(sep).join("/") || ".";
  if (unversioned && gitDir) {
    // A target below an unborn repository still uses root-relative index entries.
    const prefix = checkoutGit(git, source, ["rev-parse", "--show-prefix"]);
    if (prefix.status !== 0 || !isUtf8(prefix.stdout)) return;
    scope = prefix.stdout.toString().replace(/\/?\n$/u, "") || ".";
    if (isAbsolute(scope) || scope.split("/").includes("..")) return;
  }

  const reader = openScanReadRoot(scan.directory, true);
  let bytes: Buffer;
  try {
    const file = reader.openFile(portableRelativePath(path, "Patch path"));
    if (!file) return;
    bytes = await file.readAndClose();
    if ("sha256:" + hash("sha256", bytes) !== current.patch_digest)
      throw new Error("Patch digest does not match the scan-local patch file.");
  } finally {
    reader.close();
  }

  const temporary = await mkdtemp(
    join(tmpdir(), "codex-security-remediation-"),
  );
  try {
    const replay = async (lf: boolean) => {
      const tree = join(temporary, lf ? "checkout-lf" : "checkout");
      const copy = unversioned ? join(tree, scope) : tree;
      const state: CheckoutReplay = {
        modes: new Map(),
        repositories: new Map(),
      };
      const copyFiles = async (
        root: string,
        to: string,
        directory?: string,
      ): Promise<void> => {
        const selection = directory ? gitSelection(git, root) : undefined;
        const outer = root === source && checkout;
        await mkdir(to, { recursive: true, mode: 0o700 });
        if (directory)
          state.repositories.set(to, {
            GIT_DIR: directory,
            GIT_WORK_TREE: root === source ? tree : to,
          });
        await cp(root, to, {
          recursive: true,
          verbatimSymlinks: true,
          async filter(path, destination) {
            if (path === root) return true;
            if (
              path === temporary ||
              path === scan.directory ||
              [".git", ".svn"].includes(basename(path))
            )
              return false;
            const name = relative(root, path).split(sep).join("/");
            if (selection && !selection.includes(name)) return false;
            const info = lstatSync(path);
            if (!info.isSymbolicLink()) state.modes.set(destination, info.mode);
            if (process.platform !== "win32" && info.isSymbolicLink()) {
              // fs.cp decodes the link target as UTF-8 even with verbatimSymlinks.
              symlinkSync(
                readlinkSync(path, { encoding: "buffer" }),
                destination,
              );
              return false;
            }
            if (!info.isDirectory()) return true;
            await mkdir(destination, { mode: 0o700 });
            if (!selection?.names.has(name)) return true;

            // Only untracked repositories in scope need their own inventory.
            // A tracked file replaced by a directory may have listed children.
            // A gitlink has none and stays an empty directory for the outer diff.
            const untracked = selection.nested.has(name);
            if (outer && !untracked) return selection.directories.has(name);
            if (outer && scope !== "." && !name.startsWith(scope + "/"))
              return false;
            const nested = gitDirectory(git, path, true);
            if (
              !nested &&
              (untracked ||
                lstatSync(join(path, ".git"), { throwIfNoEntry: false }))
            )
              throw new Error("Could not inspect the nested Git working tree.");
            await copyFiles(path, destination, nested);
            // Parent ls-files needs a repository boundary, not a copy of .git.
            if (nested)
              await writeFile(
                join(destination, ".git"),
                "gitdir: " + nested + "/\n",
                { flag: "wx", mode: 0o600 },
              );
            return false;
          },
        });
        if (!lstatSync(to).isDirectory())
          throw new Error(
            "The selected checkout changed during patch verification.",
          );
      };
      await copyFiles(source, copy, gitDir);
      const env: NodeJS.ProcessEnv = {
        GIT_CEILING_DIRECTORIES: temporary,
        ...state.repositories.get(copy),
      };
      const reverse = checkoutGit(
        git,
        tree,
        [
          ...(lf ? ["-c", "core.autocrlf=input"] : []),
          "apply",
          "--reverse",
          "--whitespace=nowarn",
          ...(unversioned ? ["--no-index"] : []),
          ...(scope === "." ? [] : ["--directory=" + scope]),
          "-",
        ],
        env,
        bytes,
      );
      if (reverse.status !== 0)
        throw new Error(
          "The selected checkout does not contain the reviewed remediation patch. Apply exactly that patch before recording it as applied.",
        );
      return unversioned
        ? directoryContentDigest(copy, [], "checkout", git, {
            replay: state,
            expected: base,
          })
        : worktreeContentDigest(git, copy, scope, base, state);
    };
    if (
      (await replay(false)) !== base &&
      (!unversioned || (await replay(true)) !== base)
    )
      throw new Error(
        "The selected checkout contains changes outside the reviewed patch. Remove them before recording the patch as applied.",
      );
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
  return (
    await remediationCheckoutSnapshot(
      database,
      scanId,
      revision,
      snapshot.digest,
    )
  )?.digest;
}
