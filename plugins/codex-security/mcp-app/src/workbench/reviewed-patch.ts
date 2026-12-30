import { isUtf8 } from "node:buffer";
import { constants, lstatSync, readlinkSync, symlinkSync } from "node:fs";
import {
  copyFile,
  cp,
  mkdir,
  mkdtemp,
  readdir,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, sep } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { decodeGitPath, encodeGitPath } from "../helpers/inventory-git";
import { linkedParent } from "../helpers/inventory-paths";
import { fsPath, resolvedPathText } from "../helpers/helper-files";
import {
  accessDenied,
  checkoutGit,
  type CheckoutReplay,
  directoryContentDigest,
  gitSelection,
  retainedUnder,
  worktreeContentDigest,
  untrackedNames,
} from "./checkout-digest";
import {
  type PatchCheck,
  prepareCheckoutSnapshot,
  readScan,
  remediationCheckoutSnapshot,
  requireMatchingPatchDigest,
  storedReplayPaths,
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
  const stats = run(patch, ...apply, "--numstat", "-z", "-");
  verify(stats);
  return decodeGitPath(stats)
    .split("\0")
    .filter(Boolean)
    .map((row) => row.replace(/^[^\t]+\t[^\t]+\t/u, ""));
}

export function validateNewPatch(
  database: DatabaseSync,
  scanId: string,
  patch: Buffer,
) {
  const { path, revision } = readScan(database, scanId);
  const git = setupTools(path, database)?.git;
  if (!git)
    throw new Error(
      "Validating a new remediation patch requires a trusted Git executable.",
    );
  const paths = validatePatchBytes(git, path, patch);
  if (gitDirectory(git, path)) {
    // New rules can hide both reviewed edits and existing untracked files.
    // Git lists nested repositories as a single entry ending in a slash.
    const rules = paths.filter((name) => basename(name) === ".gitignore");
    if (!rules.length) return null;
    const retained = new Set(paths);
    // The enclosing index can hide every untracked file and nested
    // repository in a deinitialized gitlink. Use its snapshot inventory.
    const selection =
      revision === "unversioned" ? gitSelection(git, path) : undefined;
    const gitlink = selection?.nested.has(".") ? selection : undefined;
    const roots = new Set([""]);
    for (const prefix of roots) {
      const root = join(path, prefix);
      const direct = prefix ? undefined : gitlink;
      const names = direct?.names ?? untrackedNames(git, root, ["."]);
      if (!names)
        throw new Error(
          "Could not inspect files in the selected Git working tree.",
        );
      for (const name of names) {
        const entry = prefix + name + (direct?.nested.has(name) ? "/" : "");
        retained.add(entry);
        if (entry.endsWith("/") && rules.some((rule) => rule.startsWith(entry)))
          roots.add(entry);
      }
      // An initialized submodule is indexed, so it won't appear in the
      // untracked listing. Follow only checkouts containing a reviewed rule.
      if (gitlink && prefix) {
        for (const name of gitSelection(git, root).names) {
          const entry = prefix + name + "/";
          if (roots.has(entry) || !rules.some((rule) => rule.startsWith(entry)))
            continue;
          const child = join(root, name);
          if (
            !linkedParent(root, child) &&
            lstatSync(fsPath(child), {
              throwIfNoEntry: false,
            })?.isDirectory() &&
            gitDirectory(git, child, true)
          )
            roots.add(entry);
        }
      }
    }
    return JSON.stringify([...retained]);
  }
  // git apply prunes newly empty ancestors. Only those present at
  // review time belong in an unversioned directory's base digest.
  const parents = new Set<string>();
  for (const name of paths) {
    let dir = path;
    for (const part of name.split("/").slice(0, -1)) {
      if (!part || part === "." || part === ".." || basename(part) !== part)
        break;
      dir = join(dir, part);
      if (!lstatSync(fsPath(dir), { throwIfNoEntry: false })?.isDirectory())
        break;
      parents.add(relative(path, dir));
    }
  }
  return JSON.stringify([...parents]);
}

function gitDirectory(git: string, source: string, nested = false) {
  // Never fall back to the enclosing repository for a nested checkout.
  const args = nested ? ["--resolve-git-dir", ".git"] : ["--absolute-git-dir"];
  const metadata = checkoutGit(git, source, ["rev-parse", ...args]);
  if (metadata.status !== 0) return;
  const path = decodeGitPath(metadata.stdout).replace(/\n$/u, "");
  if (nested && path === ".git") return resolvedPathText(join(source, path));
  if ((!nested && !isUtf8(metadata.stdout)) || !isAbsolute(path))
    throw new Error("Could not inspect the selected Git working tree.");
  return resolvedPathText(path);
}

export function applyNotRecorded(cause: unknown): never {
  const reason = cause instanceof Error ? cause.message : String(cause);
  throw new Error(
    `Apply was not recorded. ${reason} The checkout may already contain the edit. Do not reapply it. Restore access to the original reviewed patch and retry recording the existing change.`,
    { cause },
  );
}

/** Prove that reversing exactly the reviewed bytes restores the recorded base.
 * Git only modifies a private copy, including for untracked files or dirty bases. */
export async function appliedDigest(
  database: DatabaseSync,
  scanId: string,
  current: Attempt,
  check: PatchCheck = {},
) {
  const {
    base_revision: revision,
    base_content_digest: base,
    patch_path: path,
    patch_digest: digest,
  } = current;
  if (!base || !path) return;
  const scan = readScan(database, scanId);
  const bytes = await requireMatchingPatchDigest(
    database,
    scanId,
    path,
    digest,
    check,
  ).catch(applyNotRecorded);
  if (!bytes) return;
  const snapshot = await prepareCheckoutSnapshot(
    database,
    scan,
    revision,
    base,
    { replayPaths: current.replay_paths_json },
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

  const retained = new Set(storedReplayPaths(current.replay_paths_json));

  const replaySelection = (root: string) =>
    gitSelection(
      git,
      root,
      undefined,
      retainedUnder(retained, scan.path, root),
    );

  const temporary = await mkdtemp(
    join(await realpath(tmpdir()), "codex-security-remediation-"),
  );
  try {
    const replay = async (lf: boolean) => {
      const tree = join(temporary, lf ? "checkout-lf" : "checkout");
      const copy = join(tree, scope);
      const state: CheckoutReplay = {
        modes: new Map(),
        repositories: new Map(),
      };
      const copyFiles = async (
        root: string,
        to: string,
        selection?: ReturnType<typeof gitSelection>,
        prefix = "",
        outer = false,
      ): Promise<void> => {
        // fs.cp decodes filenames and symlink targets as UTF-8. Match Git
        // on decoded names but preserve POSIX bytes in every filesystem call.
        const entries = await readdir(fsPath(root), {
          encoding: "buffer",
        }).catch((error: unknown) => {
          // The snapshot leaves out the same contents.
          if (gitDir || !prefix || !accessDenied(error)) throw error;
          return [];
        });
        for (const bytes of entries) {
          const part = decodeGitPath(bytes);
          const name = prefix + part;
          const path = join(root, part);
          if (
            part === ".git" ||
            part === ".svn" ||
            path === temporary ||
            path === scan.directory ||
            (selection && !selection.includes(name))
          )
            continue;
          const destination = join(to, part);
          const from = fsPath(path),
            dest = fsPath(destination);
          const info = lstatSync(from);
          if (info.isSymbolicLink()) {
            if (process.platform === "win32")
              await cp(path, destination, { verbatimSymlinks: true });
            else symlinkSync(readlinkSync(from, { encoding: "buffer" }), dest);
            continue;
          }
          state.modes.set(destination, info.mode);
          if (info.isFile()) {
            await copyFile(from, dest, constants.COPYFILE_EXCL);
            continue;
          }
          if (!info.isDirectory())
            throw new Error("Unsupported local file type: " + name);
          await mkdir(dest, { mode: 0o700 });
          if (
            !selection?.names.has(name) ||
            (outer && !selection.nested.has(name))
          ) {
            // Leave gitlinks empty. A file replaced by a directory can have selected children.
            if (!selection || selection.directories.has(name))
              await copyFiles(path, destination, selection, name + "/", outer);
            continue;
          }
          const nested = gitDirectory(git, path, true);
          if (!nested) {
            if (
              selection.nested.has(name) ||
              lstatSync(fsPath(join(path, ".git")), { throwIfNoEntry: false })
            )
              throw new Error("Could not inspect the nested Git working tree.");
            await copyFiles(path, destination);
            continue;
          }
          await copyFiles(path, destination, replaySelection(path));
          // Let Git discover the original index without encoding its path in the environment.
          await writeFile(
            fsPath(join(destination, ".git")),
            encodeGitPath("gitdir: " + nested + "/\n"),
            { flag: "wx", mode: 0o600 },
          );
          state.repositories.set(destination, { GIT_WORK_TREE: "." });
        }
      };
      await mkdir(copy, { recursive: true, mode: 0o700 });
      if (gitDir)
        state.repositories.set(checkout ? tree : copy, {
          GIT_DIR: gitDir,
          GIT_WORK_TREE: tree,
        });
      await copyFiles(
        scan.path,
        copy,
        gitDir ? replaySelection(scan.path) : undefined,
        "",
        Boolean(checkout),
      );
      // Git still consults ancestor rules for a scoped diff. No other
      // sibling is part of the snapshot or needs to be read.
      for (let from = scan.path, to = copy; to !== tree;) {
        from = dirname(from);
        to = dirname(to);
        for (const rule of [".gitignore", ".gitattributes"]) {
          const path = join(from, rule);
          if (lstatSync(path, { throwIfNoEntry: false })?.isFile())
            await cp(path, join(to, rule), { verbatimSymlinks: true });
        }
      }
      const env: NodeJS.ProcessEnv = {
        GIT_CEILING_DIRECTORIES: temporary,
        ...state.repositories.get(checkout ? tree : copy),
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
      if (!gitDir && retained.size) {
        // Walk copied paths in parent-first order. Never follow a link
        // introduced by reversal or use a stored path as a write target.
        const directories = new Set([copy]);
        for (const dest of state.modes.keys()) {
          if (
            !retained.has(relative(copy, dest)) ||
            !directories.has(dirname(dest))
          )
            continue;
          const info = lstatSync(fsPath(dest), { throwIfNoEntry: false });
          if (!info) await mkdir(fsPath(dest), { mode: 0o700 });
          else if (!info.isDirectory()) continue;
          directories.add(dest);
        }
      }
      return unversioned
        ? directoryContentDigest(copy, [], "checkout", git, {
            replay: state,
            expected: base,
          })
        : worktreeContentDigest(git, tree, scope, base, state);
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
      current.replay_paths_json,
    )
  )?.digest;
}
