import { hash } from "node:crypto";
import { lstatSync } from "node:fs";
import { cp, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join, relative, sep } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { openScanReadRoot } from "../scan-read-root";
import { portableRelativePath } from "../contract-values";
import {
  checkoutGit,
  directoryContentDigest,
  gitSelection,
  worktreeContentDigest,
} from "./checkout-digest";
import { readScan, remediationCheckoutSnapshot } from "./remediation-checkout";
import type { Attempt } from "./remediation-requests";
import { checkPatchSections } from "./patch-sections";
import { repositoryScope, setupTools } from "./repository-scope";

export function validatePatchBytes(git: string, target: string, patch: Buffer) {
  const env = {
    LC_ALL: "C",
    GIT_NO_REPLACE_OBJECTS: "1",
    GIT_OPTIONAL_LOCKS: "0",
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
  const snapshot = await remediationCheckoutSnapshot(
    database,
    scanId,
    revision,
  );
  if (!snapshot) return;
  if (snapshot.digest === base)
    throw new Error(
      "The selected checkout is unchanged; apply the reviewed patch before recording it as applied.",
    );
  const scan = readScan(database, scanId);
  const unversioned = revision === "unversioned";
  const checkout = unversioned
    ? undefined
    : repositoryScope(database, scan.path, scan.decoder)?.checkout;
  const git = checkout?.git ?? setupTools(scan.path, database)?.git;
  if (!git || (!unversioned && !checkout)) return;
  const source = checkout?.root ?? scan.path;
  const scope = relative(source, scan.path).split(sep).join("/") || ".";
  const metadata = checkoutGit(git, source, [
    "rev-parse",
    "--absolute-git-dir",
  ]);
  if (checkout && metadata.status !== 0)
    throw new Error("Could not inspect the selected Git working tree.");
  const gitDir =
    metadata.status === 0
      ? metadata.stdout.toString().replace(/\n$/u, "")
      : undefined;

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
      const copy = join(temporary, lf ? "checkout-lf" : "checkout");
      const modes = new Map<string, number>();
      const selected = gitDir ? gitSelection(git, source) : undefined;
      const repositories = selected && unversioned ? [copy] : [];
      await cp(source, copy, {
        recursive: true,
        verbatimSymlinks: true,
        filter(path, destination) {
          if (path === source) return true;
          if (
            path === temporary ||
            path === scan.directory ||
            [".git", ".svn"].includes(basename(path))
          )
            return false;
          const name = relative(source, path).split(sep).join("/");
          if (
            selected &&
            !selected.names.has(name) &&
            !selected.directories.has(name)
          )
            return false;
          const info = lstatSync(path);
          if (
            info.isDirectory() &&
            selected?.names.has(name) &&
            lstatSync(join(path, ".git"), { throwIfNoEntry: false })
          ) {
            // Expand each listed repository before cp filters its descendants.
            const nested = gitSelection(git, path);
            for (const child of nested.names)
              selected.names.add(name + "/" + child);
            for (const child of nested.directories)
              selected.directories.add(name + "/" + child);
            repositories.push(destination);
          }
          if (info.isFile()) modes.set(destination, info.mode);
          return true;
        },
      });
      // Let Git discover the same repository boundaries without copying
      // metadata or linking the scratch tree to any nested checkout.
      for (const directory of repositories) {
        if (
          !lstatSync(directory).isDirectory() ||
          checkoutGit(git, directory, ["init", "-q", "--template="], {
            GIT_CEILING_DIRECTORIES: temporary,
          }).status !== 0
        )
          throw new Error(
            "Could not prepare the private remediation checkout.",
          );
      }
      const env: NodeJS.ProcessEnv = {
        GIT_OPTIONAL_LOCKS: "0",
        GIT_CEILING_DIRECTORIES: temporary,
        ...(gitDir ? { GIT_DIR: gitDir, GIT_WORK_TREE: copy } : {}),
      };
      const reverse = checkoutGit(
        git,
        copy,
        [
          ...(lf ? ["-c", "core.autocrlf=input"] : []),
          "apply",
          "--reverse",
          "--whitespace=nowarn",
          ...(unversioned
            ? ["--no-index"]
            : scope === "."
              ? []
              : ["--directory=" + scope]),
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
        ? directoryContentDigest(
            copy,
            [],
            "checkout",
            selected ? git : undefined,
            modes,
          )
        : worktreeContentDigest(git, copy, scope, base, env, modes);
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
