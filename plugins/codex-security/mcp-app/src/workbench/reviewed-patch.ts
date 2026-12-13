import { isUtf8 } from "node:buffer";
import { hash } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { openScanReadRoot } from "../scan-read-root";
import { trackingPortableRelativePath } from "../tracking-contract-compat";
import { checkoutGit } from "./checkout-digest";
import { readScan, remediationCheckoutSnapshot } from "./remediation-checkout";
import type { Attempt } from "./remediation-requests";
import { repositoryScope } from "./repository-scope";
import { cleanWorktreeDigest } from "./scan-source";

// Accept only complete regular-file modifications. Git can silently skip an
// incomplete trailing file, so count each header and both sides of every hunk.
function modifications(bytes: Buffer) {
  if (!isUtf8(bytes) || bytes.includes(0) || bytes.at(-1) !== 10) return;
  const lines = bytes.toString("utf8").split("\n");
  lines.pop();
  const files = new Map<string, string>();
  let i = 0;
  while (i < lines.length) {
    const header = lines[i].startsWith("diff --git ") ? lines[i++] : undefined;
    if (
      header &&
      /^index [0-9a-f]+\.\.[0-9a-f]+ 100(?:644|755)$/u.test(lines[i])
    )
      i++;
    const path = /^--- a\/([\w./-]+)$/u.exec(lines[i++])?.[1];
    if (
      !path ||
      path
        .split("/")
        .some(
          (p) => !p || p === "." || p === ".." || p.toLowerCase() === ".git",
        ) ||
      files.has(path) ||
      lines[i++] !== "+++ b/" + path ||
      (header && header !== `diff --git a/${path} b/${path}`)
    )
      return;
    const start = i;
    while (i < lines.length && lines[i].startsWith("@@ ")) {
      const hunk = /^(@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@)(?: .*)?$/u.exec(
        lines[i],
      );
      if (!hunk) return;
      lines[i++] = hunk[1];
      let old = Number(hunk[2] ?? 1),
        next = Number(hunk[3] ?? 1);
      if (!Number.isSafeInteger(old) || !Number.isSafeInteger(next)) return;
      while (old || next) {
        const prefix = lines[i++]?.[0];
        if (prefix !== " " && prefix !== "-" && prefix !== "+") return;
        if (prefix !== "+") old--;
        if (prefix !== "-") next--;
        if (old < 0 || next < 0) return;
        if (lines[i] === "\\ No newline at end of file") i++;
      }
    }
    if (i === start) return;
    files.set(path, lines.slice(start, i).join("\n"));
  }
  return files.size ? files : undefined;
}

function gitForPatch(database: DatabaseSync, scanId: string) {
  const scan = readScan(database, scanId);
  const scope = repositoryScope(database, scan.path, scan.decoder);
  if (
    !scope?.checkout ||
    scope.generation !== scan.generation ||
    scope.checkout.root !== scan.path
  )
    return;
  const { git } = scope.checkout;
  return (args: string[], bytes?: Buffer) =>
    checkoutGit(
      git,
      scan.path,
      args,
      {
        LC_ALL: "C",
        GIT_NO_REPLACE_OBJECTS: "1",
        GIT_OPTIONAL_LOCKS: "0",
        GIT_DIFF_OPTS: "",
      },
      bytes,
    );
}

export function validateNewPatch(
  database: DatabaseSync,
  scanId: string,
  patch: Buffer,
) {
  const files = modifications(patch);
  const git = gitForPatch(database, scanId);
  if (!files || !git) return false;
  const apply = ["apply", "--no-index", "--whitespace=nowarn"];
  const check = git([...apply, "--check", "--exclude=*", "-"], patch);
  if (check.status !== 0 || check.stderr.length) return false;
  const stats = git([...apply, "--numstat", "-z", "-"], patch);
  if (stats.status !== 0 || stats.stderr.length) return false;
  return stats.stdout.toString().split("\0").length === files.size + 1;
}

// For a clean Git base, prove the entire current tracked diff consists of
// exactly the reviewed hunks. Git must also accept their reverse. Other
// bases and ambiguous diff representations need Python's isolated replay.
export async function appliedDigest(
  database: DatabaseSync,
  scanId: string,
  current: Attempt,
) {
  if (current.base_content_digest !== cleanWorktreeDigest) return;
  const snapshot = await remediationCheckoutSnapshot(
    database,
    scanId,
    current.base_revision,
  );
  if (!snapshot) return;
  if (snapshot.digest === cleanWorktreeDigest)
    throw new Error(
      "The selected checkout is unchanged; apply the reviewed patch before recording it as applied.",
    );
  const git = gitForPatch(database, scanId);
  if (!git || !current.patch_path) return;
  const { directory } = readScan(database, scanId);
  const root = openScanReadRoot(directory, true);
  let bytes: Buffer;
  try {
    const file = root.openFile(
      trackingPortableRelativePath(current.patch_path, "Patch path"),
    );
    if (!file) return;
    bytes = await file.readAndClose();
    if ("sha256:" + hash("sha256", bytes) !== current.patch_digest)
      throw new Error("Patch digest does not match the scan-local patch file.");
  } finally {
    root.close();
  }

  const reviewed = modifications(bytes);
  if (!reviewed) return;
  // Conversion, index flags, symlinks and submodules complicate replay.
  const config = git([
    "config",
    "--get-regexp",
    "^(core\\.(autocrlf|eol)|apply\\.|filter\\.)",
  ]);
  if (config.status !== 1) return;
  // A whole-checkout snapshot can include untracked files. A tracked
  // diff alone cannot prove those additions belong to the reviewed patch.
  const extra = git(["ls-files", "--others", "--exclude-standard", "-z"]);
  if (extra.status !== 0 || extra.stdout.length) return;
  const index = git(["ls-files", "-v", "--stage", "-z"]);
  if (
    index.status !== 0 ||
    index.stdout
      .toString()
      .split("\0")
      .some((line) => line && !/^H 100(?:644|755) [0-9a-f]+ 0\t/u.test(line))
  )
    return;
  const paths = Buffer.from([...reviewed.keys()].join("\0") + "\0");
  const attrs = git(["check-attr", "-z", "--all", "--stdin"], paths);
  if (attrs.status !== 0 || attrs.stdout.length) return;
  const diff = git([
    "diff",
    "--no-ext-diff",
    "--no-textconv",
    "--no-color",
    "--binary",
    "--src-prefix=a/",
    "--dst-prefix=b/",
    "HEAD",
    "--",
  ]);
  if (diff.status !== 0) return;
  const actual = modifications(diff.stdout);
  if (!actual || actual.size !== reviewed.size) return;
  for (const [path, hunks] of reviewed) if (actual.get(path) !== hunks) return;
  const reverse = git(
    ["apply", "--reverse", "--whitespace=nowarn", "--check", "-"],
    bytes,
  );
  if (reverse.status !== 0 || reverse.stderr.length) return;
  const after = await remediationCheckoutSnapshot(
    database,
    scanId,
    current.base_revision,
  );
  return after?.digest === snapshot.digest ? snapshot.digest : undefined;
}
