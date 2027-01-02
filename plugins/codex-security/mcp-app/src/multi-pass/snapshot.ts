// Pin directories with chdir in a separate process. Only open changed files,
// and feed Git the checked handles rather than asking it to reopen their paths.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import type { BigIntStats } from "node:fs";

type Identity = Pick<BigIntStats, "dev" | "ino">;
const [source, metadata, device, inode, executable, hashLength] =
  process.argv.slice(2);
if (!source || !metadata || !device || !inode || !executable || !hashLength)
  throw new Error("Missing candidate export arguments.");

const flags =
  fs.constants.O_RDONLY |
  (fs.constants.O_NOFOLLOW || 0) |
  (fs.constants.O_NONBLOCK || 0);
const stat = (name: string) =>
  fs.lstatSync(name, { bigint: true, throwIfNoEntry: false });
const same = (a: Identity, b: Identity) =>
  a.dev === b.dev && a.ino === b.ino && a.ino !== 0n;

function changed(): never {
  throw new Error("Candidate checkout changed while exporting its patch.");
}

function checkDirectory(expected: Identity) {
  const current = stat(".");
  if (!current?.isDirectory() || !same(current, expected)) changed();
}

function git(args: string[], input?: number | Buffer | string) {
  const fd = typeof input === "number";
  const bytes = execFileSync(
    executable!,
    [
      "--no-replace-objects",
      "-c",
      "core.hooksPath=/dev/null",
      "-c",
      "core.fsmonitor=false",
      "--git-dir=" + metadata,
      "--work-tree=" + source,
      // When hashing a checked file handle, resolve --path attributes from
      // the worktree while keeping the private Git metadata.
      ...(fd ? ["-C", source!] : []),
      ...args,
    ],
    {
      cwd: metadata,
      windowsHide: true,
      maxBuffer: Infinity,
      stdio: [fd ? input : "pipe", "pipe", "pipe"],
      input: fd ? undefined : input,
    },
  );
  return new TextDecoder("utf8", { fatal: true, ignoreBOM: true }).decode(
    bytes,
  );
}

function nested(): never {
  throw new Error("The patch cannot export nested Git repositories.");
}

// With automatic line endings, Git leaves a file alone if its indexed version
// is text with CRLF. hash-object never reads the index, so check for that here.
function keepsCrlf(path: string) {
  if (!modes.has(path)) return false;
  // ls-files --eol also opens the file in the work tree. Point it away from the
  // checkout, so that it only reads the index.
  const indexed = git([
    "--work-tree=" + metadata,
    "--literal-pathspecs",
    "ls-files",
    "--eol",
    "-z",
    "--",
    path,
  ]);
  if (!/^i\/(?:crlf|mixed) /u.test(indexed)) return false;

  const query = ["check-attr", "-z", "--stdin", "text", "crlf", "eol"];
  const [, , text, , , crlf, , , eol] = git(
    ["-C", source!, ...query],
    path + "\0",
  ).split("\0");
  // Git falls back to the legacy crlf attribute and then core.autocrlf
  // when text has no recognized value. Only lf and crlf set an explicit eol.
  for (const setting of [text, crlf]) {
    if (setting === "auto") return true;
    if (setting === "set" || setting === "unset" || setting === "input")
      return false;
  }
  return eol !== "lf" && eol !== "crlf";
}

function blob(path: string, name: string, entry: BigIntStats) {
  if (entry.isSymbolicLink()) {
    const target = fs.readlinkSync(name, { encoding: "buffer" });
    return "120000 " + git(["hash-object", "-w", "--stdin"], target).trim();
  }
  if (!entry.isFile()) throw new Error("Unsupported candidate file: " + path);
  const input = fs.openSync(name, flags);
  try {
    const opened = fs.fstatSync(input, { bigint: true });
    if (!opened.isFile() || opened.ino !== entry.ino) changed();
    if (!same(opened, entry)) {
      // Windows can number the device differently for a path and a handle.
      const current = stat(name);
      if (process.platform !== "win32" || !current || !same(current, entry))
        changed();
      const reference = fs.openSync(name, flags);
      try {
        if (!same(opened, fs.fstatSync(reference, { bigint: true }))) changed();
      } finally {
        fs.closeSync(reference);
      }
    }
    const mode =
      modes.get(path) ?? (opened.mode & 0o100n ? "100755" : "100644");
    const keep = keepsCrlf(path);
    // These attributes take precedence over the checkout's own.
    if (keep) fs.writeFileSync(attributes, "* -text\n");
    const oid = git(
      [
        "hash-object",
        "-w",
        "--stdin",
        mode === "120000" ? "--no-filters" : "--path=" + path,
      ],
      input,
    ).trim();
    if (keep) fs.rmSync(attributes);
    const after = fs.fstatSync(input, { bigint: true });
    if (
      entry.size !== opened.size ||
      entry.mtimeNs !== opened.mtimeNs ||
      entry.ctimeNs !== opened.ctimeNs ||
      after.size !== opened.size ||
      after.mtimeNs !== opened.mtimeNs ||
      after.ctimeNs !== opened.ctimeNs
    )
      changed();
    return mode + " " + oid;
  } finally {
    fs.closeSync(input);
  }
}

function indexEntry(path: string, parts: string[], i = 0): string | undefined {
  const name = parts[i]!;
  const entry = stat(name);
  if (!entry) return;
  if (i === parts.length - 1) {
    if (entry.isDirectory()) return;
    const record = blob(path, name, entry);
    const current = stat(name);
    if (!current || !same(current, entry)) changed();
    return record;
  }
  // A missing parent or a replacement file removes the old tracked children.
  if (!entry.isDirectory()) return;
  const parent = stat(".")!;
  process.chdir(name);
  checkDirectory(entry);
  if (stat(".git")) nested();
  const result = indexEntry(path, parts, i + 1);
  process.chdir("..");
  checkDirectory(parent);
  return result;
}

const identity = { dev: BigInt(device), ino: BigInt(inode) };
process.chdir(source);
checkDirectory(identity);
// Git knows whether this checkout can represent an executable bit or a
// symlink. A regular file on disk can still represent either in the index.
const modes = new Map<string, string>();
const changedFiles = git([
  "diff-files",
  "--raw",
  "-z",
  "--no-renames",
  "--no-ext-diff",
  "--no-textconv",
]).split("\0");
for (let i = 0; i + 1 < changedFiles.length; i += 2)
  modes.set(changedFiles[i + 1]!, changedFiles[i]!.split(" ")[1]!);
const others = git(["ls-files", "--others", "--exclude-standard", "-z"]);
const attributes = metadata + "/info/attributes";
fs.mkdirSync(metadata + "/info", { recursive: true });
const removals: string[] = [];
const updates: string[] = [];
for (const path of [...modes.keys(), ...others.split("\0")]) {
  if (!path) continue;
  // Git reports an untracked repository as a single directory ending in /.
  if (path.endsWith("/")) nested();
  const parts = path.split("/");
  if (
    parts.some(
      (part) =>
        !part ||
        part === "." ||
        part === ".." ||
        part.toLowerCase() === ".git" ||
        (process.platform === "win32" && /[\\:]/u.test(part)),
    )
  )
    throw new Error("Unsafe candidate path: " + path);
  const record = indexEntry(path, parts);
  if (record) updates.push(record + "\t" + path + "\0");
  else
    removals.push("0 " + "0".repeat(Number(hashLength)) + "\t" + path + "\0");
}
checkDirectory(identity);
if (removals.length || updates.length)
  git(
    ["update-index", "-z", "--index-info"],
    removals.join("") + updates.join(""),
  );
