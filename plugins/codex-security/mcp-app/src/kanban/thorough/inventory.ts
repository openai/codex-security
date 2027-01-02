import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { setImmediate } from "node:timers/promises";
import { promisify } from "node:util";
import { isWithin } from "../../trusted-executable.ts";
import type { Entry, Inventory, Plan } from "./contracts.ts";
import { leaves, rootTree } from "./git-tree.ts";
import { pinnedGit } from "./pinned-git.ts";
import { readPolicy } from "./read-policy.ts";
import { oid } from "./schemas.ts";
import { maxFileBytes, unsafeSourcePath } from "./snapshot-path.ts";

const decoder = new TextDecoder("utf8", { fatal: true, ignoreBOM: true });
export const digest = (v: unknown) =>
  createHash("sha256").update(JSON.stringify(v)).digest("hex");
const withinScope = (s: string, p: string) => p === s || p.startsWith(s + "/");
function scopes(input: string[]) {
  const paths = input.map((s) => s.replace(/\/$/, "").replace(/^\.\//, ""));
  for (const s of paths) {
    if (s !== "." && (unsafeSourcePath(s) || !s.isWellFormed()))
      throw Error("Expected a literal repository-relative scope.");
  }
  if (paths.includes(".")) return [];
  const unique = new Set(paths);
  return [...unique]
    .filter((p) => !paths.some((s) => s !== p && withinScope(s, p)))
    .sort();
}

function listing(bytes: Buffer, tree: string, scope: string[]) {
  const files: Entry[] = [],
    seen = new Set<string>(),
    matched = new Set<string>();
  const prefixes = scope.map((s) => Buffer.from(s));
  for (const { raw, mode, kind, hash } of leaves(bytes, tree)) {
    if (scope.length) {
      const i = prefixes.findIndex(
        (p) =>
          raw.equals(p) ||
          (raw[p.length] === 47 && raw.subarray(0, p.length).equals(p)),
      );
      if (i < 0) continue;
      matched.add(scope[i]);
    }
    const key = raw.toString("base64url");
    if (seen.has(key)) throw Error("Duplicate path in Git tree.");
    seen.add(key);
    const e: Entry = {
      key,
      path: raw.toString(),
      oid: hash,
      mode,
      size: 0,
      lines: 0,
      functions: [],
    };
    if (!Buffer.from(e.path).equals(raw)) {
      e.path = "[path bytes " + key + "]";
      e.unsupported = "Path is not valid UTF-8.";
    } else if (unsafeSourcePath(e.path))
      e.unsupported = "Path cannot safely be represented on this host.";
    else if (mode === "120000")
      e.unsupported = "Symbolic link. Target was not followed.";
    else if (mode === "160000")
      e.unsupported = "Submodule contents are outside this commit's tree.";
    else if (kind !== "blob" || !["100644", "100755"].includes(mode))
      e.unsupported = "Unsupported Git entry mode " + mode + ".";
    files.push(e);
  }
  for (const s of scope)
    if (!matched.has(s))
      throw Error("No entries at this commit under " + JSON.stringify(s));
  return files;
}
function verifyBlob(e: Entry, b: Buffer) {
  const hash = createHash(e.oid.length === 40 ? "sha1" : "sha256");
  hash.update("blob " + b.length + "\0").update(b);
  if (b.length !== e.size || hash.digest("hex") !== e.oid)
    throw Error(
      "Source does not match pinned blob for " + JSON.stringify(e.path),
    );
  return b;
}

// Read exact cat-file --batch frames without buffering the entire repository.
async function consume(
  stream: Readable,
  entries: Entry[],
  onFile: (e: Entry, b: Buffer) => Promise<void>,
) {
  const input = stream[Symbol.asyncIterator]();
  let buf: Buffer = Buffer.alloc(0);
  async function exact(n: number) {
    const chunks: Buffer[] = [];
    for (let rest = n; rest > 0;) {
      if (!buf.length) {
        const x = await input.next();
        if (x.done) throw Error("Truncated Git batch output.");
        buf = x.value;
      }
      const size = Math.min(rest, buf.length);
      chunks.push(buf.subarray(0, size));
      buf = buf.subarray(size);
      rest -= size;
    }
    return chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, n);
  }
  for (const e of entries) {
    const expected = Buffer.from(e.oid + " blob " + e.size + "\n");
    if (!(await exact(expected.length)).equals(expected))
      throw Error("Git did not return pinned blob " + e.oid);
    const body = verifyBlob(e, await exact(e.size));
    if ((await exact(1))[0] !== 10) throw Error("Missing Git frame separator.");
    await onFile(e, body);
  }
  if (buf.length || !(await input.next()).done)
    throw Error("Unexpected Git batch output.");
}

export async function inventory(options: {
  repo: string;
  withReader?: boolean;
  assumptionPolicy?: Plan["assumptionPolicy"] | null; // null reproduces a legacy digest.
  commit: string;
  scope?: string[];
  checkRead?: (path: string) => void;
  userContext?: string;
  signal?: AbortSignal;
}): Promise<Inventory> {
  const { signal, assumptionPolicy = "challenge-v1" } = options,
    scope = scopes(options.scope ?? []);
  const { check, reauthorize } = readPolicy(options.checkRead);
  check(resolve(options.repo));
  const repo = await realpath(options.repo),
    temp = await realpath(tmpdir());
  check(repo);
  if (isWithin(repo, temp))
    throw Error("Choose a temporary directory outside the target.");
  const cwd = await mkdtemp(join(temp, "thorough-")),
    root = join(cwd, "source");
  const dirs = new Set<string>([cwd]);
  const dispose = async () => {
    for (const p of dirs) await chmod(p, 0o700);
    await rm(cwd, { recursive: true, force: true });
    dirs.clear();
  };
  try {
    const tool = await pinnedGit(repo, options.commit, cwd, check, signal);
    const { args, spawnOpts } = tool;
    const git = async (...argv: string[]) =>
      (
        await promisify(execFile)(tool.executable, [...args, ...argv], {
          ...spawnOpts,
          maxBuffer: Infinity,
          encoding: "buffer",
        })
      ).stdout;
    const resolveOid = async (ref: string) =>
      oid.parse(
        (await git("rev-parse", "--verify", "--end-of-options", ref))
          .toString()
          .trim(),
      );
    const commit = await resolveOid(tool.expression),
      tree = rootTree(commit, await git("cat-file", "commit", commit));
    const files = listing(
      await git("ls-tree", "--full-tree", "-r", "-t", "-z", tree),
      tree,
      scope,
    );
    let n = 0;
    const checkedDirs = new Set<string>();
    for (const e of files) {
      if (++n % 256 === 0) await setImmediate();
      signal?.throwIfAborted();
      if (unsafeSourcePath(e.path)) continue;
      try {
        let p = repo;
        const parts = e.path.split("/");
        for (const [i, component] of parts.entries()) {
          p = join(p, component);
          if (!checkedDirs.has(p)) check(p);
          if (i < parts.length - 1) checkedDirs.add(p);
        }
      } catch {
        e.unsupported = "Parent read policy does not permit this path.";
      }
    }
    const blobs = files.filter((e) => !e.unsupported);
    if (blobs.length) {
      const info = await new Promise<string>((resolve, reject) => {
        const child = execFile(
          tool.executable,
          [...args, "cat-file", "--batch-check"],
          { ...spawnOpts, maxBuffer: Infinity },
          (err, out) => (err ? reject(err) : resolve(out)),
        );
        child.stdin!.on("error", reject);
        child.stdin!.end(blobs.map((e) => e.oid).join("\n") + "\n");
      });
      const rows = info.trimEnd().split("\n");
      if (rows.length !== blobs.length)
        throw Error("Incomplete Git blob listing.");
      blobs.forEach((e, i) => {
        if (rows[i] === e.oid + " missing") {
          e.unsupported = "Git blob is unavailable locally.";
          return;
        }
        const [oid, type, size] = rows[i].split(" ");
        if (oid !== e.oid || type !== "blob" || !/^\d+$/.test(size))
          throw Error("Invalid Git blob header.");
        e.size = Number(size);
        if (e.size > maxFileBytes)
          e.unsupported = "Blob exceeds the 8 MiB per-file review limit.";
      });
    }
    await mkdir(root);
    dirs.add(root);
    const { parseFunctions, parsePython } = await import("./functions.ts");
    let hasCitableSource = false;
    const write = async (e: Entry, bytes: Buffer) => {
      signal?.throwIfAborted();
      if (bytes.includes(0)) {
        e.unsupported = "Binary content.";
        return;
      }
      let text: string;
      try {
        text = decoder.decode(bytes);
      } catch {
        e.unsupported = "Blob is not valid UTF-8.";
        return;
      }
      if (/^version https:\/\/git-lfs.github.com\/spec\/v1\r?\n/.test(text)) {
        e.unsupported = "Git LFS pointer. External content was not fetched.";
        return;
      }
      let dir = root;
      try {
        for (const component of e.path.split("/").slice(0, -1)) {
          dir = join(dir, component);
          if (!dirs.has(dir)) {
            await mkdir(dir);
            dirs.add(dir);
          }
        }
        await writeFile(join(root, e.path), bytes, { flag: "wx", mode: 0o444 });
      } catch (err) {
        if (
          !["EEXIST", "ENOTDIR", "EINVAL", "ENAMETOOLONG"].includes(
            (err as NodeJS.ErrnoException).code ?? "",
          )
        )
          throw err;
        e.unsupported =
          "Path collision or unrepresentable filename in snapshot.";
        return;
      }
      hasCitableSource ||= /\S/.test(text);
      e.lines = text && !text.endsWith("\n") ? 1 : 0;
      for (let j = text.indexOf("\n"); j !== -1; j = text.indexOf("\n", j + 1))
        e.lines++;
      parseFunctions(e, text);
    };
    const wanted = files.filter((e) => !e.unsupported);
    if (wanted.length) {
      const child = spawn(
        tool.executable,
        [...args, "cat-file", "--batch"],
        spawnOpts,
      );
      let diagnostic = "";
      child.stderr
        .setEncoding("utf8")
        .on("data", (s) => (diagnostic = (diagnostic + s).slice(-8192)));
      const done = new Promise<void>((resolve, reject) => {
        child.once("error", reject);
        child.once("close", (code) =>
          code === 0
            ? resolve()
            : reject(Error(diagnostic || "Git object reader failed.")),
        );
      });
      const tasks = [
        done,
        pipeline(Readable.from(wanted.map((e) => e.oid + "\n")), child.stdin),
        consume(child.stdout, wanted, write),
      ];
      try {
        await Promise.all(tasks);
      } catch (err) {
        child.kill();
        await Promise.allSettled(tasks);
        throw err;
      }
    }
    await rm(tool.gitdir, { recursive: true });
    await parsePython(cwd, tool.resolvePython, files, signal);
    const identity = {
      version: 1 as const,
      evidencePolicy: "source-delivery-v1" as const,
      ...(assumptionPolicy && { assumptionPolicy }),
      repo,
      commit,
      tree,
      scope,
      ...(options.userContext !== undefined
        ? { userContext: options.userContext }
        : {}),
      fileCount: files.length,
    };
    const hash = createHash("sha256").update(JSON.stringify(identity));
    for (const e of files) hash.update("\n" + JSON.stringify(e));
    signal?.throwIfAborted();
    const inv: Inventory = {
      plan: { ...identity, digest: hash.digest("hex") },
      files,
      hasCitableSource,
      workingDirectory: cwd,
      reauthorize,
      dispose,
    };
    if (options.withReader) {
      const { indexSnapshot, indexName } = await import("./snapshot-index.ts");
      await indexSnapshot(inv, signal ?? new AbortController().signal);
      await chmod(join(cwd, indexName), 0o400);
    }
    for (const dir of dirs) await chmod(dir, 0o500);
    return inv;
  } catch (err) {
    await dispose();
    throw err;
  }
}

/** Read only paths admitted to the private snapshot. */
export async function source(inv: Inventory, e: Entry) {
  if (e.unsupported) throw Error("Unsupported source entry.");
  const path = join(inv.workingDirectory, "source", e.path);
  if (
    !isWithin(inv.workingDirectory, await realpath(path)) ||
    !(await lstat(path)).isFile()
  )
    throw Error("Snapshot path changed.");
  return verifyBlob(e, await readFile(path));
}
