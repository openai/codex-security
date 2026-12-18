import {
  lstat,
  mkdir,
  readFile,
  readdir,
  realpath,
  writeFile,
} from "node:fs/promises";
import { basename, dirname, join, parse, resolve } from "node:path";
import { devNull } from "node:os";
import { resolveTrustedExecutable } from "../../trusted-executable.ts";

type Check = (path: string) => void;
const hash = /^(?:[a-f\d]{40}|[a-f\d]{64})$/i;
const decode = (b: Buffer) =>
  new TextDecoder("utf8", { fatal: true, ignoreBOM: true }).decode(b);
const pathLine = (s: string) => s.replace(/\r?\n$/, "");
async function stat(path: string, check: Check) {
  check(path);
  try {
    const s = await lstat(path);
    if (s.isSymbolicLink())
      throw Error("Unsupported link in Git metadata at " + path);
    check(await realpath(path));
    return s;
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
  }
}
async function read(path: string, check: Check) {
  const s = await stat(path, check);
  if (!s) return;
  if (!s.isFile()) throw Error("Expected regular Git metadata file at " + path);
  return decode(await readFile(path));
}

function pointer(root: string, value: string) {
  const path = resolve(root, value);
  // A gitfile must not initiate a connection to an untrusted SMB share.
  if (
    process.platform === "win32" &&
    path.startsWith("\\\\") &&
    parse(path).root.toLowerCase() !== parse(root).root.toLowerCase()
  )
    throw Error("Git metadata points to an external share or device.");
  return path;
}

// The expected path has already passed stat(). Accept a registered backlink
// through a directory alias only after authorizing that spelling as well.
async function pointsTo(path: string, expected: string, check: Check) {
  if (path === expected) return true;
  if (!(await stat(path, check))) return false;
  return (await realpath(path)) === (await realpath(expected));
}

// Support ordinary repositories, bare repositories and registered linked worktrees.
// Don't let a gitfile silently redirect a scan to an unrelated private repository.
async function metadata(repo: string, check: Check) {
  const marker = join(repo, ".git"),
    info = await stat(marker, check);
  if (!info || info.isDirectory()) {
    const dir = info ? marker : repo;
    if (!(await stat(join(dir, "HEAD"), check))?.isFile())
      throw Error("Expected a Git repository root.");
    if (await stat(join(dir, "commondir"), check))
      throw Error("Unexpected Git commondir.");
    return { dir, common: dir };
  }
  const line = pathLine((await read(marker, check)) ?? "");
  if (!line.startsWith("gitdir: ")) throw Error("Invalid gitfile.");
  const dir = pointer(repo, line.slice(8));
  if (basename(dirname(dir)) !== "worktrees")
    throw Error("Unsupported external Git directory.");
  const common = dirname(dirname(dir));
  // Check the registered backlink as well as the forward reference.
  for (const p of [common, dirname(dir), dir])
    if (!(await stat(p, check))?.isDirectory())
      throw Error("Invalid linked worktree metadata.");
  const parent = await read(join(dir, "commondir"), check);
  const back = await read(join(dir, "gitdir"), check);
  if (
    !parent ||
    !(await pointsTo(pointer(dir, pathLine(parent)), common, check)) ||
    !back ||
    !(await pointsTo(pointer(dir, pathLine(back)), marker, check))
  )
    throw Error("Unregistered linked worktree.");
  return { dir, common };
}

async function revision(
  dir: string,
  common: string,
  input: string,
  check: Check,
) {
  if (await stat(join(common, "reftable"), check))
    throw Error("Reftable repositories are unsupported.");
  const syntax = /^([^~^]+)((?:[~^]\d*)*)$/.exec(input);
  if (!syntax)
    throw Error(
      "Use a full commit ID, HEAD, or a named ref with optional ancestry.",
    );
  const [, name, suffix] = syntax;
  let packed: Map<string, string> | undefined;
  async function resolveRef(
    name: string,
    visited = new Set<string>(),
  ): Promise<string | undefined> {
    if (hash.test(name)) return name.toLowerCase();
    if (visited.has(name)) throw Error("Symbolic ref cycle.");
    visited.add(name);
    if (
      name !== "HEAD" &&
      (!name.startsWith("refs/") ||
        /[\x00-\x20:\\<>|?*"\x7f]/.test(name) ||
        name.split("/").some((p) => !p || p.startsWith(".") || p.endsWith(".")))
    )
      throw Error("Invalid Git ref.");
    let root = name === "HEAD" ? dir : common;
    // No symlinked ref directories. A missing loose ref may be packed.
    for (const component of name.split("/").slice(0, -1)) {
      root = join(root, component);
      await stat(root, check);
    }
    let value = (
      await read(join(name === "HEAD" ? dir : common, name), check)
    )?.trim();
    if (value?.startsWith("ref: ")) return resolveRef(value.slice(5), visited);
    if (value === undefined) {
      if (!packed) {
        packed = new Map();
        for (const line of (
          (await read(join(common, "packed-refs"), check)) ?? ""
        ).split("\n")) {
          const space = line.indexOf(" ");
          if (space > 0 && hash.test(line.slice(0, space)))
            packed.set(line.slice(space + 1), line.slice(0, space));
        }
      }
      value = packed.get(name);
    }
    if (value !== undefined && !hash.test(value))
      throw Error("Malformed Git ref.");
    return value?.toLowerCase();
  }
  const names =
    name === "HEAD" || name.startsWith("refs/") || hash.test(name)
      ? [name]
      : ["refs/heads/", "refs/tags/", "refs/remotes/"].map(
          (prefix) => prefix + name,
        );
  const ids = [];
  for (const n of names) {
    const oid = await resolveRef(n);
    if (oid) ids.push(oid);
  }
  if (ids.length !== 1)
    throw Error(
      "Missing or ambiguous revision. Use an explicit ref or full commit ID.",
    );
  return { oid: ids[0], expression: ids[0] + suffix + "^{commit}" };
}

async function checkObjects(root: string, check: Check, signal?: AbortSignal) {
  const visit = async (path: string): Promise<void> => {
    signal?.throwIfAborted();
    const s = await stat(path, check);
    if (!s || (!s.isFile() && !s.isDirectory()))
      throw Error("Invalid Git object store.");
    if (!s.isDirectory()) return;
    for (const raw of await readdir(path, { encoding: "buffer" })) {
      const name = decode(raw);
      if (/^alternates[ .]*$/i.test(name))
        throw Error("Alternate Git object stores are unsupported.");
      await visit(join(path, name));
    }
  };
  await visit(root);
  if (await stat(join(root, "info", "alternates"), check))
    throw Error("Alternate Git object stores are unsupported.");
}

export async function pinnedGit(
  repo: string,
  input: string,
  stage: string,
  check: Check,
  signal?: AbortSignal,
) {
  const { dir, common } = await metadata(repo, check);
  const { oid, expression } = await revision(dir, common, input, check);
  const objects = join(common, "objects");
  await checkObjects(objects, check, signal);
  // Git's pack and ref filenames are interpreted by Git itself. Do not use
  // target config/includes, replacement refs, commit graphs, multi-pack
  // indexes (which contain filenames), external transports or lazy fetching.
  const gitdir = join(stage, "reader");
  await mkdir(gitdir);
  for (const name of ["objects", "refs"]) await mkdir(join(gitdir, name));
  await writeFile(join(gitdir, "HEAD"), oid + "\n");
  if (oid.length === 64)
    await writeFile(
      join(gitdir, "config"),
      "[core]\nrepositoryformatversion=1\n[extensions]\nobjectFormat=sha256\n",
    );
  const env: NodeJS.ProcessEnv = {};
  for (const [name, value] of Object.entries(process.env))
    if (/^(PATH|SYSTEMROOT|WINDIR)$/i.test(name)) env[name] = value;
  // A linked checkout and the primary worktree share untrusted metadata.
  const primary =
    basename(common).toLowerCase() === ".git" ? dirname(common) : common;
  const trusted = (name: "git" | "python" | "python3") =>
    resolveTrustedExecutable(name, env, repo, primary);
  const tool = await trusted("git");
  if (!tool) throw Error("Trusted Git executable required.");
  return {
    executable: tool.executable,
    resolvePython: () =>
      trusted(process.platform === "win32" ? "python" : "python3"),
    expression,
    args: [
      "--no-pager",
      "--no-replace-objects",
      "--git-dir=" + gitdir,
      "-c",
      "core.commitGraph=false",
      "-c",
      "core.multiPackIndex=false",
    ],
    spawnOpts: {
      windowsHide: true,
      cwd: stage,
      signal,
      env: {
        ...tool.environment,
        GIT_OBJECT_DIRECTORY: objects,
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_CONFIG_GLOBAL: devNull,
        GIT_ALLOW_PROTOCOL: "",
        GIT_NO_LAZY_FETCH: "1",
        GIT_OPTIONAL_LOCKS: "0",
      },
    },
    gitdir,
  };
}
