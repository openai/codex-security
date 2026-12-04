import { decodeUtf8 } from "./utf8";
import {
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
  writeFileSync,
  type Stats,
} from "node:fs";
import { spawnSync } from "node:child_process";
import { homedir, userInfo } from "node:os";
import {
  basename,
  dirname,
  isAbsolute,
  posix,
  resolve,
  sep,
  win32,
} from "node:path";
import { parseArgs } from "node:util";
import { decodeGitPath, git } from "./inventory-git";
import {
  ancestors,
  inside as relativeScope,
  sameFile,
} from "./inventory-paths";
import {
  decodePosixBytes,
  encodePosixPath,
  resolvePosixPath,
} from "./posix-path";

const windows = process.platform === "win32";
const encodePath = (path: string) =>
  windows ? Buffer.from(path, "utf8") : encodePosixPath(path);
const decodePath = (path: Buffer) =>
  windows ? path.toString("utf8") : decodePosixBytes(path);

// libuv before 1.50 miscalculates the UTF-16 length for U+10000, and
// before 1.52 asserts on U+10FFFF. Pass the equivalent pair of WTF-8
// code units at the fs boundary so either filename keeps its exact spelling.
const [uvMajor, uvMinor = 0] = process.versions.uv.split(".").map(Number);
const endpoint = uvMinor < 50 ? /([\u{10000}\u{10ffff}])/u : /(\u{10ffff})/u;

export function windowsPathForFs(path: Buffer | string): Buffer | string {
  if (!windows || uvMajor !== 1 || uvMinor >= 52) return path;
  const text = path.toString();
  if (!endpoint.test(text)) return path;
  return Buffer.concat(
    text.split(endpoint).map((part) => {
      if (part === "\u{10000}") return Buffer.from("eda080edb080", "hex");
      if (part === "\u{10ffff}") return Buffer.from("edafbfedbfbf", "hex");
      return Buffer.from(part);
    }),
  );
}

export function parsedPath(value: string): string {
  if (!windows) return value || ".";
  const root = win32.parse(value).root.replaceAll("/", "\\");
  const parts = value
    .slice(root.length)
    .split(/[/\\]/u)
    .filter((part) => part !== "" && part !== ".");
  if (!root && win32.parse(parts[0] ?? "").root) parts.unshift(".");
  return root + parts.join(sep) || ".";
}

export function resolvedPath(path: Buffer, strict = true): Buffer {
  if (!windows) return resolvePosixPath(path, strict);
  const absolute = win32.resolve(decodePath(path));
  try {
    return encodePath(realpathSync.native(windowsPathForFs(absolute)));
  } catch (error) {
    const parent = dirname(absolute);
    if (
      strict ||
      parent === absolute ||
      (error as NodeJS.ErrnoException).code !== "ENOENT"
    )
      throw error;
    return appendPath(
      resolvedPath(encodePath(parent), false),
      encodePath(basename(absolute)),
    );
  }
}

function namedHome(username: string): string | undefined {
  try {
    const account = userInfo({ encoding: "buffer" });
    if (decodePosixBytes(account.username) === username)
      return decodePosixBytes(account.homedir);
  } catch {
    // The current UID may have no account entry in a container.
  }
  // For ~other, query the system account database from outside the repository.
  const mac = process.platform === "darwin";
  // Numeric getent keys select a UID instead of the requested login name.
  if (username.isWellFormed() && (mac || !/^\d+$/u.test(username))) {
    const options = { cwd: "/", env: { PATH: "/usr/bin:/bin" } };
    const result = mac
      ? spawnSync(
          "/usr/bin/dscacheutil",
          ["-q", "user", "-a", "name", username],
          options,
        )
      : spawnSync("/usr/bin/getent", ["--", "passwd", username], options);
    if (result.status === 0) {
      const record = decodePosixBytes(result.stdout);
      return mac ? /^dir: (.*)$/mu.exec(record)?.[1] : record.split(":")[5];
    }
    if ((result.error as NodeJS.ErrnoException)?.code !== "ENOENT") return;
  }
  // Minimal containers can ship a passwd file without getent.
  return decodePosixBytes(readFileSync("/etc/passwd"))
    .split("\n")
    .find((line) => line.split(":", 1)[0] === username)
    ?.split(":")[5];
}

export function expandHome(
  path: string,
  posixHome: string | undefined,
): string {
  if (!path.startsWith("~")) return path;
  if (process.platform === "win32") {
    // path.join('C:', 'name') is rooted; 'C:.' keeps it drive-relative.
    const joinHome = (home: string, child: string) =>
      win32.join(
        home.length === 2 && home[1] === ":" ? `${home}.` : home,
        child,
      );
    const separator = path.search(/[/\\]/u);
    const end = separator === -1 ? path.length : separator;
    const username = path.slice(1, end);
    const currentUsername = process.env.USERNAME;
    let home = process.env.USERPROFILE;
    const homePath = process.env.HOMEPATH;
    if (home === undefined && homePath !== undefined) {
      home = `${process.env.HOMEDRIVE ?? ""}${homePath}`;
    }
    if (home === undefined)
      throw new Error("Could not determine home directory.");
    // node:path recognizes share roots in ordinary UNC paths, not extended UNC.
    const namespacedUnc = home.slice(0, 8).toUpperCase() === "\\\\?\\UNC\\";
    if (namespacedUnc) home = `\\\\${home.slice(8)}`;
    if (username !== "" && username !== currentUsername) {
      if (currentUsername !== win32.parse(home).base) {
        throw new Error("Could not determine home directory.");
      }
      home = joinHome(win32.dirname(home), username);
    }
    if (home.startsWith("~"))
      throw new Error("Could not determine home directory.");
    const expanded = joinHome(
      home,
      separator === -1 ? "" : path.slice(end + 1),
    );
    return namespacedUnc ? win32.toNamespacedPath(expanded) : expanded;
  }
  if (path === "~" || path.startsWith("~/")) {
    const home = (posixHome ?? homedir()).replace(/\/+$/u, "");
    if (home.startsWith("~"))
      throw new Error("Could not determine home directory.");
    return home + path.slice(1) || "/";
  }
  const separator = path.indexOf("/");
  const end = separator === -1 ? path.length : separator;
  const directory = namedHome(path.slice(1, end));
  if (directory === undefined)
    throw new Error("Could not determine home directory.");
  const home = directory.replace(/\/+$/u, "");
  if (home.startsWith("~"))
    throw new Error("Could not determine home directory.");
  return home + path.slice(end) || "/";
}

function appendPath(directory: Buffer, name: Buffer): Buffer {
  const separator = encodePath(sep);
  return Buffer.concat(
    directory.subarray(-separator.length).equals(separator)
      ? [directory, name]
      : [directory, separator, name],
  );
}

function parentDirectory(path: Buffer): Buffer {
  if (process.platform === "win32")
    return encodePath(dirname(decodePath(path)));
  const separator = path.lastIndexOf(0x2f);
  return separator === -1
    ? Buffer.from(".")
    : path.subarray(0, Math.max(1, separator));
}

export function windowsRelativePath(
  path: Buffer,
  root: Buffer,
  allowMissing = false,
): Buffer | undefined {
  const rootIdentity = statSync(windowsPathForFs(root), { bigint: true });
  const parts: string[] = [];
  let current = path;
  while (true) {
    try {
      const identity = statSync(windowsPathForFs(current), { bigint: true });
      if (
        identity.dev === rootIdentity.dev &&
        identity.ino === rootIdentity.ino
      )
        return encodePath(parts.reverse().join("\\"));
    } catch (error) {
      if (!allowMissing || (error as NodeJS.ErrnoException).code !== "ENOENT")
        throw error;
    }
    const parent = parentDirectory(current);
    if (parent.equals(current)) return undefined;
    parts.push(basename(decodePath(current)));
    current = parent;
  }
}

function inside(path: Buffer, root: Buffer, label: string): Buffer {
  if (process.platform === "win32") {
    const result = windowsRelativePath(path, root);
    if (result !== undefined) return result;
  } else {
    if (path.equals(root)) return Buffer.alloc(0);
    const prefix = appendPath(root, Buffer.alloc(0));
    if (path.subarray(0, prefix.length).equals(prefix)) {
      return path.subarray(prefix.length);
    }
  }
  throw new Error(`${label} is outside the scan root: ${decodePath(path)}`);
}

function resolveRoot(repo: string, posixHome: string | undefined): Buffer {
  const expanded = encodePath(parsedPath(expandHome(repo, posixHome)));
  let root: Buffer;
  try {
    root = resolvedPath(expanded);
  } catch {
    throw new Error(`scan root does not exist: ${repo}`);
  }
  if (!statSync(root).isDirectory()) {
    throw new Error(`scan root is not a directory: ${decodePath(root)}`);
  }
  return root;
}

function fileStat(path: Buffer): Stats | undefined {
  try {
    return statSync(path);
  } catch (error) {
    if (
      ["ENOENT", "ENOTDIR", "ELOOP"].includes(
        (error as NodeJS.ErrnoException).code ?? "",
      )
    ) {
      return undefined;
    }
    throw error;
  }
}

function asciiJson(value: string): string {
  return JSON.stringify(value).replace(
    /[\u007f-\uffff]/g,
    (character) =>
      `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}

function directoryEntries(directory: Buffer) {
  return readdirSync(directory, {
    encoding: "buffer",
    withFileTypes: true,
  }).flatMap((entry) => {
    // Some Node-compatible runtimes return names without their types.
    if (!(entry instanceof Uint8Array)) return [entry];
    const name = Buffer.from(entry);
    let metadata;
    try {
      metadata = lstatSync(appendPath(directory, name));
    } catch (error) {
      if (
        ["ENOENT", "ENOTDIR"].includes(
          (error as NodeJS.ErrnoException).code ?? "",
        )
      )
        return [];
      throw error;
    }
    return [
      {
        name,
        isDirectory: () => metadata.isDirectory(),
        isSymbolicLink: () => metadata.isSymbolicLink(),
      },
    ];
  });
}

function listSecurityMd(repo: string, posixHome: string | undefined): string[] {
  const root = resolveRoot(repo, posixHome);
  const policies: string[] = [];
  function walk(directory: Buffer, prefix: string): void {
    const entries = directoryEntries(directory);
    for (const listedEntry of entries) {
      const bytes = listedEntry.name;
      const name = decodePath(bytes);
      if (name === ".git") continue;
      const path = appendPath(directory, bytes);
      const source = prefix === "" ? name : `${prefix}/${name}`;
      const listedDirectory =
        listedEntry.isDirectory() && !listedEntry.isSymbolicLink();
      if (!listedDirectory && name !== "SECURITY.md") continue;
      let entry;
      try {
        entry = lstatSync(path, { throwIfNoEntry: listedDirectory });
      } catch (error) {
        if (
          listedDirectory ||
          !["ENOENT", "ENOTDIR"].includes(
            (error as NodeJS.ErrnoException).code ?? "",
          )
        )
          throw error;
      }
      if (entry === undefined) continue;
      if (listedDirectory && !entry.isDirectory()) continue;
      if (entry.isDirectory()) {
        walk(path, source);
      } else if (
        name === "SECURITY.md" &&
        (entry.isFile() || entry.isSymbolicLink())
      ) {
        // Directory links, including junctions named SECURITY.md, are not policies.
        if (entry.isSymbolicLink() && fileStat(path)?.isDirectory()) continue;
        policies.push(source);
      }
    }
  }
  walk(root, "");
  return policies.sort();
}

function policySection(
  source: string,
  bytes: Buffer,
  displayedPath = source,
): string[] {
  let content: string;
  try {
    content = decodeUtf8(bytes);
  } catch {
    throw new Error(`SECURITY.md is not valid UTF-8: ${displayedPath}`);
  }
  // Match Python's whitespace-only guidance without discarding a UTF-8 BOM.
  if (/^[\p{White_Space}\u001c-\u001f]*$/u.test(content)) return [];
  const section = `## SECURITY.md source: ${asciiJson(source)}\n\n${content}`;
  return [section.endsWith("\n") ? section : section + "\n"];
}

function revisionPolicyPaths(root: string, scope: string) {
  if (isAbsolute(scope)) {
    // Find the checkout through its physical or aliased spelling. Below it,
    // use the requested path even if HEAD deleted it or replaced it with a link.
    const prefix = [...ancestors(scope)]
      .reverse()
      .find((dir) => sameFile(root, dir));
    if (!prefix) throw new Error(`Scope must be inside repo: ${scope}`);
    scope = "." + sep + scope.slice(prefix.length);
  }
  const path = relativeScope(root, resolve(root, scope));
  return [...ancestors(path)]
    .reverse()
    .map((dir) => posix.join(dir, "SECURITY.md"));
}

async function revisionGuidance(
  repo: string,
  revision: string,
  scope: string | undefined,
  posixHome: string | undefined,
): Promise<string> {
  const root = decodePath(resolveRoot(repo, posixHome));
  const paths =
    scope === undefined
      ? []
      : revisionPolicyPaths(root, expandHome(scope, posixHome));
  async function readGit(args: string[]) {
    const result = await git(root, ["--no-replace-objects", ...args]);
    if (result.status !== 0)
      throw new Error(
        `could not read SECURITY.md at ${revision}: ${result.stderr.trim() || "Git unavailable"}`,
      );
    return result.stdout;
  }
  const commit = revision.toLowerCase();
  if (
    !/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u.test(commit) ||
    (await readGit(["rev-parse", "--verify", commit + "^{commit}"]))
      .toString("ascii")
      .trim() !== commit
  )
    throw new Error("the policy revision must be a full Git commit ID");
  const tree = await readGit(["ls-tree", "-rz", commit, "--", ...paths]);
  const blobs = new Map<string, string>();
  for (const record of decodeGitPath(tree).split("\0")) {
    const match = /^100(?:644|755) blob ([0-9a-f]+)\t([\s\S]+)$/u.exec(record);
    if (match && posix.basename(match[2]!) === "SECURITY.md")
      blobs.set(match[2]!, match[1]!);
  }
  if (scope === undefined)
    return `[${[...blobs.keys()].sort().map(asciiJson).join(", ")}]\n`;
  const sections = [];
  for (const path of paths) {
    const oid = blobs.get(path);
    if (oid === undefined) continue;
    sections.push(
      ...policySection(path, await readGit(["cat-file", "blob", oid])),
    );
  }
  return sections.join("\n");
}

export function resolveSecurityMd(
  repo: string,
  scope: string,
  posixHome: string | undefined,
  { requireResolvedLinks = false }: { requireResolvedLinks?: boolean } = {},
): string {
  const root = resolveRoot(repo, posixHome);
  const expandedScope = parsedPath(expandHome(scope, posixHome));
  let requestedScope: Buffer;
  if (windows) {
    requestedScope = encodePath(win32.resolve(decodePath(root), expandedScope));
  } else {
    requestedScope = expandedScope.startsWith("/")
      ? encodePosixPath(expandedScope)
      : appendPath(root, encodePosixPath(expandedScope));
  }
  let resolvedScope: Buffer;
  try {
    resolvedScope = resolvedPath(requestedScope);
  } catch {
    throw new Error(`scan scope does not exist: ${decodePath(requestedScope)}`);
  }
  inside(resolvedScope, root, "scan scope");
  const targetDirectory = statSync(resolvedScope).isDirectory()
    ? resolvedScope
    : parentDirectory(resolvedScope);
  const directories = [targetDirectory];
  let current = targetDirectory;
  while (inside(current, root, "scan scope").length !== 0) {
    current = parentDirectory(current);
    directories.unshift(current);
  }

  const sections: string[] = [];
  for (const directory of directories) {
    const policy = appendPath(directory, encodePath("SECURITY.md"));
    const metadata = fileStat(policy);
    if (!metadata && requireResolvedLinks) {
      // A dangling or looping link is present guidance with unknown content.
      // Ordinary policy lookup keeps its existing missing-file behavior.
      let entry;
      try {
        entry = lstatSync(policy, { throwIfNoEntry: false });
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
      if (entry)
        throw new Error(`Could not resolve SECURITY.md: ${decodePath(policy)}`);
    }
    if (!metadata?.isFile()) continue;
    const resolvedPolicy = resolvedPath(policy);
    inside(resolvedPolicy, root, "SECURITY.md");
    const bytes = readFileSync(resolvedPolicy);
    const source = decodePath(inside(policy, root, "SECURITY.md"))
      .split(sep)
      .join("/");
    sections.push(...policySection(source, bytes, decodePath(policy)));
  }
  return sections.join("\n");
}

export async function resolveSecurityMdCommand(
  args: string[],
  posixHome = process.env.HOME,
): Promise<number> {
  try {
    const { values } = parseArgs({
      args,
      options: {
        repo: { type: "string" },
        revision: { type: "string" },
        list: { type: "boolean" },
        scope: { type: "string" },
        out: { type: "string", default: "-" },
        help: { type: "boolean", short: "h" },
      },
    });
    if (values.help) {
      console.log(
        "Concatenate the SECURITY.md files that apply to a scan path.\n\n" +
          "Usage: launch_codex_security_mcp[.cmd] --helper resolve-security-md --repo PATH [--revision COMMIT] [--list | --scope PATH] [--out PATH]\n\n" +
          "--out PATH  output path, or - for stdout (default: -)",
      );
      return 0;
    }
    if (values.repo === undefined) throw new Error("--repo is required");
    if (values.list && values.scope !== undefined) {
      throw new Error("--list cannot be combined with --scope");
    }
    if (!values.list && values.scope === undefined) {
      throw new Error("--scope is required unless --list is specified");
    }
    const repo = parsedPath(values.repo);
    const revision = process.env.CODEX_SECURITY_POLICY_BASE ?? values.revision;
    if (
      values.revision !== undefined &&
      values.revision.toLowerCase() !== revision?.toLowerCase()
    )
      throw new Error("policy revision differs from the scan's bound base");
    const guidance =
      revision !== undefined
        ? await revisionGuidance(repo, revision, values.scope, posixHome)
        : values.list
          ? `[${listSecurityMd(repo, posixHome).map(asciiJson).join(", ")}]\n`
          : resolveSecurityMd(repo, parsedPath(values.scope!), posixHome);
    const outputPath = parsedPath(values.out);
    if (outputPath === "-") {
      process.stdout.write(Buffer.from(guidance, "utf8"));
    } else {
      const output = encodePath(outputPath);
      mkdirSync(parentDirectory(output), { recursive: true });
      writeFileSync(
        output,
        windows ? guidance.replace(/\n/g, "\r\n") : guidance,
      );
    }
  } catch (error) {
    console.error(`resolve-security-md: error: ${(error as Error).message}`);
    return 2;
  }
  return 0;
}
