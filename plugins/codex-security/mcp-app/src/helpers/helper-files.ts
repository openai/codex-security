import { randomBytes } from "node:crypto";
import {
  closeSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, sep } from "node:path";
import { fileURLToPath } from "node:url";
import {
  decodePosixBytes,
  encodePosixPath,
  normalizePosixPath,
  resolvePosixPath,
} from "./posix-path.ts";
import { escapeControls } from "./json.ts";
import {
  parsedPath,
  resolvedPath,
  windowsPathForFs,
} from "./resolve-security-md.ts";
import { decodeUtf8 } from "./utf8.ts";

// The packaged helper replaces import.meta.url with its CommonJS filename.
export function defaultPluginRoot() {
  const file = import.meta.url.startsWith("file:")
    ? fileURLToPath(import.meta.url)
    : import.meta.url;
  return dirname(dirname(file));
}

export function filesystemErrorMessage(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  // Keep terminal controls in filesystem diagnostics escaped.
  return error instanceof Error && "errno" in error
    ? escapeControls(message)
    : message;
}

export function normalizePath(path: string): string {
  if (process.platform === "win32") return parsedPath(path);
  return normalizePosixPath(path);
}

// Preserve link/.. until the OS resolves the parent directory.
export const append = (parent: string, child: string) =>
  `${parent || "."}${parent.endsWith(sep) ? "" : sep}${child}`;

export const fsPath = (path: string) =>
  process.platform === "win32" ? windowsPathForFs(path) : encodePosixPath(path);

export function resolvedPathText(path: string, strict = true): string {
  if (process.platform === "win32")
    return resolvedPath(Buffer.from(path), strict).toString();
  return decodePosixBytes(resolvedPath(encodePosixPath(path), strict));
}

export function resolvedStoragePath(
  path: string,
  kind: "directory" | "snapshot",
) {
  if (process.platform === "win32") return resolvedPathText(path, false);
  if (kind === "directory") path = normalizePosixPath(path);
  return decodePosixBytes(resolvePosixPath(encodePosixPath(path), false, kind));
}

// child_process.spawnSync serializes process.env through UTF-8, which loses
// undecodable bytes before a child can read them. Omitting envPairs from
// Node's built-in spawn request lets the child inherit the OS environment.
function inheritedMacValue(name: string): Buffer | undefined {
  const node = process as NodeJS.Process & {
    binding(name: "spawn_sync"): {
      spawn(options: object): { status: number | null; output?: Buffer[] };
    };
  };
  const result = node.binding("spawn_sync").spawn({
    file: "/usr/bin/printenv",
    args: ["printenv", name],
    cwd: "/",
    stdio: [
      { type: "ignore" },
      { type: "pipe", readable: false, writable: true },
      { type: "ignore" },
    ],
  });
  if (result.status === 0) return result.output?.[1]?.subarray(0, -1);
}

function inheritedLinuxValue(name: string): Buffer | undefined {
  // Latin-1 maps each byte to one character while we split the entries.
  const prefix = Buffer.from(name + "=").toString("latin1");
  const entry = readFileSync("/proc/self/environ", "latin1")
    .split("\0")
    .find((entry) => entry.startsWith(prefix));
  if (entry !== undefined)
    return Buffer.from(entry.slice(prefix.length), "latin1");
}

// Child processes get UTF-8 strings. Carry the original bytes privately only
// for inherited profile paths that would otherwise name a different file.
const rawProfile = "_CODEX_SECURITY_RAW_";
const profileKeys = [
  "HOME",
  "CODEX_HOME",
  "CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH",
  "CODEX_SQLITE_HOME",
  "CODEX_STATE_DB",
];
export function preserveProfilePaths(env: NodeJS.ProcessEnv) {
  for (const name of profileKeys) {
    const value = env[name];
    delete env[rawProfile + name];
    if (!value?.includes("\ufffd") || value !== process.env[name]) continue;
    const original = environmentValue(name);
    if (original && !original.isWellFormed())
      env[rawProfile + name] = encodePosixPath(original).toString("base64");
  }
}

export function environmentValue(name: string): string | undefined {
  const value = process.env[name];
  if (!value?.includes("\ufffd")) return value;
  // A replacement character can also be literal. Only recover bytes
  // that decode to the value observed by this caller.
  const inherited =
    profileKeys.includes(name) && process.env[rawProfile + name];
  let original: Buffer | undefined;
  if (inherited) original = Buffer.from(inherited, "base64");
  else if (process.platform === "linux") original = inheritedLinuxValue(name);
  else if (process.platform === "darwin") original = inheritedMacValue(name);
  return original?.toString() === value ? decodePosixBytes(original) : value;
}

export function isMissingPathError(error: unknown): boolean {
  return ["ENOENT", "ENOTDIR", "ELOOP"].includes(
    (error as NodeJS.ErrnoException).code ?? "",
  );
}

export function readFile(path: string | number): Buffer {
  return readFileSync(typeof path === "number" ? path : fsPath(path));
}

export function loadScopes(path: string): string[] {
  let scopes: unknown;
  try {
    scopes = JSON.parse(decodeUtf8(readFile(path)));
  } catch {
    throw new Error(`Unable to read scopes file: ${path}`);
  }
  if (
    !Array.isArray(scopes) ||
    !scopes.length ||
    scopes.some((scope: unknown) => typeof scope !== "string" || !scope)
  )
    throw new Error(
      `Scopes file must contain a non-empty JSON string array: ${path}`,
    );
  return scopes as string[];
}

export function* readChunks(
  path: string,
  label?: string,
  size = 64 * 1024,
): Iterable<Buffer> {
  let descriptor: number | undefined;
  try {
    descriptor = openSync(fsPath(path), "r");
    while (true) {
      const chunk = Buffer.allocUnsafe(size);
      const length = readSync(descriptor, chunk, 0, chunk.length, null);
      if (length === 0) return;
      yield chunk.subarray(0, length);
    }
  } catch (error) {
    if (label !== undefined && isMissingPathError(error))
      throw new Error(`${label} missing: ${path}`);
    throw error;
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

export function* readUtf8Lines(path: string, label?: string): Iterable<string> {
  let parts: Buffer[] = [];
  let skipLineFeed = false;
  for (const chunk of readChunks(path, label)) {
    let start = skipLineFeed && chunk[0] === 10 ? 1 : 0;
    skipLineFeed = false;
    for (let index = start; index < chunk.length; index++) {
      const byte = chunk[index];
      if (byte !== 10 && byte !== 13) continue;
      parts.push(chunk.subarray(start, index));
      yield decodeUtf8(parts.length === 1 ? parts[0]! : Buffer.concat(parts));
      parts = [];
      if (byte === 13) {
        if (chunk[index + 1] === 10) index++;
        else if (index + 1 === chunk.length) skipLineFeed = true;
      }
      start = index + 1;
    }
    if (start < chunk.length) parts.push(chunk.subarray(start));
  }
  if (parts.length)
    yield decodeUtf8(parts.length === 1 ? parts[0]! : Buffer.concat(parts));
}

export function mkdir(path: string): void {
  mkdirSync(fsPath(path), { recursive: true });
}

type Chunks = Iterable<Buffer | string>;

function writeChunks(descriptor: number, chunks: Chunks): void {
  try {
    for (const chunk of chunks) writeFileSync(descriptor, chunk);
  } finally {
    closeSync(descriptor);
  }
}

export function writeFile(path: string, chunks: Chunks): void {
  mkdir(dirname(path));
  writeChunks(openSync(fsPath(path), "w"), chunks);
}

export function replaceFile(path: string, chunks: Chunks): void {
  const parent = dirname(path);
  mkdir(parent);
  const temporary = fsPath(
    append(parent, "." + randomBytes(12).toString("base64url") + ".tmp"),
  );
  const descriptor = openSync(temporary, "wx", 0o600);
  try {
    writeChunks(descriptor, chunks);
    renameSync(temporary, fsPath(path));
  } catch (error) {
    try {
      rmSync(temporary, { force: true });
    } catch (cleanup) {
      console.error(
        "Could not remove temporary file:",
        escapeControls(
          cleanup instanceof Error ? cleanup.message : String(cleanup),
        ),
      );
    }
    throw error;
  }
}
