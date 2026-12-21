import { realpathSync } from "node:fs";
import {
  basename,
  dirname,
  isAbsolute,
  join,
  normalize,
  parse,
  sep,
} from "node:path";
import { RE2JS } from "re2js";
import type { DeepWorkerParentSandbox } from "../deep-scan/parent-sandbox.js";

function canonical(path: string): string {
  try {
    return realpathSync.native(path);
  } catch (error) {
    // A path read from Git can exist in the commit but no longer be on disk.
    const parent = dirname(path);
    const code = (error as NodeJS.ErrnoException).code;
    if ((code !== "ENOENT" && code !== "ENOTDIR") || parent === path)
      throw error;
    return join(canonical(parent), basename(path));
  }
}
const windows = process.platform === "win32";
function key(path: string) {
  if (windows)
    path = path
      .replaceAll("\\", "/")
      .replace(/^\/\/\?\/UNC\//i, "//")
      .replace(/^\/\/\?\//, "");
  if (process.platform === "darwin") path = path.normalize("NFD");
  return windows || process.platform === "darwin" ? path.toLowerCase() : path;
}
function locations(path: string) {
  if (!isAbsolute(path))
    throw new Error("Expected an absolute source path. Received " + path);
  return [...new Set([key(normalize(path)), key(canonical(path))])];
}
function contains(base: string, path: string) {
  return (
    path === base || path.startsWith(base.endsWith("/") ? base : base + "/")
  );
}
export function withinLocation(base: string, path: string) {
  const candidates = locations(path);
  return locations(base).some((b) => candidates.some((p) => contains(b, p)));
}

// Host-side reads (including Git blobs) happen before the worker sandbox
// exists. Check dotfiles and ancestors too. When a glob uses a class, brace
// or escape we cannot rule out by its prefix, leave the source unread.
function glob(pattern: string) {
  const bytes = Buffer.from(key(pattern)).toString("latin1");
  let source = "(?s)";
  for (let i = 0; i < bytes.length; i++) {
    const c = bytes[i];
    if ("[{\\}".includes(c)) {
      source += ".*";
      break;
    }
    // Case folding and Unicode normalization can change byte counts.
    if (c === "?")
      source += windows || process.platform === "darwin" ? "[^/]*" : "[^/]";
    else if (c === "*") {
      if (bytes[i + 1] !== "*") source += "[^/]*";
      else {
        while (bytes[i + 1] === "*") i++;
        if (bytes[i + 1] === "/") {
          source += "(?:.*/)?";
          i++;
        } else source += ".*";
      }
    } else source += ".+()^$|]".includes(c) ? "\\" + c : c;
  }
  return RE2JS.compile(source + "(?:/.*)?");
}
function patterns(path: string) {
  const parts = path
    .slice(parse(path).root.length)
    .split(windows ? /[\\/]/ : /\//);
  const i = parts.findIndex((p) => /[*?[\]{}\\]/.test(p));
  if (i < 0) return [path, canonical(path)];
  const base = join(parse(path).root, ...parts.slice(0, i));
  const resolved = canonical(base);
  return [
    path,
    (resolved.endsWith(sep) ? resolved : resolved + sep) +
      parts.slice(i).join(sep),
  ];
}

export function parentReadGuard(policy: DeepWorkerParentSandbox) {
  if (
    !policy.literalFilesystemDenies?.length &&
    !policy.filesystemDenies.length
  )
    return (path: string) => {
      if (!isAbsolute(path))
        throw new Error("Expected an absolute source path. Received " + path);
    };
  const denied = (policy.literalFilesystemDenies ?? []).flatMap(locations);
  const globs = [...new Set(policy.filesystemDenies.flatMap(patterns))].map(
    glob,
  );
  return (path: string) => {
    const candidates = locations(path);
    for (const location of candidates) {
      const bytes = Buffer.from(location).toString("latin1");
      if (
        denied.some((d) => contains(d, location)) ||
        globs.some((g) => g.matcher(bytes).matches())
      )
        throw new Error(
          "Cannot establish read permission under the parent sandbox for " +
            path,
        );
    }
  };
}
