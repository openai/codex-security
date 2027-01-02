import { constants, realpathSync, type Stats } from "node:fs";
import { lstat, readFile, stat } from "node:fs/promises";
import { join, resolve } from "node:path";
import { InvalidTargetError } from "./errors.js";
import { isWithin } from "./windows-path.js";

export function requireDirectGitEntry(path: string, entry: Stats) {
  if (entry.isSymbolicLink())
    throw new InvalidTargetError(
      `Unexpected symbolic link in Git metadata: ${path}`,
    );
}

export function requireGitPointer(path: string, entry: Stats) {
  requireDirectGitEntry(path, entry);
  if (!entry.isFile())
    throw new InvalidTargetError(`Git pointer must be a regular file: ${path}`);
}

/** @internal Git pointers may name relocated storage, but must be regular files. */
export async function readGitPointer(
  path: string | Buffer,
  signal?: AbortSignal,
  encoding: "utf8" | "latin1" = "utf8",
) {
  requireGitPointer(path.toString(), await lstat(path));
  return readFile(path, {
    encoding,
    flag: constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0),
    signal,
  });
}

function gitAlternatePaths(contents: string): string[] {
  const text = contents.split("\0", 1)[0]!;
  const paths: string[] = [];
  const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  for (let offset = 0; offset < text.length;) {
    const newline = text.indexOf("\n", offset);
    let end = newline === -1 ? text.length : newline;
    let path = text.slice(offset, end);
    if (path.startsWith("#")) path = "";
    const quoted = /^"(?:[^"\\]|\\[\s\S])*"/u.exec(text.slice(offset))?.[0];
    if (quoted !== undefined) {
      try {
        // Git uses C-quoted bytes; JSON handles the shared escapes after conversion.
        path = JSON.parse(
          quoted.replace(
            /\\(?:[0-3][0-7]{2}|[\s\S])|[\u0000-\u001f]/gu,
            (escape) => {
              if (/^\\[btnfr\\"]$/u.test(escape)) return escape;
              const byte =
                escape[0] !== "\\"
                  ? escape.charCodeAt(0)
                  : escape === "\\a"
                    ? 7
                    : escape === "\\v"
                      ? 11
                      : /^\\[0-3][0-7]{2}$/u.test(escape)
                        ? Number.parseInt(escape.slice(1), 8)
                        : undefined;
              if (byte === undefined)
                throw new SyntaxError("Invalid Git path escape.");
              return `\\u${byte.toString(16).padStart(4, "0")}`;
            },
          ),
        ) as string;
        end = offset + quoted.length;
      } catch (error) {
        if (!(error instanceof SyntaxError)) throw error;
        // Git treats malformed quoting as an unquoted pathname.
      }
    }
    if (path !== "") {
      try {
        paths.push(utf8.decode(Buffer.from(path, "latin1")));
      } catch (error) {
        throw new InvalidTargetError("Git object-store paths must use UTF-8.", {
          cause: error,
        });
      }
    }
    offset = end + 1;
  }
  return paths;
}

export async function gitObjectDirectories(
  metadataDirectories: readonly string[],
  signal?: AbortSignal,
  options: { includeLocalObjects?: boolean } = {},
): Promise<string[]> {
  const pending = metadataDirectories.map((path) => join(path, "objects"));
  const visited = new Set<string>();
  const canonical = (path: string): string | null => {
    try {
      return realpathSync.native(path);
    } catch (error) {
      return nullIfMissingPath(error);
    }
  };
  while (pending.length > 0) {
    signal?.throwIfAborted();
    const directory = canonical(pending.pop()!);
    if (directory === null || visited.has(directory)) continue;
    if (!(await stat(directory)).isDirectory()) continue;
    visited.add(directory);
    const info = join(directory, "info");
    const entry = await lstat(info).catch(nullIfMissingPath);
    if (!entry) continue;
    requireDirectGitEntry(info, entry);
    const contents = await readGitPointer(
      join(info, "alternates"),
      signal,
      "latin1",
    ).catch(nullIfMissingPath);
    if (contents === null) continue;
    for (const path of gitAlternatePaths(contents)) {
      signal?.throwIfAborted();
      pending.push(resolve(directory, path));
    }
  }
  return [...visited].filter(
    (path) =>
      options.includeLocalObjects ||
      metadataDirectories.every((root) => !isWithin(root, path)),
  );
}

/** @internal */
export function nullIfMissingFile(error: unknown): null {
  if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return null;
  throw error;
}

/** @internal */
export function nullIfMissingPath(error: unknown): null {
  const code = (error as NodeJS.ErrnoException)?.code;
  if (code === "ENOENT" || code === "ENOTDIR") return null;
  throw error;
}
