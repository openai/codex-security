import { lstatSync, readdirSync, realpathSync } from "node:fs";
import { sep, posix, win32 } from "node:path";

// Recover directory-entry spelling only when the filesystem accepts an alias.
// Keep exact POSIX bytes, distinct names, and symlinks unchanged.
export function canonicalPatchPath(root: string, key: string): string {
  const parts = (
    process.platform === "win32" ? key.replaceAll("/", sep) : key
  ).split(sep);
  let directory = Buffer.from(root);
  const child = (name: string) =>
    Buffer.concat([directory, Buffer.from(sep + name, "latin1")]);
  for (let index = 0; index < parts.length; index++) {
    const part = parts[index]!;
    const path = child(part);
    let ambiguous = false;
    try {
      const metadata = lstatSync(path, { bigint: true, throwIfNoEntry: false });
      if (!metadata) break;
      const names = readdirSync(directory, { encoding: "latin1" });
      if (!names.includes(part)) {
        const matches = names.filter((name) => {
          const candidate = lstatSync(child(name), {
            bigint: true,
            throwIfNoEntry: false,
          });
          return (
            candidate?.dev === metadata.dev && candidate.ino === metadata.ino
          );
        });
        let name = matches[0];
        if (matches.length > 1) {
          ambiguous = true;
          name = undefined;
          if (!metadata.isSymbolicLink()) {
            const resolved = realpathSync.native(path, { encoding: "latin1" });
            const parent = realpathSync.native(directory, {
              encoding: "latin1",
            });
            const prefix = parent.endsWith(sep) ? parent : parent + sep;
            name = matches.find((candidate) => resolved === prefix + candidate);
          }
          if (!name)
            throw new Error(
              `Cannot determine the filesystem spelling of patch path ${Buffer.from(key, "latin1").toString("utf8")}. Report its exact spelling before publishing.`,
            );
        }
        if (name) parts[index] = name;
      }
      if (!metadata.isDirectory()) break;
      directory = part === parts[index] ? path : child(parts[index]!);
    } catch (error) {
      if (
        !ambiguous &&
        ["ENOENT", "ENOTDIR"].includes(
          (error as NodeJS.ErrnoException).code ?? "",
        )
      )
        break;
      throw error;
    }
  }
  return parts.join(sep);
}

// Git byte keys remain opaque on POSIX. Windows compares native Unicode paths.
export function relativePatchPath(
  from: string,
  to: string,
  platform: NodeJS.Platform = process.platform,
): string {
  if (platform !== "win32") return posix.relative(from, to);
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  return Buffer.from(
    win32.relative(
      decoder.decode(Buffer.from(from, "latin1")),
      decoder.decode(Buffer.from(to, "latin1")),
    ),
  ).toString("latin1");
}
