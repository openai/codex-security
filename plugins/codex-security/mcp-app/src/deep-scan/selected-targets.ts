import {
  accessSync,
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  opendirSync,
  openSync,
  readlinkSync,
} from "node:fs";
import { isAbsolute, join, relative, sep } from "node:path";
import { z } from "zod";
import { decodePosixBytes, encodePosixPath } from "../helpers/posix-path.js";
import { fsPath, resolvedPathText } from "../helpers/helper-files.js";

import { sourceMetadata } from "../helpers/inventory-paths.js";
import { withReadOnlyDatabase } from "../workbench/database.js";
import { setupTools } from "../workbench/repository-scope.js";
import { inventoryFor, type Inventory } from "./target-inventory.js";

export const selectionSchema = z.object({
  targetPath: z.string(),
  includePaths: z.array(z.string()),
  filePaths: z.array(z.string()),
  excludePaths: z.array(z.string()).optional(),
  workbenchDatabasePath: z.string().optional(),
});

// Linux O_PATH requires no read permission on selected files and never
// opens a FIFO or device for I/O. Inspect links without following them.
const flags = 0x200000 | constants.O_NOFOLLOW;
const held = (fd: number) => `/proc/self/fd/${fd}`;
const windows = process.platform === "win32";

function openRoot(path: string) {
  if (process.platform !== "linux") return;
  try {
    accessSync("/proc/self/fd", constants.X_OK);
  } catch {
    return;
  }
  return openSync(encodePosixPath(path), flags);
}

function filesystemFailure(error: unknown) {
  return error instanceof Error && "syscall" in error;
}

function inspect(
  path: string,
  root: number | undefined,
  selection: string,
  file: boolean,
  search?: {
    inventory: () => Inventory | undefined;
    pending: { path: string; parent?: Inventory }[];
    excluded: Set<string>;
    report: (error: unknown) => void;
  },
): boolean {
  const parts = selection.split(windows ? /[\\/]/u : "/");
  if (
    !selection ||
    isAbsolute(selection) ||
    parts.includes("..") ||
    (windows && selection.includes(":"))
  )
    throw new Error(`Scope must be inside repo: ${selection}`);

  let current = path;
  let fd = root;
  try {
    let info = fd === undefined ? lstatSync(fsPath(path)) : fstatSync(fd);
    if (!info.isDirectory())
      throw new Error(`Deep Scan repository is no longer a directory: ${path}`);
    for (const part of parts) {
      if (!part || part === ".") continue;
      current = join(current, part);
      if (fd !== undefined) {
        const child = openSync(encodePosixPath(join(held(fd), part)), flags);
        if (fd !== root) closeSync(fd);
        fd = child;
        info = fstatSync(fd);
      } else {
        info = lstatSync(fsPath(current));
      }
      if (info.isSymbolicLink())
        throw new Error(
          `Requested scope must not contain symbolic links: ${current}`,
        );
    }
    const same =
      fd === undefined
        ? relative(current, resolvedPathText(current)) === ""
        : readlinkSync(held(fd), { encoding: "buffer" }).equals(
            encodePosixPath(current),
          );
    if (!same) throw new Error(`Scope must be inside repo: ${current}`);
    if (info.isFile()) return true;
    if (file)
      throw new Error(
        `Selected file is no longer a regular file: ${selection}`,
      );
    if (!info.isDirectory())
      throw new Error(`Expected a regular file or directory: '${current}'`);
    if (!search) return false;
    let inventory;
    try {
      inventory = search.inventory();
    } catch (error) {
      search.report(error);
      return false;
    }

    // Links encountered during enumeration count as content. Keep raw
    // POSIX filename bytes for subsequent lookups.
    const directory = opendirSync(
      fd === undefined ? fsPath(current) : held(fd),
      {
        encoding: windows ? "utf8" : ("buffer" as BufferEncoding),
      },
    );
    try {
      for (let entry; (entry = directory.readSync());) {
        const name = windows
          ? entry.name
          : decodePosixBytes(Buffer.from(entry.name));
        if (sourceMetadata.has(name)) continue;
        const child = join(selection, name);
        if (search.excluded.has(child)) continue;
        if (
          inventory &&
          !inventory.files.includes(
            relative(inventory.root, join(current, name)).split(sep).join("/"),
          )
        )
          continue;
        if (entry.isFile() || entry.isSymbolicLink()) return true;
        if (entry.isDirectory())
          search.pending.push({ path: child, parent: inventory });
      }
    } finally {
      directory.closeSync();
    }
    return false;
  } catch (error) {
    // Descriptor paths are private to this helper and disappear on exit.
    const failure = error as NodeJS.ErrnoException;
    if (fd !== undefined && failure.path?.startsWith("/proc/self/fd/")) {
      failure.message = failure.message.replace(failure.path, () => current);
      failure.path = current;
    }
    throw error;
  } finally {
    if (fd !== undefined && fd !== root) closeSync(fd);
  }
}

export function checkSelectedTargets({
  targetPath,
  includePaths,
  filePaths,
  excludePaths = [],
  workbenchDatabasePath,
}: z.infer<typeof selectionSchema>): "ok" {
  const files = new Set(filePaths);
  const excluded = new Set(excludePaths.map((path) => join(path)));
  const root = openRoot(targetPath);
  try {
    // Validate every selection before accepting content from any of them.
    const selected = includePaths
      .map((path) => ({
        path,
        file: inspect(targetPath, root, path, files.has(path)),
      }))
      .filter(({ path }) => {
        const parts = join(path).split(sep);
        return (
          !excluded.has(".") &&
          !parts.some((_, i) => excluded.has(parts.slice(0, i + 1).join(sep)))
        );
      });
    // Explicitly selected files need not appear in the ordinary Git inventory.
    if (selected.some(({ file }) => file)) return "ok";
    const { git } = workbenchDatabasePath
      ? withReadOnlyDatabase(workbenchDatabasePath, (db) =>
          setupTools(targetPath, db),
        )
      : setupTools(targetPath);
    let failure: unknown;
    const report = (error: unknown) => {
      failure ??= error;
    };
    for (const { path: selectedPath } of selected) {
      const pending: { path: string; parent?: Inventory }[] = [
        { path: selectedPath },
      ];
      while (pending.length) {
        const { path, parent } = pending.pop()!;
        try {
          const inventory = () =>
            inventoryFor(
              git,
              join(targetPath, path),
              report,
              parent,
              path === selectedPath,
            );
          if (
            inspect(targetPath, root, path, false, {
              pending,
              excluded,
              inventory,
              report,
            })
          )
            return "ok";
        } catch (error) {
          if (!filesystemFailure(error)) throw error;
          failure ??= error;
        }
      }
    }
    if (failure) throw failure;
    throw new Error(
      "Deep Scan target is empty; no security audit was performed.",
    );
  } finally {
    if (root !== undefined) closeSync(root);
  }
}
