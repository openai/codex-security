import { constants } from "node:fs";
import { access, realpath, stat } from "node:fs/promises";
import { delimiter, resolve, sep } from "node:path";

import {
  isWithin,
  searchPath,
  toolDirectories,
  toolRealpath,
} from "./tool-search-path.ts";
export { isWithin, relativeWithin } from "./tool-search-path.ts";

export interface TrustedExecutable {
  executable: string;
  environment: Record<string, string | undefined>;
}

export type TraceTool = "git" | "opengrep" | "rg";

export async function resolveTrustedExecutable(
  name: TraceTool,
  environment: Readonly<Record<string, string | undefined>>,
  protectedRoot: string,
): Promise<TrustedExecutable | null> {
  const root = await realpath(protectedRoot).catch(() =>
    resolve(protectedRoot),
  );
  const windows = process.platform === "win32";
  let resolver: ((path: string) => string | null) | undefined;
  async function resolveAlias(path: string) {
    if (!resolver) {
      const { protectedHostPathResolver } =
        await import("./helpers/inventory-git.ts");
      resolver = protectedHostPathResolver(process.cwd(), [root]);
    }
    return resolver(path);
  }
  const entries = await toolDirectories(
    searchPath(environment),
    (directory) => isWithin(root, directory),
    resolveAlias,
  );

  // Inspect all entries, even after finding a runnable tool. Batch files and
  // later symlinks into the checkout can still make the inherited PATH unsafe.
  const suffixes = windows ? [".exe", ".com", ".bat", ".cmd", ""] : [""];
  let executable: string | null = null;
  for (const entry of entries.keys()) {
    for (const suffix of suffixes) {
      // Preserve parent traversal through links in a PATH alias.
      const path = (entry.endsWith(sep) ? entry : entry + sep) + name + suffix;
      const canonical = await toolRealpath(path, resolveAlias);
      if (canonical === undefined) continue;
      if (
        canonical === null ||
        isWithin(root, canonical) ||
        (canonical !== path && (await resolveAlias(path)) === null)
      ) {
        entries.delete(entry);
        continue;
      }
      if (windows) {
        if (suffix !== ".exe" && suffix !== ".com") continue;
        if (/\.(?:bat|cmd)$/iu.test(canonical)) continue;
      }
      try {
        await access(canonical, windows ? constants.F_OK : constants.X_OK);
        if ((await stat(canonical)).isFile()) executable ??= path;
      } catch {
        continue;
      }
    }
  }
  if (executable === null) return null;

  const sanitizedEnvironment = { ...environment };
  for (const name of Object.keys(sanitizedEnvironment)) {
    if (name.toUpperCase() === "PATH") delete sanitizedEnvironment[name];
  }
  sanitizedEnvironment["PATH"] = [...entries.keys()].join(delimiter);
  return { executable, environment: sanitizedEnvironment };
}
