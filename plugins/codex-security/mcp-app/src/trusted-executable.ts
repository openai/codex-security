import { realpath } from "node:fs/promises";
import { isAbsolute, join, resolve } from "node:path";
import {
  findExecutable,
  searchPath,
  trustedDirectories,
} from "./executable-path.ts";
import { isWithin } from "./windows-path.ts";
export { isWithin, relativeWithin } from "./windows-path.ts";

export interface TrustedExecutable {
  executable: string;
  environment: Record<string, string | undefined>;
}

export type TraceTool = "git" | "opengrep" | "rg";

export async function resolveTrustedExecutable(
  name: TraceTool,
  environment: Readonly<Record<string, string | undefined>>,
  protectedRoot: string,
  bundledTools?: () => string | undefined,
): Promise<TrustedExecutable | null> {
  const root = await realpath(protectedRoot).catch(() =>
    resolve(protectedRoot),
  );
  const protectedPath = (path: string) => isWithin(root, path);
  const entries = await trustedDirectories(
    searchPath(environment),
    protectedPath,
  );
  const found = await findExecutable(name, entries, protectedPath);
  let { executable } = found;
  // Resolve the SDK fallback explicitly. Never append its directory to PATH.
  if (!executable && name === "rg") {
    const directory = bundledTools?.();
    if (directory && isAbsolute(directory) && !protectedPath(directory)) {
      const canonical = await realpath(directory).catch(() => null);
      if (canonical && !protectedPath(canonical)) {
        const file = join(
          canonical,
          process.platform === "win32" ? "rg.exe" : "rg",
        );
        ({ executable } = await findExecutable(file, [], protectedPath));
      }
    }
  }
  if (executable === null) return null;
  const sanitizedEnvironment = { ...environment };
  for (const key of Object.keys(sanitizedEnvironment))
    if (key.toUpperCase() === "PATH") delete sanitizedEnvironment[key];
  sanitizedEnvironment["PATH"] = found.path;
  return { executable, environment: sanitizedEnvironment };
}
