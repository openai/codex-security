import { realpath } from "node:fs/promises";
import { resolve } from "node:path";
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
): Promise<TrustedExecutable | null> {
  const root = await realpath(protectedRoot).catch(() =>
    resolve(protectedRoot),
  );
  const protectedPath = (path: string) => isWithin(root, path);
  let resolver: ((file: string) => string | null) | undefined;
  async function resolveAlias(file: string) {
    if (!resolver) {
      const { protectedHostPathResolver } =
        await import("./helpers/inventory-git.ts");
      resolver = protectedHostPathResolver(process.cwd(), [root]);
    }
    return resolver(file);
  }
  const entries = await trustedDirectories(
    searchPath(environment),
    protectedPath,
    resolveAlias,
  );
  const { executable, path } = await findExecutable(
    name,
    entries,
    protectedPath,
    resolveAlias,
  );
  if (executable === null) return null;
  const sanitizedEnvironment = { ...environment };
  for (const key of Object.keys(sanitizedEnvironment))
    if (key.toUpperCase() === "PATH") delete sanitizedEnvironment[key];
  sanitizedEnvironment["PATH"] =
    !path && process.platform !== "win32" ? "/dev/null" : path;
  return { executable, environment: sanitizedEnvironment };
}
