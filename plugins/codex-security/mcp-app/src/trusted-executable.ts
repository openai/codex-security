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
  name: TraceTool | "python" | "python3",
  environment: Readonly<Record<string, string | undefined>>,
  protectedRoot: string,
  ...otherProtectedRoots: string[]
): Promise<TrustedExecutable | null> {
  const roots = await Promise.all(
    [protectedRoot, ...otherProtectedRoots].map((path) =>
      realpath(path).catch(() => resolve(path)),
    ),
  );
  const protectedPath = (path: string) =>
    roots.some((root) => isWithin(root, path));
  const entries = await trustedDirectories(
    searchPath(environment),
    protectedPath,
  );
  const { executable, path } = await findExecutable(
    name,
    entries,
    protectedPath,
  );
  if (executable === null) return null;
  const sanitizedEnvironment = { ...environment };
  for (const key of Object.keys(sanitizedEnvironment))
    if (key.toUpperCase() === "PATH") delete sanitizedEnvironment[key];
  sanitizedEnvironment["PATH"] = path;
  return { executable, environment: sanitizedEnvironment };
}
