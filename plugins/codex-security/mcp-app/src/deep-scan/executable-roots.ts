import { lstat, realpath } from "node:fs/promises";
import { realpathSync } from "node:fs";
import { dirname, isAbsolute, resolve } from "node:path";
import { isWithin } from "../trusted-executable.js";
import { isRecord } from "../record.js";
import { modelFilePath } from "./model-file-inputs.js";

function missing(error: unknown): boolean {
  return ["ENOENT", "ENOTDIR"].includes(
    (error as NodeJS.ErrnoException).code ?? "",
  );
}

function existingPath(path: string) {
  return realpath(path).catch((error: unknown) => {
    if (!missing(error)) throw error;
  });
}

/** Include the parent that supplied the source and any enclosing checkout, including worktrees. */
export async function workerExecutableRoots(
  target: string | undefined,
  sources: readonly string[],
  checkoutSources: readonly string[] = [],
): Promise<string[]> {
  const roots = new Set<string>();
  const add = async (directory: string, includeDirectory: boolean) => {
    if (includeDirectory) roots.add(directory);
    for (let parent = directory; ; parent = dirname(parent)) {
      try {
        await lstat(resolve(parent, ".git"));
        roots.add(parent);
      } catch (error) {
        if (!missing(error)) throw error;
      }
      if (parent === dirname(parent)) break;
    }
  };
  const directSources = new Set([...(target ? [target] : []), ...sources]);
  for (const path of new Set([...directSources, ...checkoutSources])) {
    if (!isAbsolute(path))
      throw new Error(
        "Deep Scan executable protection requires absolute source paths.",
      );
    const directory = path === target ? path : dirname(path);
    const includeDirectory = directSources.has(path);
    await add(resolve(directory), includeDirectory);
    const physicalDirectory = await existingPath(directory);
    if (physicalDirectory && physicalDirectory !== resolve(directory))
      await add(physicalDirectory, includeDirectory);
    const physical = await existingPath(path);
    if (physical && physical !== path)
      await add(
        path === target ? physical : dirname(physical),
        includeDirectory,
      );
  }
  return [...roots];
}

/** Find nested Codex file inputs without treating standalone document directories as checkouts. */
export function workerConfigCheckoutSources(
  config: Record<string, unknown>,
  directory: string,
): string[] {
  const paths: string[] = [];
  const add = (value: unknown) => {
    if (typeof value !== "string" || !value) return;
    const path =
      process.platform !== "win32" &&
      !isAbsolute(value) &&
      !/^~(?:[/\\]|$)/u.test(value)
        ? `${resolve(directory)}/${value}`
        : modelFilePath(value, directory);
    paths.push(path);
  };
  if (isRecord(config.agents))
    for (const agent of Object.values(config.agents))
      if (isRecord(agent)) add(agent.config_file);
  if (isRecord(config.skills) && Array.isArray(config.skills.config))
    for (const skill of config.skills.config)
      if (isRecord(skill)) add(skill.path);
  if (isRecord(config.otel)) {
    for (const key of ["exporter", "trace_exporter", "metrics_exporter"]) {
      const exporter = config.otel[key];
      if (!isRecord(exporter)) continue;
      for (const transport of Object.values(exporter)) {
        if (!isRecord(transport) || !isRecord(transport.tls)) continue;
        for (const field of [
          "ca-certificate",
          "client-certificate",
          "client-private-key",
        ])
          add(transport.tls[field]);
      }
    }
  }
  return paths;
}

export function outsideExecutableRoots(
  path: string,
  roots: readonly string[],
): boolean {
  if (roots.length === 0) return true;
  const outside = (value: string) =>
    !roots.some((root) => isWithin(root, value));
  if (!outside(resolve(path))) return false;
  try {
    return outside(realpathSync.native(path));
  } catch (error) {
    if (missing(error)) return true;
    throw error;
  }
}
