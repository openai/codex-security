import { lstat, realpath } from "node:fs/promises";
import { protectedHostPathResolver } from "../helpers/inventory-git.js";
import { basename, dirname, isAbsolute, resolve } from "node:path";
import { isWithin } from "../trusted-executable.js";
import { isRecord } from "../record.js";
import { modelFilePath, modelFileSettings } from "./model-file-inputs.js";

function missing(error: unknown): boolean {
  return ["ENOENT", "ENOTDIR"].includes(
    (error as NodeJS.ErrnoException).code ?? "",
  );
}

async function physicalPath(path: string): Promise<string> {
  try {
    return await realpath(path);
  } catch (error) {
    const parent = dirname(path);
    if (!missing(error) || parent === path) throw error;
    // A missing source can still belong to a checkout beneath a directory alias.
    return resolve(await physicalPath(parent), basename(path));
  }
}

/** Protect the scan target, selected files, and the checkouts supplying worker inputs. */
export async function workerExecutableRoots(
  sources: readonly string[],
): Promise<string[]> {
  const roots = new Set<string>();
  const visited = new Set<string>();
  async function addCheckouts(path: string) {
    for (let parent = path; !visited.has(parent); parent = dirname(parent)) {
      visited.add(parent);
      try {
        await lstat(resolve(parent, ".git"));
        roots.add(parent);
      } catch (error) {
        if (!missing(error)) throw error;
      }
    }
  }
  for (const path of new Set(sources)) {
    if (!isAbsolute(path))
      throw new Error(
        "Deep Scan executable protection requires absolute source paths.",
      );
    const directory = await physicalPath(dirname(path));
    // A symlink can be supplied from one checkout and resolve into another.
    for (const location of [
      resolve(path),
      resolve(directory, basename(path)),
      await physicalPath(path),
    ]) {
      roots.add(location);
      await addCheckouts(location);
    }
  }
  return [...roots];
}

/** Collect model and nested configuration paths using their source directory. */
export function workerConfigSourcePaths(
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
  for (const key of modelFileSettings) add(config[key]);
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
  roots: readonly string[],
): (path: string) => boolean {
  if (roots.length === 0) return () => true;
  const resolveHostPath = protectedHostPathResolver(process.cwd(), roots);
  return (path) => {
    const absolute = resolve(path);
    return (
      !roots.some((root) => isWithin(root, absolute)) &&
      resolveHostPath(path) !== null
    );
  };
}
