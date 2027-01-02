import { lstat, realpath } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { ContractHelpers } from "./contract-helpers.js";
import type { InvestigationHelpers } from "./validation/investigation-session.js";
import { PluginBootstrapError } from "./errors.js";

export function bundledPluginCandidates(moduleUrl: string): string[] {
  // The MCP build replaces import.meta.url with the loader's __filename.
  if (isAbsolute(moduleUrl)) {
    const directory = dirname(moduleUrl);
    return ["server.mjs", "helpers.mjs"].includes(basename(moduleUrl)) &&
      basename(directory) === "mcp"
      ? [dirname(directory)]
      : [];
  }
  const moduleDirectory = dirname(fileURLToPath(moduleUrl));
  return [
    resolve(moduleDirectory, "_bundled_plugin"),
    resolve(moduleDirectory, "../_bundled_plugin"),
  ];
}

export async function hasPluginManifest(root: string): Promise<boolean> {
  return await lstat(join(root, ".codex-plugin", "plugin.json")).then(
    (metadata) => metadata.isFile(),
    () => false,
  );
}

export async function findBundledPluginRoot(): Promise<string | undefined> {
  for (const candidate of bundledPluginCandidates(import.meta.url)) {
    if (await hasPluginManifest(candidate)) {
      return await realpath(candidate);
    }
  }
  return undefined;
}

export async function bundledPluginRoot(): Promise<string> {
  const root = await findBundledPluginRoot();
  if (root !== undefined) return root;
  throw new PluginBootstrapError(
    "The bundled Codex Security plugin is missing.",
  );
}

/** @internal */
export async function contractHelper(): Promise<
  ContractHelpers & InvestigationHelpers
> {
  const root = await bundledPluginRoot();
  const helpers = (await import(
    pathToFileURL(join(root, "mcp/helpers.mjs")).href
  )) as {
    default: ContractHelpers & InvestigationHelpers;
  };
  return helpers.default;
}
