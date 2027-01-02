import { lstat, realpath } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { ContractHelpers } from "./contract-helpers.js";
import type { InvestigationHelpers } from "./validation/investigation-session.js";
import { PluginBootstrapError } from "./errors.js";

export function bundledPluginCandidates(moduleUrl: string): string[] {
  // The MCP loader supplies __filename. ESM adapters use a file URL for
  // the same entrypoint, including when a tool alias needs a bundled helper.
  const absolute = isAbsolute(moduleUrl);
  const modulePath = absolute ? moduleUrl : fileURLToPath(moduleUrl);
  const moduleDirectory = dirname(modulePath);
  if (
    basename(moduleDirectory) === "mcp" &&
    ["server.mjs", "helpers.mjs"].includes(basename(modulePath))
  )
    return [dirname(moduleDirectory)];
  if (absolute) return [];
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

export async function bundledPluginRoot(): Promise<string> {
  for (const candidate of bundledPluginCandidates(import.meta.url)) {
    if (await hasPluginManifest(candidate)) {
      return await realpath(candidate);
    }
  }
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
