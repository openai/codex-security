import { readdir } from "node:fs/promises";
import { join } from "node:path";
import {
  isConfigTable,
  resolveCodexProfile,
  selectedScanProfile,
  type JsonObject,
} from "./config.js";
import { canonicalConfigPath } from "./runtime.js";
import { isWithin } from "./trusted-executable.js";

/** Keep native skill injection out of the denied credential home. The scan
 * prompt loads the same workflow from CODEX_SECURITY_PLUGIN_ROOT instead. */
export async function scanSkillConfig(
  config: JsonObject,
  plugin: { pluginRoot: string; installedRoot: string },
  credentialHome: string,
): Promise<JsonObject> {
  const [home, installedRoot] = await Promise.all([
    canonicalConfigPath(credentialHome),
    canonicalConfigPath(plugin.installedRoot),
  ]);
  if (!isWithin(home, installedRoot)) return config;
  const skills = await readdir(join(plugin.pluginRoot, "skills"), {
    withFileTypes: true,
  }).catch((error: NodeJS.ErrnoException) => {
    if (error.code === "ENOENT") return [];
    throw error;
  });
  const paths = new Set(
    skills
      .filter((entry) => entry.isDirectory())
      .map((entry) => join(installedRoot, "skills", entry.name, "SKILL.md")),
  );
  if (paths.size === 0) return config;
  const configured = resolveCodexProfile(config)["skills"];
  // Leave malformed user settings intact so native configuration reports them.
  if (configured !== undefined && !isConfigTable(configured)) return config;
  const entries = configured?.["config"];
  if (entries !== undefined && !Array.isArray(entries)) return config;
  // Only replace plain path rules. Keep malformed or extended rules for Codex.
  const retained = (entries ?? []).filter((rule) => {
    if (!isConfigTable(rule)) return true;
    const { path, enabled } = rule;
    return !(
      typeof path === "string" &&
      paths.has(path) &&
      typeof enabled === "boolean" &&
      Object.keys(rule).length === 2
    );
  });
  const selection: JsonObject = {
    ...configured,
    config: [
      ...retained,
      // Codex resolves path aliases and applies the last matching rule.
      ...Array.from(paths, (path) => ({ path, enabled: false })),
    ],
  };
  const updated = structuredClone(config);
  updated["skills"] = selection;
  const profile = selectedScanProfile(updated);
  if (profile) profile["skills"] = selection;
  return updated;
}
