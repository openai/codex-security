import { readdir, realpath } from "node:fs/promises";
import { isAbsolute, join, parse, resolve } from "node:path";
import {
  resolveCodexProfile,
  selectedScanProfile,
  type JsonObject,
} from "./config.js";
import { isRecord } from "./record.js";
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
  if (configured !== undefined && !isRecord(configured)) return config;
  const entries = configured?.["config"];
  if (entries !== undefined && !Array.isArray(entries)) return config;
  const retained = await Promise.all(
    (entries ?? []).map(async (entry) => {
      if (
        !isRecord(entry) ||
        entry["name"] !== undefined ||
        typeof entry["enabled"] !== "boolean"
      )
        return entry;
      const path = entry["path"];
      if (typeof path !== "string" || !isAbsolute(path)) return entry;
      // A Windows path rooted without a drive still depends on the base path.
      if (process.platform === "win32" && parse(path).root.length === 1)
        return entry;
      const absolute = resolve(path);
      if (paths.has(absolute)) return undefined;
      // Codex keeps the normalized spelling when the full path cannot be resolved.
      const canonical = await realpath(absolute).catch(() => absolute);
      return paths.has(canonical) ? undefined : entry;
    }),
  );
  const selection: JsonObject = {
    ...configured,
    config: [
      ...retained.filter((entry) => entry !== undefined),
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
