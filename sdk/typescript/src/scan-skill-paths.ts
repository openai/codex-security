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
  const paths = skills
    .filter((entry) => entry.isDirectory())
    .map((entry) => join(installedRoot, "skills", entry.name, "SKILL.md"));
  if (paths.length === 0) return config;
  const configured = resolveCodexProfile(config)["skills"];
  // Leave malformed user settings intact so native configuration reports them.
  if (configured !== undefined && !isRecord(configured)) return config;
  const entries = configured?.["config"];
  if (entries !== undefined && !Array.isArray(entries)) return config;
  const rules = [];
  if (entries?.length) {
    const cached = new Set(await Promise.all(paths.map(canonicalSkillPath)));
    for (const entry of entries) {
      if (!(await selectsCachedSkill(entry, cached))) rules.push(entry);
    }
  }
  // Codex applies the last matching rule.
  for (const path of paths) rules.push({ path, enabled: false });
  const selection: JsonObject = { ...configured, config: rules };
  const updated = structuredClone(config);
  updated["skills"] = selection;
  const profile = selectedScanProfile(updated);
  if (profile) profile["skills"] = selection;
  return updated;
}

async function selectsCachedSkill(entry: unknown, paths: Set<string>) {
  if (
    !isRecord(entry) ||
    entry["name"] !== undefined ||
    typeof entry["enabled"] !== "boolean"
  )
    return false;
  const path = entry["path"];
  if (typeof path !== "string" || !isAbsolute(path)) return false;
  // A Windows path rooted without a drive still depends on the base path.
  if (process.platform === "win32" && parse(path).root.length === 1)
    return false;
  return paths.has(await canonicalSkillPath(path));
}

function canonicalSkillPath(path: string) {
  // Codex keeps the normalized spelling when the full path cannot be resolved.
  const absolute = resolve(path);
  return realpath(absolute).catch(() => absolute);
}
