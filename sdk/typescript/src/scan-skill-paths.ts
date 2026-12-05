import { readdir } from "node:fs/promises";
import { isAbsolute, join } from "node:path";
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
  // smol-toml drops null-valued keys and throws on null array elements, so
  // check the raw skills setting before the profile round-trip in
  // resolveCodexProfile can destroy it. A null profile config still inherits
  // the root rules, as effectiveSkills below preserves.
  const effective = effectiveSkills(config);
  if (effective === null) return config;
  const effectiveEntries = isRecord(effective)
    ? effective["config"]
    : undefined;
  if (effectiveEntries === null) return config;
  if (
    Array.isArray(effectiveEntries) &&
    effectiveEntries.some((entry) => entry === null)
  ) {
    return config;
  }
  const configured = resolveCodexProfile(config)["skills"];
  // Leave malformed user settings intact so native configuration reports them.
  if (configured !== undefined && !isRecord(configured)) return config;
  const entries = configured?.["config"];
  if (entries !== undefined && !Array.isArray(entries)) return config;
  // Canonicalize each absolute entry path the same way installedRoot is
  // canonicalized above, so Windows forward slashes, drive and filename
  // casing, extended prefixes, and link aliases match the same installed
  // skill files instead of duplicating the appended disabled entry. Relative
  // entries keep the raw comparison: they cannot name an installed file.
  const canonicalized = await Promise.all(
    (entries ?? []).map(async (entry) => {
      const path = isRecord(entry) ? entry["path"] : undefined;
      let canonical: string | null = null;
      if (typeof path === "string") {
        canonical = isAbsolute(path)
          ? await canonicalConfigPath(path).catch(() => path)
          : path;
      }
      return { entry, canonical };
    }),
  );
  const selection = {
    ...configured,
    config: [
      ...canonicalized
        .filter(({ canonical }) => canonical === null || !paths.has(canonical))
        .map(({ entry }) => entry),
      // Codex resolves path aliases and applies the last matching rule.
      ...Array.from(paths, (path) => ({ path, enabled: false })),
    ],
  } as JsonObject;
  const updated = structuredClone(config);
  updated["skills"] = selection;
  const profile = selectedScanProfile(updated);
  if (profile) profile["skills"] = selection;
  return updated;
}

/**
 * Merge the selected profile's skills over the root skills without the lossy
 * TOML round-trip in resolveCodexProfile, so null settings stay visible to
 * the caller's malformed-setting checks. A null profile config inherits the
 * root rules, matching the merge in resolveCodexProfile.
 */
function effectiveSkills(config: JsonObject): unknown {
  const root = config["skills"];
  const profile = selectedScanProfile(config)?.["skills"];
  if (isRecord(root) && isRecord(profile)) {
    return {
      ...root,
      ...profile,
      config: profile["config"] ?? root["config"],
    };
  }
  return profile !== undefined ? profile : root;
}
