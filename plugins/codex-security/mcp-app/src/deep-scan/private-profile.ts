import { randomUUID } from "node:crypto";
import { lstat, realpath } from "node:fs/promises";
import { basename, dirname, join, relative } from "node:path";
import { stringify } from "smol-toml";
import {
  privateLaunchRoot,
  linkPrivateProfile,
} from "../launch-profile-files.js";
import { isRecord } from "../record.js";
import { writeWorkerProfile } from "./artifacts.js";

export function mergeConfigTables(
  base: Record<string, unknown>,
  override: Record<string, unknown>,
): Record<string, unknown> {
  return Object.fromEntries([
    ...Object.entries(base),
    ...Object.entries(override).map(([key, value]) => {
      const inherited = base[key];
      return [
        key,
        isRecord(inherited) && isRecord(value)
          ? mergeConfigTables(inherited, value)
          : value,
      ] as const;
    }),
  ]);
}

// Overrides can contain dotted paths inside tables. Assignment and header
// names are literal once we reach their dictionaries.
function privateSetting(
  path: string[],
  value: unknown,
): Record<string, unknown> {
  const leaf = path.at(-1);
  if (isRecord(value) && leaf !== "set" && leaf !== "headers") {
    let table = {};
    for (const [key, child] of Object.entries(value))
      table = mergeConfigTables(table, privateSetting(key.split("."), child));
    value = table;
  }
  for (const key of path.reverse()) value = { [key]: value };
  return value as Record<string, unknown>;
}

// All app-server and exec arguments come from config. Move private overrides
// into the pinned profile before building any command line.
export function takePrivateProfile(
  config: Record<string, unknown>,
  workerProfile?: Record<string, unknown>,
) {
  let overlay: Record<string, unknown> | undefined;
  for (const [key, value] of Object.entries(config)) {
    // Codex trims the override key and splits dotted paths at each dot.
    const [root, ...fields] = key
      .replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "")
      .split(".");
    // The SDK consumes this as worker environment, never native config.
    if (root === "environment") {
      delete config[key];
      continue;
    }
    if (
      workerProfile &&
      (root === "model_providers" || root === "mcp_servers")
    ) {
      // Providers come from the pinned file. Workers register their own tools.
      delete config[key];
      continue;
    }
    if (root === "shell_environment_policy" || root === "otel") {
      // Tables can contain shell assignments or exporter headers. Keep plain
      // choices such as exporter = "none" available to the preflights.
      const table =
        isRecord(value) &&
        Object.entries(value).some(
          ([name, item]) => name.includes(".") || isRecord(item),
        );
      if (!table && !fields.length) continue;
    } else if (root === "openai_base_url" || root === "chatgpt_base_url") {
      if (typeof value !== "string" || !/[?@#]/u.test(value)) continue;
    } else continue;
    overlay = mergeConfigTables(
      overlay ?? workerProfile ?? {},
      privateSetting([root, ...fields], value),
    );
    delete config[key];
  }
  return overlay;
}

// Only SDK snapshots live in the per-user directory denied to every launch.
// Other hosts can supply snapshot paths in locations unsuitable for credentials.
export async function sdkWorkerProfileDirectory(snapshot: string) {
  const directory = dirname(await realpath(snapshot));
  if (!basename(directory).startsWith("worker-")) return;
  const root = privateLaunchRoot();
  const expected = join(await realpath(dirname(root)), basename(root));
  const parent = dirname(directory);
  if (parent === expected) return directory;
  // NTFS preserves the original casing. Verify the actual directory instead
  // of accepting a case-sensitive sibling or following a junction.
  if (process.platform === "win32" && relative(expected, parent) === "") {
    const metadata = await lstat(expected);
    if (
      metadata.isDirectory() &&
      !metadata.isSymbolicLink() &&
      (await realpath(expected)) === parent
    )
      return directory;
  }
}

export async function createTemporaryProfile(
  home: string,
  settings: Record<string, unknown>,
  role: "worker" | "parent",
  directory = home,
) {
  const name = `codex_security_${role}_${randomUUID()}`;
  const path = join(home, name + ".config.toml");
  const target = join(directory, basename(path));
  await writeWorkerProfile(target, stringify(settings));
  return { name, path, cleanup: await linkPrivateProfile(path, target) };
}
