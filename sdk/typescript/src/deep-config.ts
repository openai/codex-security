import { nodeErrorCode } from "./record.js";
import { lstat } from "node:fs/promises";
import { basename, dirname, join, relative } from "node:path";
import { parse as parseToml, type TomlTable } from "smol-toml";
import { isTomlTable, writeCodexConfig, type JsonObject } from "./config.js";
import { readUtf8File } from "./utf8.js";
import { canonicalConfigPath } from "./runtime.js";
import {
  DEEP_SCAN_SETTINGS,
  DISCOVERY_SETTINGS,
  DEFAULT_DEEP_SCAN_SETTINGS,
  hoursConflict,
} from "./deep-scan-defaults.js";
import { CodexSecurityError } from "./errors.js";
import {
  DEFAULT_SCAN_MODE,
  DeepScanOptionsSchema,
  ScanSettingsSchema,
  type DeepScanOptions,
} from "./scan-settings.js";
import type { ScanMode } from "./scan-modes.js";

const allSettings = [...DEEP_SCAN_SETTINGS, ...DISCOVERY_SETTINGS];
type SchedulingKey = (typeof DEEP_SCAN_SETTINGS)[number][0];
type DeepSettings = Required<Pick<DeepScanOptions, SchedulingKey>> &
  DeepScanOptions;
export type DeepScanSources = {
  [K in keyof DeepSettings]: "default" | "legacy" | "override";
};
export interface ResolvedDeepScanConfig {
  settings: DeepSettings;
  sources: DeepScanSources;
  source: string;
  document: TomlTable;
}

export function deepScanOptions(
  options: DeepScanOptions & { mode?: ScanMode; maxTimeMinutes?: number },
): DeepScanOptions {
  const selected: DeepScanOptions = {};
  const minutes = ScanSettingsSchema.shape.maxTimeMinutes.safeParse(
    options.maxTimeMinutes,
  );
  if (!minutes.success) {
    throw new CodexSecurityError(
      "maxTimeMinutes / --max-time must be a finite positive number of minutes.",
    );
  }
  for (const [name] of allSettings) {
    const value = options[name];
    if (value === undefined) continue;
    if ((options.mode ?? DEFAULT_SCAN_MODE) !== "deep") {
      throw new CodexSecurityError("Deep scan settings require deep mode.");
    }
    Object.assign(selected, { [name]: requireDeepScanValue(name, value) });
  }
  if (minutes.data !== undefined && options.mode === "deep") {
    if (minutes.data > 5760) {
      throw new CodexSecurityError(
        "Deep scan maxTimeMinutes / --max-time must be no greater than 5760 minutes.",
      );
    }
    const hours = requireDeepScanValue("maxTimeHours", minutes.data / 60);
    if (hoursConflict(hours, selected.maxTimeHours)) {
      throw new CodexSecurityError(
        "Conflicting maxTimeMinutes / --max-time and maxTimeHours / --max-time-hours settings.",
      );
    }
    selected.maxTimeHours = hours;
  }
  if (
    minutes.data !== undefined &&
    !Number.isFinite(new Date(Date.now() + minutes.data * 60_000).getTime())
  ) {
    throw new CodexSecurityError(
      "maxTimeMinutes / --max-time must produce a deadline within the supported date range.",
    );
  }
  return selected;
}

function requireDeepScanValue<K extends keyof DeepScanOptions>(
  name: K,
  value: unknown,
  label: string = name,
): NonNullable<DeepScanOptions[K]> {
  const parsed = DeepScanOptionsSchema.shape[name].unwrap().safeParse(value);
  if (!parsed.success) {
    throw new CodexSecurityError(
      `Deep scan ${label} ${parsed.error.issues[0]!.message}.`,
    );
  }
  return parsed.data as NonNullable<DeepScanOptions[K]>;
}

export async function resolveDeepScanConfig(
  options: DeepScanOptions & { maxTimeMinutes?: number },
  source: string,
  signal?: AbortSignal,
): Promise<ResolvedDeepScanConfig> {
  const explicit = deepScanOptions({ ...options, mode: "deep" });
  let document: TomlTable = {};
  // Complete saved settings do not depend on today's ambient configuration.
  if (!DEEP_SCAN_SETTINGS.every(([name]) => explicit[name] !== undefined)) {
    document = await readDeepScanDocument(source, signal);
  }
  const configured = document["deep_scan"] ?? {};
  if (!isTomlTable(configured)) {
    throw new CodexSecurityError(
      `Codex Security configuration [deep_scan] at ${source} must be a TOML table.`,
    );
  }
  const keys = new Set<string>(allSettings.map(([, key]) => key));
  const unknown = Object.keys(configured).filter((key) => !keys.has(key));
  if (unknown.length > 0) {
    throw new CodexSecurityError(
      `Unknown Codex Security Deep Scan configuration ${unknown.join(", ")} in ${source}.`,
    );
  }
  const settings: ResolvedDeepScanConfig["settings"] = {
    ...DEFAULT_DEEP_SCAN_SETTINGS,
  };
  const sources = {} as DeepScanSources;
  for (const [name, key] of DEEP_SCAN_SETTINGS) {
    const override = explicit[name];
    const legacy = Object.hasOwn(configured, key) ? configured[key] : undefined;
    if (override !== undefined) {
      settings[name] = override;
      sources[name] = "override";
    } else if (legacy !== undefined) {
      sources[name] = "legacy";
      if (name !== "workers" || legacy !== "auto")
        settings[name] = requireDeepScanValue(
          name,
          legacy,
          `${key} in ${source}`,
        );
    } else sources[name] = "default";
  }
  for (const [name, key] of DISCOVERY_SETTINGS) {
    const value = explicit[name] ?? configured[key];
    if (value === undefined) continue;
    settings[name] = requireDeepScanValue(name, value, key);
    sources[name] = explicit[name] === undefined ? "legacy" : "override";
  }
  return {
    settings,
    sources,
    source,
    document,
  };
}

interface WorkerRuntime {
  config: JsonObject;
  artifactEnvironmentId?: string;
  environment?: Record<string, string>;
  nativeProfile?: string;
}

export async function writeDeepScanConfig(
  destination: string,
  resolved: ResolvedDeepScanConfig,
  { config, environment, nativeProfile, artifactEnvironmentId }: WorkerRuntime,
): Promise<void> {
  const [source, target] = await Promise.all([
    canonicalConfigPath(resolved.source),
    runtimeConfigPath(destination),
  ]);
  if (relative(source, target) === "")
    throw new CodexSecurityError(
      "Deep Scan worker settings must be separate from the user's configuration.",
    );
  // Only a live executor lease can route the artifact server off "local".
  const { artifact_environment_id: _ignored, ...workerConfig } = config;
  await writeCodexConfig(destination, {
    ...resolved.document,
    worker_runtime: {
      ...workerConfig,
      ...(artifactEnvironmentId && {
        artifact_environment_id: artifactEnvironmentId,
      }),
      ...(environment && { environment }),
      ...(nativeProfile && { native_profile: nativeProfile }),
    },
    deep_scan: Object.fromEntries(
      allSettings
        .filter(([name]) => resolved.settings[name] !== undefined)
        .map(([name, key]) => [key, resolved.settings[name]!]),
    ),
  });
}

async function runtimeConfigPath(path: string): Promise<string> {
  try {
    return await canonicalConfigPath(path);
  } catch (error) {
    if (
      nodeErrorCode(error) !== "ELOOP" ||
      !(await lstat(path)).isSymbolicLink()
    )
      throw error;
    // A stale cyclic file link is replaced by writeCodexConfig's atomic rename.
    // Errors resolving its parent (or the ambient source) still fail the write.
    return join(await canonicalConfigPath(dirname(path)), basename(path));
  }
}

async function readDeepScanDocument(
  source: string,
  signal?: AbortSignal,
): Promise<TomlTable> {
  try {
    return parseToml(await readUtf8File(source, signal), {
      integersAsBigInt: "asNeeded",
    });
  } catch (error) {
    if (error instanceof CodexSecurityError) throw error;
    if (nodeErrorCode(error) === "ENOENT") return {};
    throw new CodexSecurityError(
      `Cannot read Codex Security configuration at ${source}.`,
      { cause: error },
    );
  }
}
