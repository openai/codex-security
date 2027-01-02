import { readFile, realpath } from "node:fs/promises";
import { homedir } from "node:os";
import { extname, isAbsolute, resolve } from "node:path";
import Ajv, { type ValidateFunction } from "ajv";
import { DEEP_SCAN_SETTINGS, hoursConflict } from "../deep-scan-settings.js";
import { decodeUtf8 } from "../helpers/utf8.js";
import { parseProjectConfigData } from "../project-config-data.js";
import schema from "./project-config.schema.json";
import type { ValidationProviderConfiguration } from "#validation-runtime";

type SetupMode = "standard" | "deep";

type ProjectConfig<Validation> = {
  scan?: {
    mode?: SetupMode;
    validation?: Validation;
    max_time_minutes?: number;
    deep?: Partial<Record<(typeof DEEP_SCAN_SETTINGS)[number][2], number>>;
  };
  [key: string]: unknown;
};

type ProjectConfigInput = ProjectConfig<
  Partial<ValidationProviderConfiguration>
>;
let validate: ValidateFunction<ProjectConfigInput> | undefined;

export interface DeepScanProjectConfig {
  path: string;
  settings: Partial<Record<(typeof DEEP_SCAN_SETTINGS)[number][0], number>>;
  validation?: ValidationProviderConfiguration;
}

/** Read only an explicitly selected file; repository configuration is never discovered. */
export async function readSelectedProjectConfig(
  file: string,
  canonicalTarget: string,
  setupMode: SetupMode,
) {
  const spelling =
    process.platform !== "win32" && file.startsWith("~\\")
      ? file.replaceAll("\\", "/")
      : file;
  const selected = spelling.replace(/^~(?=$|[/\\])/, () => homedir());
  if (
    !selected.isWellFormed() ||
    (!isAbsolute(selected) && !canonicalTarget.isWellFormed())
  )
    throw new Error("Project configuration path must be valid UTF-8.");
  const extension = extname(selected).toLowerCase();
  if (![".json", ".yaml", ".yml"].includes(extension)) {
    throw new Error(
      "Project configuration must be a .yaml, .yml, or .json file.",
    );
  }
  let requested = selected;
  if (process.platform === "win32")
    requested = resolve(canonicalTarget, selected);
  // Preserve POSIX symlink traversal before a subsequent "..".
  else if (!isAbsolute(selected)) requested = `${canonicalTarget}/${selected}`;
  const path = decodeUtf8(await realpath(requested, { encoding: "buffer" }));
  const text = decodeUtf8(await readFile(path));
  let value: unknown;
  try {
    value = await parseProjectConfigData(text, extension);
  } catch (error) {
    throw new Error(
      `Cannot parse project configuration at ${path}: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }
  validate ??= new Ajv({ allErrors: true }).compile<ProjectConfigInput>(schema);
  if (!validate(value)) {
    throw new Error(
      `Invalid project configuration at ${path}: ${validate.errors!.map((issue) => `${issue.instancePath || "configuration"}: ${issue.keyword === "additionalProperties" ? `Unknown key ${issue.params["additionalProperty"]}.` : issue.message}`).join("; ")}`,
    );
  }
  const supported =
    setupMode === "deep"
      ? ["mode", "max_time_minutes", "deep", "validation"]
      : ["mode", "validation"];
  const unsupported = [
    ...Object.keys(value).filter((key) => !["$schema", "scan"].includes(key)),
    ...Object.keys(value.scan ?? {})
      .filter((key) => !supported.includes(key))
      .map((key) => `scan.${key}`),
  ];
  if (unsupported.length > 0) {
    throw new Error(
      setupMode === "deep"
        ? `Unsupported native Deep Scan project settings: ${unsupported.join(", ")}. Only scan.mode, scan.max_time_minutes, scan.deep, and scan.validation are supported.`
        : `Unsupported project settings for this scan: ${unsupported.join(", ")}. Only scan.mode and scan.validation are supported.`,
    );
  }
  if (value.scan?.mode !== undefined && value.scan.mode !== setupMode) {
    throw new Error(
      `The selected project configuration must use scan.mode: ${setupMode} or omit scan.mode.`,
    );
  }
  // Provider settings alone do not authorize automatic validation. Keep
  // manual destinations out of the workbench and its saved grants.
  const { scan, ...fields } = value;
  const input: ProjectConfig<ValidationProviderConfiguration> = fields;
  if (scan) {
    const { validation, ...settings } = scan;
    input.scan = settings;
    if (validation) {
      const { provider, continuum } = validation;
      input.scan.validation = provider ? { provider, continuum } : undefined;
    }
  }
  return { path, input };
}

export async function readDeepScanProjectConfig(
  file: string | undefined,
  canonicalTarget: string,
): Promise<DeepScanProjectConfig | undefined> {
  if (file === undefined) return undefined;
  const { path, input } = await readSelectedProjectConfig(
    file,
    canonicalTarget,
    "deep",
  );
  const settings: DeepScanProjectConfig["settings"] = {};
  for (const [name, , field] of DEEP_SCAN_SETTINGS) {
    const value = input.scan?.deep?.[field];
    if (value !== undefined) settings[name] = value;
  }
  const minutes = input.scan?.max_time_minutes;
  if (minutes !== undefined) {
    if (minutes > 5760)
      throw new Error(
        "Deep Scan scan.max_time_minutes must be no greater than 5760 minutes.",
      );
    const hours = minutes / 60;
    if (hoursConflict(hours, settings.maxTimeHours)) {
      throw new Error(
        "Conflicting scan.max_time_minutes and scan.deep.max_time_hours settings.",
      );
    }
    settings.maxTimeHours = hours;
  }
  return {
    path,
    settings,
    ...(input.scan?.validation && { validation: input.scan.validation }),
  };
}
