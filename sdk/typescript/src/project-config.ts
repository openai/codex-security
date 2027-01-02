import { isUtf8 } from "node:buffer";
import { existsSync, lstatSync, statSync } from "node:fs";
import { readFile, realpath } from "node:fs/promises";
import {
  basename,
  dirname,
  extname,
  isAbsolute,
  relative,
  resolve,
  sep,
} from "node:path";
import { pathToFileURL } from "node:url";
import Ajv from "ajv";
import {
  DEFAULT_CODEX_CONFIG,
  deepMerge,
  isExternalModelProvider,
  nativeOverrideLayer,
  scanModelProvider,
  selectedScanProfile,
  type JsonObject,
} from "./config.js";
import { ConfigurationError, errorMessage } from "./errors.js";
import { DEFAULT_DEEP_SCAN_SETTINGS } from "./deep-scan-defaults.js";
import type { AbsolutePath } from "./config-path.js";
import { deepScanOptions, type DeepScanSources } from "./deep-config.js";
import {
  DEFAULT_DECISIONS_CUTOFF,
  DEFAULT_EVENT_BATCH_SIZE,
  DEFAULT_EVENT_MAX_WAIT_SECONDS,
  projectConfigJsonSchema,
  validationConfigConflict,
  type ProjectConfigInput,
  type ProjectScope,
} from "./project-config-schema.js";
import { assertUniqueJsonKeys } from "./json-keys.js";
import { asRecord, isRecord } from "./record.js";
import type { MonitorSecurityEventsOptions } from "./monitor-events.js";
import { resolveInputPath } from "./runtime.js";
import { resolveLeadSources } from "./scan-leads.js";
import {
  DEFAULT_SCAN_AUTH,
  DEFAULT_SCAN_MODE,
  DEEP_SCAN_SETTINGS,
  pickScanSettings,
  type DeepScanOptions,
  type ResolvedScanSettings,
  type ScanSettings,
} from "./scan-settings.js";
import { DiffTarget, pathAncestors, type ScanTarget } from "./targets.js";
import { PACKAGE_NAME, SHORT_CLI_NAME } from "./version.js";

const validateProjectConfig = new Ajv({
  allErrors: true,
}).compile<ProjectConfigInput>(projectConfigJsonSchema());

export interface ProjectConfigSource {
  path?: string;
  directory: string;
  input: ProjectConfigInput;
}

export interface ResolvedProjectConfig {
  validation?: ProjectConfigInput["validation"];
  /** @deprecated Use validation. Present only for legacy project files. */
  exploitability?: ProjectConfigInput["exploitability"];
  config: { codexOverrides: JsonObject };
  options: ResolvedScanSettings;
  reviewEvents?: ReturnType<typeof projectReviewEventSettings>;
  sources: ConfigurationSources;
  projectConfig?: ProjectConfigProvenance;
}

export function projectReviewEventSettings(
  settings: NonNullable<ProjectConfigInput["review_events"]>,
): Pick<
  MonitorSecurityEventsOptions,
  "batchSize" | "maxWaitSeconds" | "screenWithDecisions" | "decisionsCutoff"
> {
  return {
    ...(settings.batch_size === undefined
      ? {}
      : { batchSize: settings.batch_size }),
    ...(settings.max_wait_seconds === undefined
      ? {}
      : { maxWaitSeconds: settings.max_wait_seconds }),
    ...(settings.screen_with_decisions === undefined
      ? {}
      : { screenWithDecisions: settings.screen_with_decisions }),
    ...(settings.decisions_cutoff === undefined
      ? {}
      : { decisionsCutoff: settings.decisions_cutoff }),
  };
}

export function projectValidation(input: ProjectConfigInput | undefined) {
  return input?.validation ?? input?.exploitability;
}

export type ConfigurationSource = "default" | "legacy" | "project" | "cli";
const BASE_SETTING_KEYS = {
  auth: "auth",
  mode: "scan.mode",
  maxTimeMinutes: "scan.max_time_minutes",
  cyberAccessProgram: "scan.cyber_access_program",
  ownerSuggestions: "scan.owner_suggestions",
  target: "scan.scope",
  excludePaths: "scan.exclude_paths",
  knowledgeBasePaths: "scan.knowledge_base",
  scanPromptFile: "scan.instructions_file",
  validationPromptFile: "scan.validation_file",
  validationProvider: "scan.validation.provider",
  outputDir: "output.directory",
  failureSeverity: "policy.fail_on_severity",
  maxCostUsd: "limits.max_cost_usd_per_scan",
} as const;
const PROJECT_SETTING_KEYS = {
  ...BASE_SETTING_KEYS,
  leadSources: "scan.inputs",
  leadWorkers: "scan.lead_workers",
  onLeadResolutionFailure: "scan.on_lead_resolution_failure",
} as const satisfies Partial<Record<keyof ScanSettings, string>>;
type BaseSettingKey =
  (typeof BASE_SETTING_KEYS)[keyof typeof BASE_SETTING_KEYS];
export type ScopeProvenanceKey =
  "scan.scope" | "scan.scope.diff.head" | "scan.scope.working_tree.base";
export type ProvenanceKey =
  | (typeof PROJECT_SETTING_KEYS)[keyof typeof PROJECT_SETTING_KEYS]
  | ScopeProvenanceKey
  | `scan.deep.${(typeof DEEP_SCAN_SETTINGS)[number][2]}`
  | `codex.${string}`;
export type ConfigurationSources = Readonly<
  Record<BaseSettingKey, ConfigurationSource> &
    Partial<Record<ProvenanceKey, ConfigurationSource>>
>;
export interface ProjectConfigProvenance {
  path: string;
  sources: ConfigurationSources;
}

/** Build a complete, immutable source map after layer and preflight resolution. */
export function configurationSources(
  values: Partial<Record<ProvenanceKey, ConfigurationSource>> = {},
  deepSources?: DeepScanSources,
): ConfigurationSources {
  const sources = {
    ...Object.fromEntries(
      Object.values(BASE_SETTING_KEYS).map((key) => [key, "default"]),
    ),
    ...values,
  } as Record<BaseSettingKey, ConfigurationSource> &
    Partial<Record<ProvenanceKey, ConfigurationSource>>;
  for (const [name, , key] of DEEP_SCAN_SETTINGS) {
    const source = deepSources?.[name];
    if (source !== undefined && source !== "override")
      sources[`scan.deep.${key}`] = source;
  }
  return Object.freeze(sources);
}

export async function loadProjectConfig(
  file: string,
  directory = process.cwd(),
): Promise<ResolvedProjectConfig> {
  return resolveScanSettings(
    await readProjectConfig(file, directory),
    {},
    directory,
  );
}

export function resolveProjectConfig(
  input: ProjectConfigInput,
  directory = process.cwd(),
): ResolvedProjectConfig {
  requireProjectConfig(input);
  return resolveScanSettings(
    { input, directory: resolve(directory) },
    {},
    directory,
  );
}

/** Resolve directory aliases through parent traversals while retaining the selected filename. */
export async function resolveConfigParent(path: string): Promise<string> {
  if (!path.split(sep).includes("..")) return path;
  const parent = await realpath(dirname(path), { encoding: "buffer" });
  if (!isUtf8(parent))
    throw new Error(
      "The resolved configuration directory is not a valid UTF-8 path.",
    );
  return resolve(parent.toString(), basename(path));
}

export async function readProjectConfig(
  file: string,
  directory = process.cwd(),
): Promise<ProjectConfigSource> {
  let path: string = resolveInputPath(file, directory);
  const extension = projectConfigExtension(path);
  let text: string;
  try {
    path = await resolveConfigParent(path);
    const bytes = await readFile(path);
    if (!isUtf8(bytes))
      throw new Error("Project configuration must be valid UTF-8.");
    text = bytes.toString("utf8");
  } catch (error) {
    throw new ConfigurationError(
      `Cannot read project configuration at ${path}: ${errorMessage(error)}`,
      { cause: error },
    );
  }
  let value: unknown;
  try {
    if (extension === ".json") {
      const json = text.replace(/^\uFEFF/u, "");
      value = JSON.parse(json);
      assertUniqueJsonKeys(json);
    } else {
      const { parseDocument } = await import("yaml");
      const document = parseDocument(text, { prettyErrors: false });
      if (document.errors.length > 0) throw document.errors[0];
      // Keep YAML's expansion guard while allowing repeated native profiles.
      value = document.toJS({ maxAliasCount: 10_000 });
    }
  } catch (error) {
    throw new ConfigurationError(
      `Cannot parse project configuration at ${path}: ${errorMessage(error)}`,
      { cause: error },
    );
  }
  requireProjectConfig(value, path);
  return { path, directory: dirname(path), input: value };
}

function projectConfigExtension(path: string): string {
  const extension = extname(path).toLowerCase();
  if (![".yaml", ".yml", ".json"].includes(extension)) {
    throw new ConfigurationError(
      "Project configuration must be a .yaml, .yml, or .json file.",
    );
  }
  return extension;
}

export function projectConfigStarter(
  path: string,
  directory = process.cwd(),
): string {
  const schemaPath = resolve(
    directory,
    "node_modules",
    PACKAGE_NAME,
    "schemas/project-config.schema.json",
  );
  const relativeSchema = relative(
    dirname(resolve(directory, path)),
    schemaPath,
  );
  const schema = isAbsolute(relativeSchema)
    ? pathToFileURL(schemaPath).href
    : `${relativeSchema.startsWith(".") ? "" : "./"}${encodeURI(
        relativeSchema.split(sep).join("/"),
      ).replace(/[#?]/gu, encodeURIComponent)}`;
  const hasSchema = existsSync(schemaPath);
  if (projectConfigExtension(path) === ".json")
    return `${JSON.stringify(hasSchema ? { $schema: schema } : {}, null, 2)}\n`;
  return [
    "# This file is trusted like CLI options. Keep it outside untrusted inputs.",
    ...(hasSchema
      ? [`$schema: ${schema}`]
      : ["# Replace the empty mapping below when enabling settings.", "{}"]),
    "",
    "# Uncomment the settings you want to override. Defaults remain unpinned.",
    `# auth: ${DEFAULT_SCAN_AUTH}`,
    "# scan:",
    `#   mode: ${DEFAULT_SCAN_MODE}`,
    "#   scope:",
    "#     paths: [src] # Relative to each selected repository.",
    "#   exclude_paths: [examples] # Relative to each selected repository.",
    "#   knowledge_base: [] # Paths relative to this file.",
    "#   inputs: [dependencies, results.sarif] # Automatic OSV lookup, SARIF file, or both.",
    "#   instructions_file: instructions.md",
    "#   validation_file: validation.md # Standard mode only.",
    "#   max_time_minutes: 15 # Advisory in Standard; enforced discovery limit in Deep.",
    "#   deep: # Used when mode is deep.",
    ...DEEP_SCAN_SETTINGS.filter(([name]) => name !== "maxTimeHours").map(
      ([name, , key]) => `#     ${key}: ${DEFAULT_DEEP_SCAN_SETTINGS[name]}`,
    ),
    `# validation: # Settings for ${SHORT_CLI_NAME} validate.`,
    "#   scope:",
    "#     instructions: Check callers in production services and workers.",
    "# codex:",
    `#   model: ${DEFAULT_CODEX_CONFIG["model"]}`,
    `#   model_reasoning_effort: ${DEFAULT_CODEX_CONFIG["model_reasoning_effort"]}`,
    "# limits:",
    "#   max_cost_usd_per_scan: 10 # Optional limit per scan attempt.",
    "# review_events:",
    `#   batch_size: ${DEFAULT_EVENT_BATCH_SIZE}`,
    `#   max_wait_seconds: ${DEFAULT_EVENT_MAX_WAIT_SECONDS}`,
    "#   screen_with_decisions: false",
    `#   decisions_cutoff: ${DEFAULT_DECISIONS_CUTOFF}`,
    "# policy:",
    "#   fail_on_severity: high # Omitted by default (report only).",
    "# output:",
    "#   directory: ../scan-results # Outside the selected repositories.",
    "",
  ].join("\n");
}

function requireProjectConfig(
  value: unknown,
  path?: string,
): asserts value is ProjectConfigInput {
  if (!validateProjectConfig(value)) {
    const issues = validateProjectConfig
      .errors!.map((issue) => {
        if (issue.schemaPath === "#/not") return validationConfigConflict;
        const message =
          issue.keyword === "additionalProperties"
            ? `Unknown key ${issue.params["additionalProperty"]}.`
            : issue.message;
        return `${issue.instancePath || "configuration"}: ${message}`;
      })
      .join("; ");
    throw new ConfigurationError(
      `Invalid project configuration${path === undefined ? "" : ` at ${path}`}: ${issues}`,
    );
  }
}

function outputPath(value: string, directory: string): AbsolutePath {
  const requested = resolveInputPath(value, directory);
  const parts = requested.split(sep);
  const parent = parts.lastIndexOf("..");
  if (parent < 0) return requested;
  const prefix = parts.slice(0, parent + 1).join(sep);
  try {
    // Keep redirected traversals and blocking entries visible to output validation.
    for (const ancestor of pathAncestors(prefix)) {
      const selected = lstatSync(ancestor, {
        bigint: true,
        throwIfNoEntry: false,
      });
      if (!selected) continue;
      if (!selected.isDirectory()) return requested;
      const lexical = statSync(resolve(ancestor), { bigint: true });
      if (selected.dev !== lexical.dev || selected.ino !== lexical.ino)
        return requested;
      break;
    }
  } catch {
    return requested;
  }
  return resolve(requested) as AbsolutePath;
}

const PROVIDER_ROUTING_AND_AUTH = [
  "base_url",
  "env_key",
  "auth",
  "requires_openai_auth",
  "experimental_bearer_token",
  "aws",
  "http_headers",
  "env_http_headers",
  "query_params",
];

export function resolveNativeConfig(project?: JsonObject, cli?: JsonObject) {
  type Table = Record<string, unknown>;
  type Layer = "default" | "project" | "cli";
  const sources: Record<Layer, Record<string, Layer>> = {
    default: {},
    project: {},
    cli: {},
  };
  const contains = (values: Table, key: string) =>
    Object.prototype.propertyIsEnumerable.call(values, key);
  const table = (values: Table, key: string) =>
    contains(values, key) ? asRecord(values[key]) : undefined;

  function visit(
    prefix: string,
    defaults: Table = {},
    project: Table = {},
    cli: Table = {},
  ) {
    const settings = { ...defaults, ...project, ...cli };
    for (const [key, value] of Object.entries(settings)) {
      const path = `${prefix}.${key}`;
      if (isRecord(value)) {
        // A CLI table replacing a project scalar can restore nested defaults.
        visit(path, table(defaults, key), table(project, key), table(cli, key));
      } else if (contains(cli, key)) {
        sources.cli[path] = "cli";
      } else if (contains(project, key)) {
        sources.project[path] = "project";
      } else {
        sources.default[path] = "default";
      }
    }
  }

  const cliLayer = nativeOverrideLayer(cli);
  const projectLayer = nativeOverrideLayer(project, cliLayer);
  // Keep the layers intact for provenance. A selected profile can override
  // a root --codex model_provider, while --provider also sets the profile.
  const codexOverrides = deepMerge({ ...projectLayer }, cliLayer);
  const profile = codexOverrides["profile"] ?? null;
  const provider = scanModelProvider(codexOverrides);
  if (
    isExternalModelProvider(provider) &&
    provider === scanModelProvider({ ...cliLayer, profile })
  ) {
    const selected = selectedScanProfile({ ...projectLayer, profile });
    for (const config of [projectLayer, selected]) {
      if (!config) continue;
      const settings = asRecord(table(config, "model_providers")?.[provider]);
      if (!settings) continue;
      const field = PROVIDER_ROUTING_AND_AUTH.find((key) =>
        Object.hasOwn(settings, key),
      );
      if (field) {
        throw new ConfigurationError(
          `Project configuration cannot set model_providers.${provider}.${field} for a CLI-selected provider. Use a native Codex profile or --codex.`,
        );
      }
    }
  }
  visit("codex", DEFAULT_CODEX_CONFIG, projectLayer, cliLayer);
  return {
    codexOverrides,
    // Literal dotted keys can share a flattened name. Apply higher layers last.
    sources: { ...sources.default, ...sources.project, ...sources.cli },
  };
}

export function resolveScanOptions(
  project: ProjectConfigSource | undefined,
  overrides: Partial<ScanSettings>,
  directory: string,
) {
  const file = project?.input;
  const scan = file?.scan;
  const sources: Partial<Record<ProvenanceKey, ConfigurationSource>> = {};
  const choose = <T>(
    key: ProvenanceKey,
    configured: T | undefined,
    explicit: T | undefined,
  ): T | undefined => {
    if (explicit !== undefined) {
      sources[key] = "cli";
      return explicit;
    }
    if (configured !== undefined) sources[key] = "project";
    return configured;
  };
  const projectDirectory = project?.directory ?? directory;
  const pathSetting = <Key extends keyof typeof PROJECT_SETTING_KEYS, Value>(
    key: Key,
    configured: ScanSettings[Key],
    map: (value: NonNullable<ScanSettings[Key]>, directory: string) => Value,
  ) => {
    const explicit = overrides[key];
    const value = choose(PROJECT_SETTING_KEYS[key], configured, explicit);
    if (value !== undefined)
      return map(value, explicit === undefined ? projectDirectory : directory);
  };
  const setting = <Key extends keyof typeof PROJECT_SETTING_KEYS>(
    key: Key,
    configured: ScanSettings[Key],
  ) => choose(PROJECT_SETTING_KEYS[key], configured, overrides[key]);
  const mode = setting("mode", scan?.mode) ?? DEFAULT_SCAN_MODE;
  const explicitDeep = deepScanOptions({
    ...overrides,
    maxTimeMinutes: undefined,
    mode,
  });
  const target =
    setting("target", projectScopeTarget(scan?.scope)) ?? "repository";
  const configuredDeep = scan?.deep;
  const explicitTime =
    overrides.maxTimeMinutes !== undefined ||
    overrides.maxTimeHours !== undefined;
  const maxTimeMinutes = setting(
    "maxTimeMinutes",
    explicitTime ? undefined : scan?.max_time_minutes,
  );
  const deep: DeepScanOptions = {};
  if (mode === "deep") {
    for (const [name, , field] of DEEP_SCAN_SETTINGS) {
      const value = choose(
        `scan.deep.${field}`,
        name === "maxTimeHours" && explicitTime
          ? undefined
          : configuredDeep?.[field],
        explicitDeep[name],
      );
      if (value !== undefined) deep[name] = value;
    }
  }

  const knowledgeBasePaths =
    pathSetting("knowledgeBasePaths", scan?.knowledge_base, (paths, base) =>
      paths.map((path) => resolveInputPath(path, base)),
    ) ?? [];
  const leadSources = pathSetting(
    "leadSources",
    scan?.inputs,
    resolveLeadSources,
  );
  const settings: ResolvedScanSettings = {
    ...pickScanSettings(overrides),
    auth: setting("auth", file?.auth) ?? DEFAULT_SCAN_AUTH,
    cyberAccessProgram: setting(
      "cyberAccessProgram",
      scan?.cyber_access_program,
    ),
    mode,
    maxTimeMinutes,
    leadSources: leadSources?.length ? leadSources : undefined,
    // Only the caller can authorize access outside the checkout.
    dependencySources: overrides.dependencySources?.map((path) =>
      resolveInputPath(path, directory),
    ),
    leadWorkers: setting(
      "leadWorkers",
      overrides.leadSources?.length === 0 ? undefined : scan?.lead_workers,
    ),
    onLeadResolutionFailure: setting(
      "onLeadResolutionFailure",
      overrides.leadSources && !overrides.leadSources.includes("dependencies")
        ? undefined
        : scan?.on_lead_resolution_failure,
    ),
    target,
    excludePaths: setting("excludePaths", scan?.exclude_paths),
    ownerSuggestions: setting("ownerSuggestions", scan?.owner_suggestions),
    knowledgeBasePaths,
    scanPromptFile: pathSetting(
      "scanPromptFile",
      scan?.instructions_file,
      resolveInputPath,
    ),
    validationPromptFile: pathSetting(
      "validationPromptFile",
      scan?.validation_file,
      resolveInputPath,
    ),
    validationProvider: setting("validationProvider", scan?.validation),
    postScanPromptFile:
      overrides.postScanPromptFile === undefined
        ? undefined
        : resolveInputPath(overrides.postScanPromptFile, directory),
    outputDir: pathSetting("outputDir", file?.output?.directory, outputPath),
    failureSeverity: setting("failureSeverity", file?.policy?.fail_on_severity),
    maxCostUsd: setting("maxCostUsd", file?.limits?.max_cost_usd_per_scan),
    ...deep,
  };
  if (settings.leadSources?.length)
    sources[PROJECT_SETTING_KEYS.leadWorkers] ??= "default";
  if (settings.leadSources?.includes("dependencies"))
    sources[PROJECT_SETTING_KEYS.onLeadResolutionFailure] ??= "default";
  return { options: settings, sources };
}

export function resolveScanSettings(
  project: ProjectConfigSource | undefined,
  overrides: Partial<ScanSettings> & { codexOverrides?: JsonObject },
  directory: string,
  scopeSources: Partial<Record<ScopeProvenanceKey, ConfigurationSource>> = {},
): ResolvedProjectConfig {
  const file = project?.input;
  const scan = resolveScanOptions(project, overrides, directory);
  const native = resolveNativeConfig(file?.codex, overrides.codexOverrides);
  const resolvedSources = configurationSources({
    ...scan.sources,
    ...native.sources,
    ...scopeSources,
  });
  const validation = structuredClone(projectValidation(file));
  return {
    config: { codexOverrides: native.codexOverrides },
    options: scan.options,
    ...(file?.review_events === undefined
      ? {}
      : { reviewEvents: projectReviewEventSettings(file.review_events) }),
    sources: resolvedSources,
    ...(validation === undefined ? {} : { validation }),
    ...(file?.exploitability === undefined
      ? {}
      : { exploitability: validation }),
    ...(project?.path === undefined
      ? {}
      : { projectConfig: { path: project.path, sources: resolvedSources } }),
  };
}

export function projectScopeTarget(
  scope: ProjectScope | undefined,
): ScanTarget | undefined {
  if (scope === undefined) return undefined;
  if ("paths" in scope) return [...scope.paths];
  if ("diff" in scope) return DiffTarget.refs(scope.diff);
  return DiffTarget.workingTree(scope.working_tree);
}
