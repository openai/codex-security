import type { ScanPricingContext } from "./cost-model.js";
import { randomUUID } from "node:crypto";
import { mkdir, open, readFile, rename, unlink } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { inspect } from "node:util";
import type { CyberAccessProgram } from "@openai/codex-sdk";
import { parse, stringify, TomlError } from "smol-toml";
import { ConfigurationError, errorMessage } from "./errors.js";

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonValue[] | JsonObject;
export interface JsonObject {
  [key: string]: JsonValue;
}

export interface CodexSecurityConfig {
  pluginPath?: string;
  codexOverrides?: JsonObject;
  pythonPath?: string;
}

export interface ScanModelConfiguration {
  model: string;
  reasoningEffort: string;
}

export const OPENROUTER_CODEX_PROVIDER = {
  name: "OpenRouter",
  base_url: "https://openrouter.ai/api/v1",
  env_key: "OPENROUTER_API_KEY",
  wire_api: "responses",
} as const satisfies JsonObject;

export const FIREWORKS_CODEX_PROVIDER = {
  name: "Fireworks AI",
  base_url: "https://api.fireworks.ai/inference/v1",
  env_key: "FIREWORKS_API_KEY",
  wire_api: "responses",
} as const satisfies JsonObject;

export const BASALT_DEFAULT_BASE_URL = "http://127.0.0.1:8080/v1";
export const BASALT_DEFAULT_MODEL = "ds41-local";
export const BASALT_CONTEXT_WINDOW = 303104;
export const BASALT_AUTO_COMPACT_TOKEN_LIMIT = 245760;
export const BASALT_DEFAULT_EFFORT = "low";
export const BASALT_MAX_OUTPUT_TOKENS = 32768;

export const BASALT_CODEX_PROVIDER = {
  name: "Basalt Local",
  base_url: BASALT_DEFAULT_BASE_URL,
  env_key: "BASALT_API_KEY",
  wire_api: "responses",
  requires_openai_auth: false,
} as const satisfies JsonObject;

export const EXTERNAL_CODEX_PROVIDERS = {
  openrouter: OPENROUTER_CODEX_PROVIDER,
  fireworks: FIREWORKS_CODEX_PROVIDER,
  basalt: BASALT_CODEX_PROVIDER,
} as const;

/** @internal Normalize a local Basalt endpoint to its Responses API root. */
export function basaltBaseUrl(value: string): string {
  const trimmed = value.trim().replace(/\/+$/u, "");
  if (!trimmed) return BASALT_DEFAULT_BASE_URL;
  return /\/v1$/u.test(trimmed) ? trimmed : `${trimmed}/v1`;
}

/** @internal Resolve the local Basalt provider definition, honoring BASALT_BASE_URL. */
export function basaltProviderDefinition(
  environment: Readonly<Record<string, string | undefined>> = process.env,
): JsonObject {
  const override = environment["BASALT_BASE_URL"];
  return {
    ...BASALT_CODEX_PROVIDER,
    ...(override?.trim() ? { base_url: basaltBaseUrl(override) } : {}),
  };
}

/** @internal Apply DeepSeek-oriented defaults without replacing explicit settings. */
export function basaltModelDefaults(
  input: JsonObject,
  environment: Readonly<Record<string, string | undefined>> = process.env,
): JsonObject {
  const config = structuredClone(input);
  if (scanModelProvider(config) !== "basalt") return config;
  const setDefault = (key: string, value: JsonValue) => {
    if (config[key] === undefined) config[key] = value;
  };
  setDefault("model", BASALT_DEFAULT_MODEL);
  setDefault("model_reasoning_effort", BASALT_DEFAULT_EFFORT);
  setDefault("model_reasoning_summary", "none");
  setDefault("show_raw_agent_reasoning", false);
  setDefault("model_context_window", BASALT_CONTEXT_WINDOW);
  setDefault("model_auto_compact_token_limit", BASALT_AUTO_COMPACT_TOKEN_LIMIT);
  setDefault("model_verbosity", "low");
  const features = isObject(config["features"])
    ? { ...config["features"] }
    : {};
  if (features["plugins"] === undefined) features["plugins"] = true;
  if (features["goals"] === undefined) features["goals"] = false;
  config["features"] = features;
  const providers = isObject(config["model_providers"])
    ? { ...config["model_providers"] }
    : {};
  const existing = isObject(providers["basalt"])
    ? { ...providers["basalt"] }
    : {};
  const definition = basaltProviderDefinition(environment);
  if (
    environment["BASALT_BASE_URL"]?.trim() &&
    (existing["base_url"] === undefined ||
      existing["base_url"] === BASALT_DEFAULT_BASE_URL)
  ) {
    existing["base_url"] = definition["base_url"] ?? BASALT_DEFAULT_BASE_URL;
  }
  providers["basalt"] = { ...definition, ...existing };
  config["model_providers"] = providers;
  return config;
}

export type ExternalModelProvider = keyof typeof EXTERNAL_CODEX_PROVIDERS;

export function isExternalModelProvider(
  provider: unknown,
): provider is ExternalModelProvider {
  return (
    typeof provider === "string" &&
    Object.hasOwn(EXTERNAL_CODEX_PROVIDERS, provider)
  );
}

export const DAYBREAK_FEATURES = [
  "cli_daybreak",
  "api_key_cyber_access_programs",
  "api_key_model_discovery",
] as const;

export const MODEL_FILE_SETTINGS = [
  "model_instructions_file",
  "model_catalog_json",
  "experimental_compact_prompt_file",
] as const;

export const PREFERRED_PATCH_MODEL = "gpt-6.2-astra";

export const DEFAULT_CODEX_CONFIG: Readonly<JsonObject> = Object.freeze({
  approval_policy: "on-request",
  approvals_reviewer: "auto_review",
  cli_auth_credentials_store: "auto",
  model: "gpt-5.6-sol",
  model_reasoning_effort: "xhigh",
  model_reasoning_summary: "detailed",
  show_raw_agent_reasoning: true,
  features: Object.freeze({
    plugins: true,
    goals: true,
    multi_agent_v2: Object.freeze({
      enabled: true,
      max_concurrent_threads_per_session: 9,
    }),
  }),
  // Credential read denials require the elevated Windows sandbox backend.
  windows: Object.freeze({
    sandbox: "elevated",
  }),
});

/** @internal Authentication settings shared by login and model commands. */
export const CODEX_AUTH_CONFIG_KEYS = [
  "cli_auth_credentials_store",
  "forced_login_method",
  "forced_chatgpt_workspace_id",
] as const;

/** Report the parser reason and location for Codex settings. */
export function parseCodexSettings(contents: string): JsonObject {
  try {
    return parse(contents, { integersAsBigInt: "asNeeded" }) as JsonObject;
  } catch (error) {
    if (!(error instanceof TomlError)) throw error;
    const reason = error.message.slice(0, -error.codeblock.length - 2);
    throw new ConfigurationError(
      `${reason} (line ${error.line}, column ${error.column})`,
    );
  }
}

/**
 * @internal Read only the native sign-in preferences. Scans with independently
 * supplied credentials may not have access to the ambient home.
 */
export async function readCodexAuthConfig(
  home: string,
  required = false,
): Promise<JsonObject> {
  let config: JsonObject;
  try {
    config = parse(await readFile(join(home, "config.toml"), "utf8"), {
      integersAsBigInt: "asNeeded",
    }) as JsonObject;
  } catch (error) {
    if (!required || (error as NodeJS.ErrnoException).code === "ENOENT")
      return {};
    throw new ConfigurationError(
      `Could not read Codex sign-in settings from ${join(home, "config.toml")}: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }
  return codexAuthConfig(config);
}

export function codexAuthConfig(config: JsonObject): JsonObject {
  return Object.fromEntries(
    CODEX_AUTH_CONFIG_KEYS.flatMap((key) =>
      config[key] === undefined ? [] : [[key, config[key]]],
    ),
  );
}

function selectedSetting(config: Readonly<JsonObject>, key: string) {
  return selectedScanProfile(config)?.[key] ?? config[key];
}

function requireModelSetting(value: unknown, label: string) {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new ConfigurationError(
      `The configured Codex ${label} must be a nonempty string.`,
    );
  }
  return value;
}

export function scanModelConfiguration(
  config: Readonly<JsonObject>,
): ScanModelConfiguration {
  return {
    model: requireModelSetting(scanModel(config), "model"),
    reasoningEffort: requireModelSetting(
      selectedSetting(config, "model_reasoning_effort"),
      "reasoning effort",
    ),
  };
}

export function scanModel(config: Readonly<JsonObject>): unknown {
  return selectedSetting(config, "model");
}

export function scanModelProvider(config: Readonly<JsonObject>): unknown {
  return selectedSetting(config, "model_provider");
}

/** @internal Mantle and Runtime both authenticate with AWS and select Daybreak by model ID. */
export function isBedrockProvider(
  provider: unknown,
): provider is "amazon-bedrock" | "amazon-bedrock-runtime" {
  return provider === "amazon-bedrock" || provider === "amazon-bedrock-runtime";
}

/** @internal */
export function validateScanCyberAccessProgram(
  provider: unknown,
  program: CyberAccessProgram | undefined,
) {
  if (program !== undefined && isBedrockProvider(provider))
    throw new ConfigurationError(
      "Amazon Bedrock selects Cyber access through the provisioned model ID. Remove --cyber-access-program and choose the appropriate Bedrock model.",
    );
}

function bedrockPricingRegion(
  provider: JsonValue | undefined,
  environment: Readonly<Record<string, string | undefined>>,
): string | null {
  const baseUrl = isObject(provider) ? provider["base_url"] : undefined;
  if (typeof baseUrl === "string") {
    // Codex sends inference to an explicit endpoint even when aws.region differs.
    const host = URL.parse(baseUrl)?.hostname ?? "";
    return (
      /^bedrock-(?:mantle|runtime)(?:-fips)?\.([a-z0-9-]+)\.(?:api\.aws|amazonaws\.com(?:\.cn)?)$/.exec(
        host,
      )?.[1] ?? null
    );
  }
  const aws = isObject(provider) ? provider["aws"] : undefined;
  const region = isObject(aws) ? aws["region"] : undefined;
  return (
    (typeof region === "string" && region.trim()) ||
    environment["AWS_REGION"]?.trim() ||
    environment["AWS_DEFAULT_REGION"]?.trim() ||
    null
  );
}

/** @internal Keep billing selection separate from model names shared by providers. */
export function scanPricingContext(
  config: Readonly<JsonObject>,
  environment: Readonly<Record<string, string | undefined>>,
): ScanPricingContext | undefined {
  const selected = scanModelProvider(config) ?? "openai";
  if (typeof selected !== "string") return undefined;
  const resolved = selectedScanProfile(config)
    ? resolveCodexProfile(config)
    : config;
  const providers = resolved["model_providers"];
  const provider = isObject(providers) ? providers[selected] : undefined;
  if (isBedrockProvider(selected)) {
    return {
      provider: "amazon-bedrock",
      region: bedrockPricingRegion(provider, environment),
    };
  }
  // Native Codex only accepts inference routing for the built-in OpenAI
  // provider through the top-level openai_base_url setting.
  const baseUrl =
    selected === "openai"
      ? resolved["openai_base_url"]
      : isObject(provider)
        ? provider["base_url"]
        : undefined;
  if (baseUrl == null)
    return selected === "gcp" ? { provider: "gcp" } : undefined;

  const url = typeof baseUrl === "string" ? URL.parse(baseUrl) : null;
  const host = url?.hostname.replace(/\.$/, "") ?? "";
  if (host.endsWith(".prediction.vertexai.goog")) {
    return { provider: "gcp", managedEndpoint: false };
  }
  const vertexHost =
    url &&
    /^(?:[a-z0-9-]+-)?aiplatform(?:\.mtls)?\.googleapis\.com$/.test(host);
  if (selected !== "gcp" && !vertexHost) return undefined;
  // A dedicated endpoint bills the serving infrastructure. Only publisher and
  // shared OpenAPI endpoints identify the managed token-based service.
  const managedEndpoint =
    !!vertexHost &&
    /^\/v1(?:beta1)?\/projects\/[^/]+\/locations\/[^/]+\/(?:publishers\/openai\/v1|endpoints\/openapi)\/?$/.test(
      url.pathname,
    );
  return { provider: "gcp", managedEndpoint };
}

/** @internal Resolve the credential source and command auth from the same provider. */
export function scanProviderAuth(
  config: Readonly<JsonObject>,
  resolved = resolveCodexProfile(config),
) {
  const modelProvider = scanModelProvider(config);
  const providers = resolved["model_providers"];
  const entry =
    typeof modelProvider === "string" && isObject(providers)
      ? providers[modelProvider]
      : undefined;
  const provider = isObject(entry) ? entry : undefined;
  let providerEnvKey: string | undefined;
  let providerManaged = false;
  if (
    typeof modelProvider === "string" &&
    !isBedrockProvider(modelProvider) &&
    !["openai", "ollama", "lmstudio"].includes(modelProvider)
  ) {
    const key = provider?.["env_key"];
    if (typeof key === "string") providerEnvKey = key;
    else if (isExternalModelProvider(modelProvider))
      providerEnvKey = EXTERNAL_CODEX_PROVIDERS[modelProvider].env_key;
    else
      providerManaged =
        provider?.["requires_openai_auth"] === false &&
        provider["auth"] == null;
  }
  // Native Codex validates the auth table, including invalid selections.
  return {
    modelProvider,
    providerEnvKey,
    providerManaged,
    commandAuth: provider?.["auth"] != null,
  };
}

/** @internal */
export function hasCommandAuth(config: Readonly<JsonObject>): boolean {
  return scanProviderAuth(config).commandAuth;
}

/** @internal Keep host-side helpers independent of the source checkout. */
export function resolveCommandAuthConfig(
  config: JsonObject,
  home: string,
): JsonObject {
  const resolved = structuredClone(config);
  const providers = resolveCodexProfile(resolved)["model_providers"];
  if (isObject(providers)) {
    (selectedScanProfile(resolved) ?? resolved)["model_providers"] = providers;
    for (const provider of Object.values(providers)) {
      if (!isObject(provider) || !isObject(provider["auth"])) continue;
      const auth = provider["auth"];
      const cwd = auth["cwd"];
      if (
        cwd == null ||
        (typeof cwd === "string" && !/^~(?:[/\\]|$)/u.test(cwd))
      ) {
        auth["cwd"] = resolve(home, cwd ?? ".");
      }
    }
  }
  return resolved;
}

/** @internal CLI dotted keys cannot represent provider IDs containing dots. */
export function modelProviderConfigOverride(config: JsonObject): string[] {
  return config["model_providers"] == null
    ? []
    : [`model_providers=${inlineToml(config["model_providers"])}`];
}

/** @internal Literal-key tables belong in native files, never SDK flags. */
export function splitCodexConfig(config: JsonObject = {}) {
  const resolved = resolveCodexProfile(config);
  const { projects, permissions, model_providers, ...structured } = resolved;
  return { resolved, structured };
}

export function structuredCodexConfig(config: JsonObject = {}): JsonObject {
  return splitCodexConfig(config).structured;
}

/** @internal Quote a TOML string without changing its contents. */
export function quoteTomlString(value: string): string {
  return JSON.stringify(value).replaceAll("\u007f", "\\u007f");
}

const NULL_TOML_VALUE_MESSAGE =
  "Codex TOML overrides cannot contain null values.";

/** @internal Serialize one Codex CLI override value without flattening its keys. */
export function inlineToml(value: JsonValue): string {
  if (value === null) throw new ConfigurationError(NULL_TOML_VALUE_MESSAGE);
  // Match the Codex SDK's numeric spelling, including integers above 2**53 - 1.
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  if (Array.isArray(value)) return `[${value.map(inlineToml).join(",")}]`;
  if (isObject(value)) {
    return `{${Object.entries(value)
      .filter(([, item]) => item !== null)
      .map(([key, item]) => `${quoteTomlString(key)}=${inlineToml(item)}`)
      .join(",")}}`;
  }
  return stringify({ value }).slice("value = ".length).trim();
}

export function scanApprovalPolicy(
  config: Readonly<JsonObject>,
  onWarning?: (warning: string) => void,
): "never" | "on-request" {
  const configured = selectedSetting(config, "approval_policy");
  const policy = configured === "never" ? "never" : "on-request";
  if (onWarning && configured != null && configured !== policy) {
    const profile = config["profile"];
    const context = profile == null ? "" : ` with profile ${inspect(profile)}`;
    onWarning(
      `Ignoring approval_policy=${inspect(configured)}${context}. Local scans will use ${policy}.`,
    );
  }
  return policy;
}

/** @internal */
export function selectedScanProfile(
  config: Readonly<JsonObject>,
): Record<string, JsonValue> | undefined {
  const profileName = config["profile"];
  const profiles = config["profiles"];
  const configuredProfile =
    typeof profileName === "string" &&
    isObject(profiles) &&
    Object.hasOwn(profiles, profileName)
      ? profiles[profileName]
      : undefined;
  return isObject(configuredProfile) ? configuredProfile : undefined;
}

// Match native Codex's whitespace handling for the flags we read before
// launch. Literal keys inside provider definitions and other tables stay intact.
function normalizeScanFlags(
  table: JsonObject,
  names: readonly string[],
  target = table,
): void {
  for (const [key, value] of Object.entries(table)) {
    const name = key.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "");
    if (!names.includes(name)) continue;
    if (key !== name || table !== target) delete table[key];
    target[name] = value;
  }
}

// TOML emits literal scalar flags before nested tables. Fold these per layer
// so inline profiles win and workers can forward a single features table.
function normalizeCyberSettings(layer: JsonObject): void {
  normalizeScanFlags(layer, [
    "chatgpt_base_url",
    "openai_base_url",
    "daybreak",
    ...DAYBREAK_FEATURES.map((name) => `features.${name}`),
  ]);
  // The SDK emits a nested setting as `features.name`. Only leading
  // whitespace on the table name reaches the outside of that flag.
  const featureFlags: JsonObject = {};
  for (const [key, value] of Object.entries(layer)) {
    if (!/^\p{White_Space}*features$/u.test(key) || !isObject(value)) continue;
    normalizeScanFlags(value, DAYBREAK_FEATURES, featureFlags);
    if (key !== "features" && !Object.keys(value).length) delete layer[key];
  }
  if (Object.keys(featureFlags).length)
    deepMerge(layer, { features: featureFlags });
  for (const name of DAYBREAK_FEATURES) {
    const key = `features.${name}`;
    const value = layer[key];
    if (typeof value !== "boolean") continue;
    const features = isObject(layer["features"]) ? layer["features"] : {};
    features[name] ??= value;
    layer["features"] = features;
    delete layer[key];
  }
  // Literal SDK overrides and nested provider tables must share the same
  // private profile. Merge provider tables last so they win over sibling fields.
  const providerFields: JsonObject = {};
  const nested = [layer["model_providers"]];
  const providerTables: JsonObject[] = [];
  for (const [key, value] of Object.entries(layer)) {
    const [table, id, ...fields] = key
      .replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "")
      .split(".");
    if (table !== "model_providers" || key === table) continue;
    if (id === undefined) {
      if (!isObject(value)) nested.length = 0;
      nested.push(value);
      layer["model_providers"] = value;
    } else if (fields.length) {
      const field = { [id]: { [fields.join(".")]: value } };
      validateOverrideKeys(field);
      deepMerge(providerFields, field);
    } else if (isObject(value)) {
      providerTables.push({ [id]: value });
    } else continue;
    delete layer[key];
  }
  // Expand each source first so a dotted override can replace a nested value.
  const providers: JsonObject = {};
  for (const source of [providerFields, ...nested, ...providerTables]) {
    if (!isObject(source)) continue;
    validateOverrideKeys(source);
    for (const [id, provider] of Object.entries(source)) {
      const settings = isObject(provider)
        ? expandProviderSettings(provider)
        : provider;
      deepMerge(providers, { [id]: settings });
    }
  }
  if (Object.keys(providers).length) layer["model_providers"] = providers;
}

// Dotted paths can start inside a table too. Expand each level before merging
// its explicit tables, without splitting literal header and query names.
function expandProviderSettings(settings: JsonObject): JsonObject {
  const dotted: JsonObject = {};
  const direct: JsonObject = {};
  for (const [key, value] of Object.entries(settings)) {
    const dot = key.indexOf(".");
    if (dot < 0) {
      direct[key] = value;
      continue;
    }
    const field = { [key.slice(0, dot)]: { [key.slice(dot + 1)]: value } };
    validateOverrideKeys(field);
    deepMerge(dotted, field);
  }
  for (const source of [dotted, direct]) {
    for (const [name, value] of Object.entries(source)) {
      if (
        isObject(value) &&
        name !== "http_headers" &&
        name !== "env_http_headers" &&
        name !== "query_params"
      )
        source[name] = expandProviderSettings(value);
    }
  }
  return deepMerge(dotted, direct);
}

export function resolveCodexProfile(config: JsonObject): JsonObject {
  const normalized = parse(serializeCodexConfig(config)) as JsonObject;
  const selected = selectedScanProfile(normalized) ?? {};
  normalizeCyberSettings(normalized);
  normalizeCyberSettings(selected);
  const resolved = deepMerge(normalized, selected);
  delete resolved["profile"];
  delete resolved["profiles"];
  return resolved;
}

/** @internal */
export function scanCyberAccessConfig(
  config: JsonObject,
  program: CyberAccessProgram | undefined,
): JsonObject {
  if (program === undefined) return config;
  const features = isObject(config["features"]) ? config["features"] : {};
  return {
    ...config,
    features: {
      ...features,
      // Set a root default. Normal profile resolution preserves explicit overrides.
      api_key_cyber_access_programs:
        features["api_key_cyber_access_programs"] ?? true,
    },
  };
}

/** @internal Read file-profile settings before wrapper defaults or CLI model validation. */
export async function readCodexFileProfile(
  overrides: JsonObject,
  profileHome?: string,
): Promise<JsonObject> {
  const profileName = overrides["profile"];
  if (profileName == null) return {};
  if (typeof profileName !== "string") {
    throw new ConfigurationError("Codex profile must be a name.");
  }
  if (profileHome === undefined || selectedScanProfile(overrides) !== undefined)
    return {};
  if (!/^[A-Za-z0-9_-]+$/u.test(profileName)) {
    throw new ConfigurationError("Codex profile must be a plain name.");
  }
  let nativeProfile: JsonObject;
  try {
    nativeProfile = parse(
      await readFile(join(profileHome, `${profileName}.config.toml`), "utf8"),
    ) as JsonObject;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return {};
    throw new ConfigurationError(
      `Could not read Codex profile ${profileName}.`,
      { cause: error },
    );
  }
  if ("profile" in nativeProfile || "profiles" in nativeProfile) {
    throw new ConfigurationError(
      `Codex profile ${profileName} contains legacy profile settings.`,
    );
  }
  validateOverrideKeys(nativeProfile);
  prepareOverrides(nativeProfile);
  // CLI overrides otherwise resolve this file against the scan directory.
  for (const key of [...MODEL_FILE_SETTINGS, "sqlite_home", "log_dir"]) {
    resolveConfigPath(nativeProfile, key, profileHome);
  }
  resolveNestedConfigPaths(nativeProfile, profileHome);
  return nativeProfile;
}

function resolveConfigPath(
  config: JsonObject,
  key: string,
  directory: string,
): void {
  const path = config[key];
  if (typeof path === "string" && !/^~(?:[/\\]|$)/u.test(path)) {
    config[key] = resolve(directory, path);
  }
}

/** @internal Keep agent, skill, and TLS file paths anchored to their config directory. */
export function resolveNestedConfigPaths(
  config: JsonObject,
  directory: string,
): void {
  const agents = config["agents"];
  if (isObject(agents)) {
    for (const agent of Object.values(agents)) {
      if (isObject(agent)) resolveConfigPath(agent, "config_file", directory);
    }
  }
  const skills = config["skills"];
  if (isObject(skills) && Array.isArray(skills["config"])) {
    for (const skill of skills["config"]) {
      if (!isObject(skill)) continue;
      resolveConfigPath(skill, "path", directory);
    }
  }

  const otel = config["otel"];
  if (!isObject(otel)) return;
  for (const key of ["exporter", "trace_exporter", "metrics_exporter"]) {
    const exporter = otel[key];
    if (!isObject(exporter)) continue;
    for (const configuration of Object.values(exporter)) {
      if (!isObject(configuration) || !isObject(configuration["tls"])) continue;
      const tls = configuration["tls"];
      for (const field of [
        "ca-certificate",
        "client-certificate",
        "client-private-key",
      ]) {
        resolveConfigPath(tls, field, directory);
      }
    }
  }
}

export async function mergedCodexConfig(
  config: CodexSecurityConfig,
  profileHome?: string,
  purpose: "scan" | "login" = "scan",
): Promise<JsonObject> {
  return (await loadCodexConfig(config, profileHome, purpose)).config;
}

/** @internal Keep the requested settings and SDK defaults from a single profile read. */
export async function loadCodexConfig(
  config: CodexSecurityConfig,
  profileHome?: string,
  purpose: "scan" | "login" = "scan",
) {
  if (config.codexOverrides !== undefined && !isObject(config.codexOverrides)) {
    throw new ConfigurationError("codexOverrides must be an object.");
  }
  validateOverrideKeys(config.codexOverrides ?? {});
  const overrides = structuredClone(config.codexOverrides ?? {});
  prepareOverrides(overrides);
  const nativeProfile = await readCodexFileProfile(overrides, profileHome);
  const defaults: JsonObject = structuredClone(DEFAULT_CODEX_CONFIG);
  // Native login keeps the credential home's existing store unless one was requested.
  if (purpose === "login") delete defaults["cli_auth_credentials_store"];
  if (profileHome !== undefined)
    Object.assign(
      defaults,
      await readCodexAuthConfig(profileHome, purpose === "login"),
    );
  const effectiveOverrides = deepMerge(nativeProfile, overrides);
  validateNativeMultiAgentV2Overrides(effectiveOverrides);
  if (isBedrockProvider(scanModelProvider(effectiveOverrides))) {
    // Bedrock models can reject reasoning.summary before the scan starts.
    defaults["model_reasoning_summary"] = "none";
  }
  if (scanModelProvider(effectiveOverrides) === "basalt") {
    // Local DeepSeek models reject duplicate reasoning summaries and inherit
    // Codex's large OpenAI context window unless the scan sets both explicitly.
    defaults["model"] = BASALT_DEFAULT_MODEL;
    defaults["model_reasoning_effort"] = BASALT_DEFAULT_EFFORT;
    defaults["model_reasoning_summary"] = "none";
    defaults["show_raw_agent_reasoning"] = false;
    defaults["model_context_window"] = BASALT_CONTEXT_WINDOW;
    defaults["model_auto_compact_token_limit"] =
      BASALT_AUTO_COMPACT_TOKEN_LIMIT;
    defaults["model_verbosity"] = "low";
    defaults["features"] = {
      ...(isObject(defaults["features"]) ? defaults["features"] : {}),
      goals: false,
    };
  }
  const merged = basaltModelDefaults(
    deepMerge(defaults, effectiveOverrides),
    process.env,
  );
  if (scanModelProvider(merged) === "basalt") {
    const explicitFeatures = effectiveOverrides["features"];
    if (
      !isObject(explicitFeatures) ||
      explicitFeatures["goals"] === undefined
    ) {
      const features = isObject(merged["features"]) ? merged["features"] : {};
      merged["features"] = { ...features, goals: false };
    }
  }
  return {
    config: merged,
    overrides: effectiveOverrides,
  };
}

/** @internal Preserve existing native Windows backend selections. */
export function normalizeLegacyWindowsSandboxOverride(
  overrides: JsonObject,
): void {
  const features = overrides["features"];
  if (!isObject(features)) {
    return;
  }
  const elevated = features["elevated_windows_sandbox"];
  if (typeof elevated !== "boolean") {
    return;
  }
  const windows = overrides["windows"];
  if (
    windows !== undefined &&
    (!isObject(windows) || Object.hasOwn(windows, "sandbox"))
  ) {
    return;
  }
  overrides["windows"] = {
    ...(isObject(windows) ? windows : {}),
    sandbox: elevated ? "elevated" : "unelevated",
  };
}

function containsNullArrayElement(value: JsonValue): boolean {
  if (Array.isArray(value))
    return value.some(
      (item) => item === null || containsNullArrayElement(item),
    );
  return isObject(value) && Object.values(value).some(containsNullArrayElement);
}

function serializeCodexConfig(config: JsonObject): string {
  try {
    return stringify(config);
  } catch (error) {
    const message =
      error instanceof TypeError && containsNullArrayElement(config)
        ? NULL_TOML_VALUE_MESSAGE
        : `Invalid Codex configuration: ${errorMessage(error)}`;
    throw new ConfigurationError(message, { cause: error });
  }
}

export async function writeCodexConfig(
  path: string,
  config: JsonObject,
): Promise<void> {
  await writePrivateConfig(path, serializeCodexConfig(config));
}

/** @internal Write private configuration without changing its serialized contents. */
export async function writePrivateConfig(
  path: string,
  contents: string,
): Promise<void> {
  const parent = dirname(path);
  await mkdir(parent, { recursive: true, mode: 0o700 });
  const temporary = join(parent, `.${randomUUID()}.config.toml.tmp`);
  let created = false;
  try {
    const handle = await open(temporary, "wx", 0o600);
    created = true;
    try {
      await handle.chmod(0o600);
      await handle.writeFile(contents, "utf8");
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(temporary, path);
    created = false;
  } finally {
    if (created) {
      await unlink(temporary).catch(() => undefined);
    }
  }
}

function validateOverrideKeys(value: JsonValue): void {
  if (Array.isArray(value)) {
    for (const item of value) validateOverrideKeys(item);
    return;
  }
  if (!isObject(value)) return;
  for (const [key, item] of Object.entries(value)) {
    if (["__proto__", "constructor", "prototype"].includes(key)) {
      throw new ConfigurationError(`Invalid Codex override key: ${key}.`);
    }
    validateOverrideKeys(item);
  }
}

// Validate the root before visiting profiles in configuration order.
function* overrideTables(
  overrides: JsonObject,
): Generator<[JsonObject, string?]> {
  yield [overrides];
  const profiles = overrides["profiles"];
  if (profiles === undefined) return;
  if (!isObject(profiles)) {
    throw new ConfigurationError(
      "Codex override profiles must be TOML tables.",
    );
  }
  for (const [name, profile] of Object.entries(profiles)) {
    if (!isObject(profile)) {
      throw new ConfigurationError(
        `Codex override profile ${name} must be a TOML table.`,
      );
    }
    yield [profile, name];
  }
}

function prepareOverrides(overrides: JsonObject): void {
  for (const [table, name] of overrideTables(overrides)) {
    const features = table["features"];
    if (
      "plugins" in table ||
      "marketplaces" in table ||
      (isObject(features) && "plugins" in features)
    ) {
      const location = name === undefined ? "" : ` in profile ${name}`;
      throw new ConfigurationError(
        `Codex Security owns plugin loading configuration${location}.`,
      );
    }
    if (
      !isObject(features) &&
      (features !== undefined || (name === undefined && "features" in table))
    ) {
      const location = name === undefined ? "" : ` profile ${name}`;
      throw new ConfigurationError(
        `Codex override${location} features must be a TOML table.`,
      );
    }
    normalizeLegacyWindowsSandboxOverride(table);
    normalizeCyberSettings(table);
  }
}

function validateNativeMultiAgentV2Overrides(overrides: JsonObject): void {
  const required =
    "The selected Codex Security plugin requires native multi-agent v2; ";
  for (const [table, name] of overrideTables(overrides)) {
    const agents = table["agents"];
    if (isObject(agents) && "max_threads" in agents) {
      const message =
        name === undefined
          ? "agents.max_threads is a legacy v1 setting. Use features.multi_agent_v2.max_concurrent_threads_per_session instead."
          : `profile ${name} agents.max_threads is a legacy v1 setting.`;
      throw new ConfigurationError(required + message);
    }
    const features = table["features"];
    if (!isObject(features) || !("multi_agent_v2" in features)) continue;
    const setting = features["multi_agent_v2"];
    if (
      isObject(setting) &&
      (!("enabled" in setting) || setting["enabled"] === true)
    )
      continue;
    const message =
      name !== undefined
        ? `profile ${name} features.multi_agent_v2 cannot be disabled.`
        : isObject(setting)
          ? "features.multi_agent_v2.enabled cannot be disabled."
          : "features.multi_agent_v2 must remain a table with enabled = true.";
    throw new ConfigurationError(required + message);
  }
}

export function mergeCodexOverrides(
  base: JsonObject,
  overrides: JsonObject,
): JsonObject {
  validateOverrideKeys(base);
  validateOverrideKeys(overrides);
  return deepMerge(structuredClone(base), overrides);
}

/** @internal */
export function deepMerge(base: JsonObject, overrides: JsonObject): JsonObject {
  for (const [key, value] of Object.entries(overrides)) {
    const existing = Object.hasOwn(base, key) ? base[key] : undefined;
    base[key] =
      isObject(value) && isObject(existing)
        ? deepMerge({ ...existing }, value)
        : structuredClone(value);
  }
  return base;
}

function isObject(value: unknown): value is Record<string, JsonValue> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

/** @internal TOML tables are plain objects. Dates and arrays are separate value types. */
export { isObject as isConfigTable };
