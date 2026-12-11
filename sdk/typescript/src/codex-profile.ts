/* Generated from plugin codex-profile.ts. Run `pnpm generate:models`. */
import { parse, stringify } from "smol-toml";
import { ConfigurationError } from "./config-errors.js";
import { isRecord } from "./record.js";

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonValue[] | JsonObject;
export interface JsonObject {
  [key: string]: JsonValue;
}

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

export const NULL_TOML_VALUE_MESSAGE =
  "Codex TOML overrides cannot contain null values.";

function containsNullArrayElement(value: JsonValue): boolean {
  if (Array.isArray(value))
    return value.some(
      (item) => item === null || containsNullArrayElement(item),
    );
  return isObject(value) && Object.values(value).some(containsNullArrayElement);
}

export function serializeCodexConfig(config: JsonObject): string {
  try {
    return stringify(config);
  } catch (error) {
    const message =
      error instanceof TypeError && containsNullArrayElement(config)
        ? NULL_TOML_VALUE_MESSAGE
        : `Invalid Codex configuration: ${error instanceof Error ? error.message : String(error)}`;
    throw new ConfigurationError(message, { cause: error });
  }
}

export const DAYBREAK_FEATURES = [
  "cli_daybreak",
  "api_key_cyber_access_programs",
  "api_key_model_discovery",
] as const;

/** @internal Mantle and Runtime both authenticate with AWS and select Daybreak by model ID. */
export function isBedrockProvider(
  provider: unknown,
): provider is "amazon-bedrock" | "amazon-bedrock-runtime" {
  return provider === "amazon-bedrock" || provider === "amazon-bedrock-runtime";
}

export function validateOverrideKeys(value: JsonValue): void {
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
export function normalizeCyberSettings(layer: JsonObject): void {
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

export function isObject(value: unknown): value is Record<string, JsonValue> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

export function safeConfigString(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    !/[\u0000-\u001f\u007f]/u.test(value)
  );
}

/** Select model settings that can be persisted without provider credentials. */
export function workerModelSelection(source: JsonObject): JsonObject {
  const result: JsonObject = {};
  for (const key of [
    "model",
    "model_reasoning_effort",
    "model_reasoning_summary",
    "model_provider",
    "service_tier",
  ]) {
    const value = source[key];
    if (safeConfigString(value)) result[key] = value;
  }
  return result;
}

export function bedrockProviderConfig(
  source: JsonObject,
  name: string,
): JsonObject | undefined {
  const providers = source["model_providers"];
  const provider = isRecord(providers) ? providers[name] : undefined;
  const aws = isRecord(provider) ? provider["aws"] : undefined;
  if (isRecord(aws)) {
    const sanitized: JsonObject = {};
    for (const key of ["region", "profile"]) {
      const value = aws[key];
      if (safeConfigString(value)) sanitized[key] = value;
    }
    if (Object.keys(sanitized).length > 0) {
      return {
        [name]: { aws: sanitized },
      };
    }
  }
  return undefined;
}
