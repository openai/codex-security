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

// TOML emits literal scalar flags before nested tables. Fold these per layer
// so inline profiles win and workers can forward a single features table.
export function normalizeCyberSettings(layer: JsonObject): void {
  for (const name of DAYBREAK_FEATURES) {
    const key = `features.${name}`;
    const value = layer[key];
    if (typeof value !== "boolean") continue;
    const features = isObject(layer["features"]) ? layer["features"] : {};
    features[name] ??= value;
    layer["features"] = features;
    delete layer[key];
  }
  // Keep literal OpenAI catalog overrides in the private provider table,
  // including on replay. The SDK would otherwise emit their URLs as flags.
  const leaf = layer["model_providers.openai.model_catalog_url"];
  const table = layer["model_providers.openai"];
  if (
    typeof leaf === "string" ||
    (isObject(table) && typeof table["model_catalog_url"] === "string")
  ) {
    const providers = isObject(layer["model_providers"])
      ? layer["model_providers"]
      : {};
    const provider = providers["openai"];
    providers["openai"] = {
      ...(isObject(provider) ? provider : {}),
      ...(typeof leaf === "string" && { model_catalog_url: leaf }),
      ...(isObject(table) && table),
    };
    layer["model_providers"] = providers;
    delete layer["model_providers.openai"];
    delete layer["model_providers.openai.model_catalog_url"];
  }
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
