import {
  configuredEnvironmentEntry,
  environmentEntry,
  OPENAI_KEY_VARIABLES,
  withoutProviderKeys,
} from "./auth.js";
import { definedEnvironment } from "./codex-sdk-environment.js";
import {
  EXTERNAL_CODEX_PROVIDERS,
  hasCommandAuth,
  isBedrockProvider,
  isExternalModelProvider,
  resolveCodexProfile,
  scanProviderAuth,
  type JsonObject,
} from "./config.js";
import { AuthenticationRequiredError, ConfigurationError } from "./errors.js";
import { asRecord } from "./record.js";
import type { ProcessEnvironment } from "./runtime.js";
import {
  DEFAULT_SCAN_AUTH,
  SCAN_AUTH_MODES,
  type ScanAuthMode,
} from "./scan-settings.js";

const AWS_SOURCES = [
  "AWS_BEARER_TOKEN_BEDROCK",
  "AWS_ACCESS_KEY_ID",
  "AWS_PROFILE",
  "AWS_WEB_IDENTITY_TOKEN_FILE",
  "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
  "AWS_CONTAINER_CREDENTIALS_FULL_URI",
] as const;

export type ScanAuthentication = { verified: false } & (
  | { method: "host" }
  | { method: "command" }
  | { method: "api_key"; source: string }
  | { method: "stored_credentials"; credentialType?: "api_key" | "chatgpt" }
  | {
      method: "aws_credentials";
      source: (typeof AWS_SOURCES)[number] | "default_credential_chain";
    }
);

/** @internal */
export function scanAuthentication(
  environment: ProcessEnvironment,
  auth: ScanAuthMode = DEFAULT_SCAN_AUTH,
  {
    modelProvider,
    commandAuth,
    providerManaged,
    providerEnvKey,
  }: Partial<ReturnType<typeof scanProviderAuth>> = {},
  preflight = false,
): ScanAuthentication {
  if (!SCAN_AUTH_MODES.includes(auth)) {
    throw new TypeError(
      "Scan authentication mode must be auto, chatgpt, or api-key.",
    );
  }
  if (commandAuth) return { method: "command", verified: false };
  if (providerManaged && auth === "auto")
    return { method: "host", verified: false };
  if (isBedrockProvider(modelProvider)) {
    const source = AWS_SOURCES.find((name) =>
      environmentValue(environment, name),
    );
    return {
      method: "aws_credentials",
      source: source ?? "default_credential_chain",
      verified: false,
    };
  }
  const provider = isExternalModelProvider(modelProvider)
    ? EXTERNAL_CODEX_PROVIDERS[modelProvider]
    : undefined;
  const selectedKey = providerEnvKey ?? provider?.env_key;
  if (auth === "chatgpt" && provider === undefined) {
    if (selectedKey !== undefined)
      throw new ConfigurationError(
        `ChatGPT authentication cannot use the ${modelProvider} provider's required ${selectedKey} environment key. Use '--auth api-key' or choose a provider configured for ChatGPT.`,
      );
    return { method: "stored_credentials", verified: false };
  }
  const key = environmentApiKeyEntry(environment, modelProvider, selectedKey);
  if (key === null && selectedKey !== undefined) {
    if (preflight && auth === "auto")
      return { method: "api_key", source: selectedKey, verified: false };
    throw new AuthenticationRequiredError(
      `Set ${selectedKey} to run a scan through ${provider?.name ?? modelProvider}.`,
    );
  }
  if (auth === "api-key" && key === null) {
    throw new AuthenticationRequiredError(
      "API-key authentication requires OPENAI_API_KEY or CODEX_API_KEY. " +
        "Set a valid API key or use '--auth chatgpt'.",
    );
  }
  return key === null
    ? { method: "stored_credentials", verified: false }
    : { method: "api_key", source: key.source, verified: false };
}

/** @internal Validate helper authentication and select its credential environment. */
export function scanHelperEnvironment(
  environment: ProcessEnvironment,
  auth: ScanAuthMode | undefined,
  config: JsonObject,
) {
  const provider = scanProviderAuth(config);
  const authentication = scanAuthentication(environment, auth, provider);
  return selectedScanEnvironment(
    authentication.method === "host"
      ? withoutProviderKeys(environment)
      : environment,
    auth,
    provider.modelProvider,
    provider.providerEnvKey,
    config,
  );
}

const EXTERNAL_KEYS = new Set([
  ...Object.values(EXTERNAL_CODEX_PROVIDERS).map(({ env_key }) => env_key),
  "CHEAPER_INFERENCE_API_KEY",
]);

/** @internal */
export function selectedScanEnvironment(
  environment: ProcessEnvironment,
  auth: ScanAuthMode = "auto",
  modelProvider?: unknown,
  providerEnvKey?: string,
  config?: JsonObject,
): ProcessEnvironment {
  const standardProviderKey = isExternalModelProvider(modelProvider)
    ? EXTERNAL_CODEX_PROVIDERS[modelProvider].env_key
    : null;
  const selectedKey = (providerEnvKey ?? standardProviderKey)?.toUpperCase();
  const bedrock = isBedrockProvider(modelProvider);
  if (auth !== "chatgpt" && !bedrock && selectedKey === undefined)
    return environment;

  const selected = Object.fromEntries(
    Object.entries(environment).filter(([name]) => {
      const key = name.toUpperCase();
      if (OPENAI_KEY_VARIABLES.includes(key)) return key === selectedKey;
      if (!EXTERNAL_KEYS.has(key)) return true;
      return (
        !bedrock &&
        (selectedKey === undefined ||
          key === standardProviderKey ||
          key === selectedKey)
      );
    }),
  );
  if (
    config !== undefined &&
    providerEnvKey !== undefined &&
    standardProviderKey === null &&
    !hasCommandAuth(config)
  ) {
    Object.assign(
      selected,
      declaredProviderEnvironment(
        resolveCodexProfile(config)["model_providers"],
        auth === "chatgpt" ? withoutProviderKeys(environment) : environment,
      ),
    );
  }
  return selected;
}

export function environmentApiKey(
  environment: ProcessEnvironment,
  modelProvider?: unknown,
  providerEnvKey?: string,
): string | null {
  return (
    environmentApiKeyEntry(environment, modelProvider, providerEnvKey)?.value ??
    null
  );
}

function environmentApiKeyEntry(
  environment: ProcessEnvironment,
  modelProvider?: unknown,
  providerEnvKey?: string,
): { source: string; value: string } | null {
  if (providerEnvKey !== undefined && !isExternalModelProvider(modelProvider)) {
    const value = environmentEntry(environment, providerEnvKey);
    return value?.trim() ? { source: providerEnvKey, value } : null;
  }
  const keys =
    providerEnvKey === undefined ? OPENAI_KEY_VARIABLES : [providerEnvKey];
  for (const requested of keys) {
    const entry = configuredEnvironmentEntry(environment, requested);
    if (entry) return { source: entry.source, value: entry.value.trim() };
  }
  return null;
}

export function declaredProviderEnvironment(
  providers: unknown,
  environment: ProcessEnvironment,
): Record<string, string> {
  const keys =
    process.platform === "win32" ? Object.keys(environment).sort() : undefined;
  const entries: [string, string][] = [];
  for (const value of Object.values(asRecord(providers) ?? {})) {
    const provider = asRecord(value);
    if (!provider) continue;
    const headers = asRecord(provider["env_http_headers"]);
    for (const name of [provider["env_key"], ...Object.values(headers ?? {})]) {
      if (typeof name !== "string") continue;
      const key = keys
        ? keys.find((key) => key.toUpperCase() === name.toUpperCase())
        : name;
      const value = key === undefined ? undefined : environment[key];
      if (value !== undefined) entries.push([name, value]);
    }
  }
  return Object.fromEntries(entries);
}

/** @internal */
export function withoutCodexHome(
  environment: ProcessEnvironment,
): Record<string, string> {
  return Object.fromEntries(
    Object.entries(definedEnvironment(environment)).filter(
      ([name]) => name.toUpperCase() !== "CODEX_HOME",
    ),
  );
}

export function environmentValue(
  environment: ProcessEnvironment,
  requested: string,
): string | undefined {
  return configuredEnvironmentEntry(environment, requested)?.value;
}
