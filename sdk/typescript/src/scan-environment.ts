import {
  configuredEnvironmentEntry,
  environmentEntry,
  OPENAI_KEY_VARIABLES,
  withoutProviderKeys,
} from "./auth.js";
import { definedEnvironment } from "./codex-sdk-environment.js";
import {
  EXTERNAL_CODEX_PROVIDERS,
  inlineToml,
  isBedrockProvider,
  isExternalModelProvider,
  resolveCodexProfile,
  scanProviderAuth,
  type JsonObject,
} from "./config.js";
import { AuthenticationRequiredError, ConfigurationError } from "./errors.js";
import { providerEnvironmentNames } from "./launch-profile-files.js";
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

/**
 * @internal A header-only provider authenticates natively. Even an explicit key
 * requirement must not turn a header input into a workspace API key.
 */
export function usesHostAuth(
  provider: ReturnType<typeof scanProviderAuth>,
  auth: ScanAuthMode = DEFAULT_SCAN_AUTH,
) {
  return (
    provider.providerManaged &&
    (auth === "auto" || (auth === "api-key" && provider.headerKeys.length > 0))
  );
}

/** @internal */
export function scanAuthentication(
  environment: ProcessEnvironment,
  auth: ScanAuthMode = DEFAULT_SCAN_AUTH,
  {
    modelProvider,
    commandAuth,
    providerManaged,
    headerKeys,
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
  if (providerManaged && auth === "api-key" && headerKeys?.length) {
    providerEnvKey =
      headerKeys.find((key) => environmentEntry(environment, key)?.trim()) ??
      headerKeys[0];
  }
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
  const resolved = resolveCodexProfile(config);
  const provider = scanProviderAuth(config, resolved);
  const authentication = scanAuthentication(environment, auth, provider);
  const providers = resolved["model_providers"];
  const filtered = filterProviderEnvironment(
    environment,
    providers,
    provider.modelProvider,
  );
  const selected = selectedScanEnvironment(
    usesHostAuth(provider, auth) ? withoutProviderKeys(filtered) : filtered,
    auth,
    provider.modelProvider,
    provider.providerEnvKey,
  );
  if (
    authentication.method === "api_key" &&
    provider.providerEnvKey !== undefined &&
    !isExternalModelProvider(provider.modelProvider)
  ) {
    Object.assign(
      selected,
      selectedProviderEnvironment(
        providers,
        provider.modelProvider,
        environment,
      ),
    );
  }
  return selected;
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
): ProcessEnvironment {
  const standardProviderKey = isExternalModelProvider(modelProvider)
    ? EXTERNAL_CODEX_PROVIDERS[modelProvider].env_key
    : null;
  const selectedKey = (providerEnvKey ?? standardProviderKey)?.toUpperCase();
  const bedrock = isBedrockProvider(modelProvider);
  if (auth !== "chatgpt" && !bedrock && selectedKey === undefined)
    return environment;

  return Object.fromEntries(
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

function selectedDefinition(providers: unknown, selected: unknown) {
  return typeof selected === "string"
    ? { selected: asRecord(providers)?.[selected] }
    : {};
}

/** Remove credentials used only by inactive routes. Account auth is selected separately. */
export function filterProviderEnvironment<V extends string | undefined>(
  environment: Record<string, V>,
  providers: unknown,
  selected: unknown,
): Record<string, V> {
  const spelling = (key: string) =>
    process.platform === "win32" ? key.toUpperCase() : key;
  const inactive = new Set(providerEnvironmentNames(providers).map(spelling));
  const definition = selectedDefinition(providers, selected);
  const active = new Set(providerEnvironmentNames(definition).map(spelling));
  for (const key of active) inactive.delete(key);
  for (const key of OPENAI_KEY_VARIABLES) inactive.delete(key);
  // Windows child processes collapse case aliases before launch. Remove
  // every spelling first so an old alias cannot shadow a rotated credential.
  const windows = process.platform === "win32";
  const result = Object.fromEntries(
    Object.entries(environment).filter(
      ([key]) =>
        !inactive.has(spelling(key)) && !(windows && active.has(spelling(key))),
    ),
  );
  if (windows)
    Object.assign(result, declaredProviderEnvironment(definition, environment));
  return result;
}

export function selectedProviderEnvironment(
  providers: unknown,
  selected: unknown,
  environment: ProcessEnvironment,
) {
  return declaredProviderEnvironment(
    selectedDefinition(providers, selected),
    environment,
  );
}

// Native authentication still needs these values. A final shell assignment
// also wins over explicit inheritance and user-provided shell assignments.
export function providerShellAssignments(
  config: JsonObject,
  aliases: string[] = [],
) {
  return Object.fromEntries(
    [
      ...OPENAI_KEY_VARIABLES,
      ...providerEnvironmentNames(config["model_providers"]),
      ...aliases,
    ].map((key) => [key, ""]),
  );
}

export function providerShellOverrides(
  config: JsonObject,
  aliases?: string[],
): string[] {
  // A single inline table preserves literal names containing dots.
  return [
    `shell_environment_policy.set=${inlineToml(providerShellAssignments(config, aliases))}`,
  ];
}

export function declaredProviderEnvironment(
  providers: unknown,
  environment: ProcessEnvironment,
): Record<string, string> {
  const entries: [string, string][] = [];
  for (const name of providerEnvironmentNames(providers)) {
    const value = environmentEntry(environment, name);
    if (value !== undefined) entries.push([name, value]);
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
