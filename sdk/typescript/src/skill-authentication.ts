import { stringify as stringifyToml } from "smol-toml";
import {
  scanAuthentication,
  selectedScanEnvironment,
  type ScanAuthMode,
  type ScanAuthentication,
} from "./api.js";
import { environmentEntry, withoutProviderKeys } from "./auth.js";
import {
  deepMerge,
  parseCodexSettings,
  jsonCodexConfig,
  isConfigTable,
  EXTERNAL_CODEX_PROVIDERS,
  isBedrockProvider,
  isExternalModelProvider,
  modelProviderConfigOverride,
  scanModelProvider,
  type JsonObject,
} from "./config.js";
import { AuthenticationRequiredError } from "./errors.js";
import { declaredProviderEnvironment } from "./scan-environment.js";

/** Resolve a skill's authentication before preparing homes or launching Codex. */
export function resolveSkillAuthentication(
  options: {
    auth: ScanAuthMode;
    modelProvider?: string;
    codexOverrides?: JsonObject;
    command: "validate" | "patch" | "verify-fix" | "exploitability";
  },
  processEnvironment: NodeJS.ProcessEnv,
  ambientConfig: JsonObject,
) {
  const overrides = jsonCodexConfig(
    parseCodexSettings(stringifyToml(options.codexOverrides ?? {})),
  );
  const config = deepMerge(structuredClone(ambientConfig), overrides);
  const provider = options.modelProvider ?? scanModelProvider(config);
  // Native Codex ignores configured tables for these built-in providers.
  function selectedProvider(settings: JsonObject) {
    const providers = settings["model_providers"];
    if (
      typeof provider !== "string" ||
      ["openai", "ollama", "lmstudio"].includes(provider) ||
      !isConfigTable(providers)
    )
      return;
    const entry = providers[provider];
    return isConfigTable(entry) ? entry : undefined;
  }
  const providerConfiguration = selectedProvider(config);
  const providerEnvKey =
    typeof providerConfiguration?.["env_key"] === "string"
      ? providerConfiguration["env_key"]
      : undefined;
  const commandAuth = providerConfiguration?.["auth"] != null;
  const explicitChatgpt =
    options.auth === "chatgpt" && !isExternalModelProvider(provider);
  const providerBearer =
    typeof providerConfiguration?.["experimental_bearer_token"] === "string";
  const providerKeyConfigured = providerEnvKey !== undefined || providerBearer;
  const requiresOpenAiAuth =
    !commandAuth &&
    (explicitChatgpt || !providerKeyConfigured) &&
    (provider === undefined ||
      provider === "openai" ||
      providerConfiguration?.["requires_openai_auth"] === true ||
      (explicitChatgpt && providerKeyConfigured));
  let authentication: ScanAuthentication;
  let configOverrides: string[] = [];
  if (providerEnvKey !== undefined && !commandAuth && !explicitChatgpt) {
    const key = environmentEntry(processEnvironment, providerEnvKey)?.trim();
    if (!key && options.auth === "api-key") {
      throw new AuthenticationRequiredError(
        `API-key authentication requires ${providerEnvKey}. Set a valid API key for the selected provider.`,
      );
    }
    authentication = key
      ? { method: "api_key", source: providerEnvKey, verified: false }
      : { method: "stored_credentials", verified: false };
  } else {
    authentication = scanAuthentication(processEnvironment, options.auth, {
      modelProvider: provider,
      commandAuth,
    });
  }
  if (
    authentication.method === "stored_credentials" &&
    isExternalModelProvider(provider)
  ) {
    const externalProvider = EXTERNAL_CODEX_PROVIDERS[provider];
    throw new AuthenticationRequiredError(
      `Set ${providerEnvKey ?? externalProvider.env_key} to run ${options.command} through ${externalProvider.name}.`,
    );
  }
  const customKey =
    !commandAuth &&
    !explicitChatgpt &&
    !isExternalModelProvider(provider) &&
    !isBedrockProvider(provider)
      ? providerEnvKey
      : undefined;
  let selected = selectedScanEnvironment(
    processEnvironment,
    authentication.method === "command" ? "chatgpt" : options.auth,
    provider,
    customKey,
  );
  if (customKey !== undefined) {
    // Restore only the selected provider's declared spellings and headers.
    selected = {
      ...withoutProviderKeys(selected, customKey),
      ...declaredProviderEnvironment(
        { selected: providerConfiguration },
        processEnvironment,
      ),
    };
  }
  if (
    explicitChatgpt &&
    !commandAuth &&
    providerConfiguration !== undefined &&
    providerKeyConfigured
  ) {
    if (providerEnvKey !== undefined) {
      selected = Object.fromEntries(
        Object.entries(selected).filter(([name]) =>
          process.platform === "win32"
            ? name.toUpperCase() !== providerEnvKey.toUpperCase()
            : name !== providerEnvKey,
        ),
      );
    }
    // Native provider keys take precedence over stored authentication.
    // Apply explicit ChatGPT selection to the home and CLI configuration.
    for (const selectedConfig of [
      providerConfiguration,
      selectedProvider(overrides),
    ]) {
      if (selectedConfig === undefined) continue;
      delete selectedConfig["env_key"];
      delete selectedConfig["experimental_bearer_token"];
      selectedConfig["requires_openai_auth"] = true;
    }
    configOverrides = modelProviderConfigOverride(overrides);
  }
  return {
    overrides,
    config,
    authentication,
    provider,
    providerConfiguration,
    providerEnvKey,
    requiresOpenAiAuth,
    environment: selected,
    configOverrides,
  };
}
