import { stringify as stringifyToml } from "smol-toml";
import type { ScanAuthMode } from "./scan-settings.js";
import {
  declaredProviderEnvironment,
  scanAuthentication,
  selectedScanEnvironment,
  type ScanAuthentication,
} from "./scan-environment.js";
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
  const external = isExternalModelProvider(provider);
  const providerKeyConfigured =
    providerEnvKey !== undefined ||
    typeof providerConfiguration?.["experimental_bearer_token"] === "string";
  const useStored =
    options.auth === "chatgpt" &&
    !external &&
    !commandAuth &&
    providerKeyConfigured;
  const requiresOpenAiAuth =
    useStored ||
    (!commandAuth &&
      !providerKeyConfigured &&
      (provider === undefined ||
        provider === "openai" ||
        providerConfiguration?.["requires_openai_auth"] === true));
  let authentication: ScanAuthentication;
  const keyed = providerEnvKey !== undefined && !commandAuth && !useStored;
  const custom = keyed && !external && !isBedrockProvider(provider);
  let selected = selectedScanEnvironment(
    processEnvironment,
    commandAuth ? "chatgpt" : options.auth,
    provider,
    custom ? providerEnvKey : undefined,
  );
  let configOverrides: string[] = [];
  if (keyed) {
    const value = environmentEntry(processEnvironment, providerEnvKey);
    const key = value?.trim();
    if (!key && options.auth === "api-key") {
      throw new AuthenticationRequiredError(
        `API-key authentication requires ${providerEnvKey}. Set a valid API key for the selected provider.`,
      );
    }
    authentication = key
      ? { method: "api_key", source: providerEnvKey, verified: false }
      : { method: "stored_credentials", verified: false };
    if (custom) {
      // Restore only the selected provider's declared spellings and headers.
      selected = {
        ...withoutProviderKeys(selected, providerEnvKey),
        ...declaredProviderEnvironment(
          { selected: providerConfiguration },
          processEnvironment,
        ),
      };
    }
    // Provider selection returned a copy. Keep the credential consistent
    // with the authentication method even if a declared key is blank.
    if (key) selected[providerEnvKey] = value;
    else if (custom) delete selected[providerEnvKey];
  } else {
    authentication = scanAuthentication(processEnvironment, options.auth, {
      modelProvider: provider,
      commandAuth,
    });
  }
  if (authentication.method === "stored_credentials" && external) {
    const externalProvider = EXTERNAL_CODEX_PROVIDERS[provider];
    throw new AuthenticationRequiredError(
      `Set ${providerEnvKey ?? externalProvider.env_key} to run ${options.command} through ${externalProvider.name}.`,
    );
  }
  if (useStored) {
    if (providerEnvKey !== undefined) {
      // ChatGPT selection already copied the environment without OpenAI keys.
      if (process.platform === "win32")
        selected = withoutProviderKeys(selected, providerEnvKey);
      else delete selected[providerEnvKey];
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
    requiresOpenAiAuth,
    environment: selected,
    configOverrides,
  };
}
