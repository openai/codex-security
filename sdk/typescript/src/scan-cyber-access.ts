import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { CyberAccessProgram } from "@openai/codex-sdk";
import {
  configuredCodexHome,
  environmentEntry,
  withoutProviderKeys,
} from "./auth.js";
import {
  daybreakAccountType,
  daybreakFeatures,
  modelCyberAccess,
  type AppServerRequest,
} from "./cli-daybreak.js";
import {
  nativeCodexLaunch,
  resolveBundledCodexExecutable,
  isBundledExecutable,
} from "./codex-sdk-environment.js";
import {
  DAYBREAK_FEATURES,
  CODEX_AUTH_CONFIG_KEYS,
  inlineToml,
  jsonCodexConfig,
  writeCodexConfig,
  type JsonObject,
  type JsonValue,
} from "./config.js";
import { ConfigurationError } from "./errors.js";
import {
  nativePermissionPreflight,
  preflightConfigOverrides,
  providerPreflightCommand,
  workspacePolicyConfig,
} from "./provider-profile.js";
import { asRecord, isRecord, nodeErrorCode } from "./record.js";
import {
  cleanupSdkDirectory,
  expandHome,
  prepareOutputDir,
  type CodexCommand,
} from "./runtime.js";
import { notify } from "./value.js";

interface ScanCyberAccessOptions {
  command: CodexCommand;
  cwd: string;
  environment: Record<string, string>;
  config: JsonObject;
  model: string;
  nativeProfile?: boolean;
  workflow?: "scan" | "skill";
  signal: AbortSignal;
  onWarning?: (message: string) => void;
}

const networkFeatures = [
  "respect_system_proxy",
  "system_proxy_fallback",
  "psp",
];
const routingFeatures = [...DAYBREAK_FEATURES, ...networkFeatures];
const catalogFeatures = [...routingFeatures, "secret_auth_storage"];
const endpoints = ["chatgpt_base_url", "openai_base_url"];
const catalogSettings = [
  ...CODEX_AUTH_CONFIG_KEYS,
  ...endpoints,
  "auth_keyring_backend",
  "model",
  "daybreak",
  "model_catalog_json",
  "project_root_markers",
  "features",
  ...catalogFeatures.map((key) => `features.${key}`),
];

function pickSettings(
  source: JsonValue | undefined,
  keys: readonly string[],
): JsonObject {
  if (!isRecord(source)) return {};
  return Object.fromEntries(
    Object.entries(source).filter(
      ([key, value]) => value != null && keys.includes(key),
    ),
  );
}

/** @internal Forward only the scan's access and proxy settings to read-only helpers. */
export function scanRoutingFeatures(features: JsonValue | undefined) {
  return pickSettings(features, routingFeatures);
}

export function configuredDaybreakFeatures(features: JsonValue | undefined) {
  return pickSettings(features, DAYBREAK_FEATURES);
}

// Keep the original order of literal dotted flags and tables. A native profile
// replaces the entire feature table, whereas the SDK emits individual leaves.
function catalogConfig(source: JsonObject, nativeProfile = false): JsonObject {
  const config = pickSettings(source, catalogSettings);
  const features = config["features"];
  if (isRecord(features)) {
    const selected = pickSettings(features, catalogFeatures);
    if (
      nativeProfile ||
      Object.keys(selected).length ||
      !Object.keys(features).length
    )
      config["features"] = selected;
    else delete config["features"];
  }
  return config;
}

function openAiProvider(providers: unknown) {
  return asRecord(asRecord(providers)?.["openai"]);
}

type ConfigLayer = {
  name: { type: string };
  config: JsonObject;
  disabledReason?: string | null;
};

const managedLayers = new Set([
  "enterpriseManaged",
  "legacyManagedConfigTomlFromMdm",
  "legacyManagedConfigTomlFromFile",
]);

/** These workspace routing controls cannot be reproduced by a separate API-key identity. */
function hasManagedRoute(policy: JsonObject, layers: ConfigLayer[]) {
  const required = asRecord(policy["featureRequirements"]);
  const network = asRecord(asRecord(policy["application"])?.["network"]);
  if (
    policy["chatgptBaseUrl"] != null ||
    policy["enforceResidency"] != null ||
    network?.["enabled"] === true ||
    networkFeatures.some((name) => required?.[name] != null)
  )
    return true;
  return layers.some(({ name, config }) => {
    if (!managedLayers.has(name.type)) return false;
    const features = asRecord(config["features"]);
    return (
      [
        ...endpoints,
        "model_catalog_json",
        "cli_auth_credentials_store",
        "application",
        "network",
      ].some((key) => config[key] != null) ||
      networkFeatures.some((key) => features?.[key] != null)
    );
  });
}

// An omitted program can default to Red. Make a conservative fallback visible
// because it also overrides server-side Blue defaults on some models.
function fallbackProgram(
  model: string,
  warn: ScanCyberAccessOptions["onWarning"],
  workflow: ScanCyberAccessOptions["workflow"] = "scan",
): CyberAccessProgram {
  const advice =
    workflow === "scan"
      ? " To require Daybreak Blue, select it explicitly."
      : "";
  const message = `Could not verify Cyber access programs for ${model}. Requesting Standard.${advice}`;
  notify(() => warn?.(message));
  return "standard";
}

async function catalogProgram(
  model: string,
  request: AppServerRequest,
  warn: ScanCyberAccessOptions["onWarning"],
  workflow: ScanCyberAccessOptions["workflow"] = "scan",
  retryMissing = false,
): Promise<CyberAccessProgram> {
  const lookup = modelCyberAccess(model, request);
  let access = await (workflow === "skill"
    ? lookup.catch(() => undefined)
    : lookup);
  // A failed refresh can return bundled models without program metadata.
  // Reuse this authenticated connection so an uncached catalog can recover
  // before the scan pins Standard for all workers.
  if (
    workflow === "scan" &&
    retryMissing &&
    !access?.programs?.length &&
    access?.availability !== "modelReadRequired"
  ) {
    access = await modelCyberAccess(model, request).catch((error: unknown) => {
      // A disconnect on this optional read preserves the original fallback.
      // Cancellation and RPC errors still stop the scan.
      if (nodeErrorCode(error) !== "CODEX_PREFLIGHT_DISCONNECTED") throw error;
      return undefined;
    });
  }
  if (access?.availability === "modelReadRequired") {
    notify(() =>
      warn?.(
        "The API key lacks api.model.read. Requesting Standard. To let Codex discover available Daybreak programs, enable Models read permission for this key.",
      ),
    );
    return "standard";
  }
  const programs = access?.programs;
  if (programs?.includes("daybreakBlue")) return "daybreak_blue";
  if (programs?.includes("standard")) return "standard";
  if (programs?.includes("daybreakRed"))
    throw new ConfigurationError(
      `Model ${model} requires Daybreak Red. Choose a model that supports Standard or Daybreak Blue, or explicitly select ${workflow === "skill" ? "--codex daybreak=true" : "--cyber-access-program daybreak_red"}.`,
    );
  return fallbackProgram(model, warn, workflow);
}

/** Discover the configured model's programs on the authenticated skill connection. */
export async function skillAccessProgram(
  config: JsonObject,
  account: unknown,
  request: AppServerRequest,
  warn: ScanCyberAccessOptions["onWarning"],
) {
  if (account !== "chatgpt" && account !== "apiKey") return undefined;
  const flags = await daybreakFeatures(request);
  // Discovery precedes thread/start. Honor workspace opt-outs as well as
  // the effective app-server feature gates.
  const features = asRecord(config["features"]);
  const enabled = (name: string) =>
    features?.[name] === false ? false : flags.get(name);
  if (requiresStandard(account, config, enabled)) return "standard" as const;
  return catalogProgram(String(config["model"]), request, warn, "skill");
}

// The API key must forward the selected program even when the operator opts out.
function requiresStandard(
  account: unknown,
  config: Record<string, unknown>,
  enabled: (name: string) => unknown,
) {
  if (account === "apiKey" && enabled("api_key_cyber_access_programs") !== true)
    throw new ConfigurationError(
      "Cannot request Standard or Daybreak Blue with API-key Cyber access program forwarding disabled. Enable features.api_key_cyber_access_programs to avoid an implicit server default.",
    );
  return config["daybreak"] === false || enabled("cli_daybreak") === false;
}

// Finish selection here when possible. Otherwise return only the settings needed
// to reopen the catalog after the workspace policy client has closed.
async function readWorkspaceCatalog(
  request: AppServerRequest,
  {
    cwd,
    model,
    onWarning,
    environment,
    config,
    workflow,
  }: ScanCyberAccessOptions,
  route: {
    apiKey?: string;
    url?: string;
    masked: boolean;
    privateRoute: boolean;
  },
) {
  const { apiKey, masked } = route;
  const response = await request("config/read", { cwd, includeLayers: masked });
  const settings = response["config"];
  if (
    !isRecord(settings) ||
    settings["daybreak"] === true ||
    (settings["model_provider"] ?? "openai") !== "openai"
  )
    return { program: undefined };
  const { requirements } = await request("configRequirements/read", {});
  const policy = isRecord(requirements) ? requirements : {};
  if ((policy["modelProvider"] ?? "openai") !== "openai")
    return { program: undefined };
  const features = {
    ...pickSettings(settings["features"], catalogFeatures),
    ...pickSettings(policy["featureRequirements"], catalogFeatures),
  };
  const flags = await daybreakFeatures(request);
  const enabled = (name: string) => features[name] ?? flags.get(name);
  const accountType = apiKey ? "apiKey" : await daybreakAccountType(request);
  if (accountType === "apiKey") {
    if (
      Array.isArray(policy["allowedLoginMethods"]) &&
      !policy["allowedLoginMethods"].includes("api")
    )
      return { program: undefined };
  } else if (accountType !== "chatgpt") return { program: undefined };

  if (requiresStandard(accountType, settings, enabled))
    return { program: "standard" as const };
  if (typeof settings["model"] === "string") model = settings["model"];
  const layers = ((response["layers"] ?? []) as ConfigLayer[]).filter(
    ({ config, disabledReason }) => !disabledReason && isRecord(config),
  );
  const file =
    typeof policy["modelCatalogJson"] === "string"
      ? fileURLToPath(policy["modelCatalogJson"])
      : masked
        ? layers.find(
            ({ name, config }) =>
              name.type !== "sessionFlags" &&
              typeof config["model_catalog_json"] === "string",
          )?.config["model_catalog_json"]
        : settings["model_catalog_json"];
  const catalogFile =
    typeof file === "string"
      ? resolve(cwd, expandHome(file, environment))
      : undefined;
  const retryMissing =
    !catalogFile &&
    (accountType !== "apiKey" || enabled("api_key_model_discovery") !== false);
  if (!apiKey && !masked)
    return {
      program: await catalogProgram(
        model,
        request,
        onWarning,
        workflow,
        retryMissing,
      ),
    };

  const required = openAiProvider(policy["modelProviders"]);
  const provider = required ?? openAiProvider(settings["model_providers"]);
  const nativeUrl = provider?.["model_catalog_url"];
  const catalogUrl = required ? nativeUrl : (route.url ?? nativeUrl);
  if (!apiKey) {
    // A private provider URL cannot be passed through app-server argv.
    if (!catalogFile && (route.privateRoute || catalogUrl !== nativeUrl))
      return { program: fallbackProgram(model, onWarning, workflow) };
    return { model, catalogFile, retryMissing };
  }
  const store = policy["cliAuthCredentialsStore"];
  if (
    (store != null && store !== "ephemeral") ||
    (!catalogFile &&
      (enabled("api_key_model_discovery") === false ||
        hasManagedRoute(policy, layers)))
  )
    return { program: fallbackProgram(model, onWarning, workflow) };

  const projectConfig: JsonObject = {
    ...pickSettings(settings, [
      ...catalogSettings,
      "analytics",
      "responses_api_metadata",
    ]),
    ...pickSettings(config, endpoints),
    features: { ...features, plugins: false },
    cli_auth_credentials_store: "ephemeral",
    model_provider: "openai",
    model_catalog_json: catalogFile ?? null,
    project_root_markers: [],
  };
  if (!catalogFile && typeof catalogUrl === "string")
    projectConfig["model_providers"] = {
      openai: { model_catalog_url: catalogUrl },
    };
  return { model, projectConfig, apiKey, retryMissing };
}

/** Discover the selected model's programs using the scan's identity before its first turn. */
export async function resolveScanCyberAccessProgram(
  options: ScanCyberAccessOptions,
): Promise<CyberAccessProgram | undefined> {
  const { command, cwd, environment, config: resolved, signal } = options;
  const provider = openAiProvider(resolved["model_providers"]);
  // The launcher has already resolved its profile. Re-serializing into TOML
  // here would move dotted overrides before the tables they override.
  if (
    command.args?.length ||
    !isBundledExecutable(command.command) ||
    resolved["daybreak"] === true ||
    (resolved["model_provider"] ?? "openai") !== "openai" ||
    provider?.["auth"] != null ||
    environmentEntry(environment, "OPENAI_FEDERATION_RULE_ID") !== undefined ||
    environmentEntry(environment, "OPENAI_IDENTITY_TOKEN_FILE") !== undefined
  )
    return undefined;

  signal.throwIfAborted();
  const apiKey = environmentEntry(environment, "CODEX_API_KEY");
  const launch = await nativeCodexLaunch(
    resolveBundledCodexExecutable(),
    withoutProviderKeys(environment),
  );
  const env = launch.environment!;
  if (!environmentEntry(env, "CODEX_INTERNAL_ORIGINATOR_OVERRIDE"))
    env["CODEX_INTERNAL_ORIGINATOR_OVERRIDE"] = "codex_sdk_ts";
  const projected = catalogConfig(
    { ...resolved, model: options.model },
    options.nativeProfile,
  );
  if (typeof projected["model_catalog_json"] === "string")
    projected["model_catalog_json"] = resolve(
      cwd,
      expandHome(projected["model_catalog_json"], env),
    );
  // Native Codex merges provider fields across layers, retaining inherited URLs.
  const configuredUrl = provider?.["model_catalog_url"];
  const url = typeof configuredUrl === "string" ? configuredUrl : undefined;
  const native = await nativePermissionPreflight();
  const workspaceConfig = workspacePolicyConfig(projected, apiKey, "preflight");
  // App-server can't load a private profile. Never probe a different route.
  const privateRoute = native.takePrivateProfile(workspaceConfig) !== undefined;
  const masked =
    (Boolean(apiKey) || url !== undefined || privateRoute) &&
    !projected["model_catalog_json"];
  const scratch = await prepareOutputDir(
    undefined,
    "catalog",
    configuredCodexHome(env),
  );
  try {
    const sqliteHome = join(scratch, "sqlite");
    for (const name of Object.keys(env))
      if (name.toUpperCase() === "CODEX_SQLITE_HOME") delete env[name];
    env["CODEX_SQLITE_HOME"] = sqliteHome;
    // The policy preflight receives provider names only. Its saved login must never see a project key's route.
    const providers = { ...asRecord(resolved["model_providers"]) };
    delete providers["openai"];
    const policyCommand = await providerPreflightCommand(
      { command: launch.command },
      {
        ...pickSettings(resolved, ["model_provider", "responses_api_metadata"]),
        model_providers: providers as JsonObject,
      },
    );
    const policyOverrides = await preflightConfigOverrides(
      {
        ...workspaceConfig,
        ...pickSettings(resolved, ["analytics", "analytics.enabled"]),
        sqlite_home: sqliteHome,
        // A catalog read needs no background refresh of the user's plugins.
        "features.plugins": false,
      },
      options.nativeProfile,
    );
    const probe = <T>(
      overrides: string[],
      operation: (request: AppServerRequest) => Promise<T>,
      projectEnv?: Record<string, string>,
    ): Promise<T> =>
      native.withPreflightClient(
        {
          codexPath: launch.command,
          ...(projectEnv
            ? { cwd: scratch, env: projectEnv }
            : { cwd, env, commandArgs: policyCommand.args }),
          configOverrides: overrides,
          signal,
          context: "scan-catalog",
        },
        (client) =>
          operation(async (method, params) =>
            jsonCodexConfig(await client.request(method, params)),
          ),
      );

    // Native startup requires a nonempty catalog. This offline file lets the
    // workspace report policy before the selected credentials load their catalog.
    const policyCatalog = fileURLToPath(
      new URL("./scan-policy-catalog.json", import.meta.url),
    );
    const overrides = masked
      ? [...policyOverrides, `model_catalog_json=${inlineToml(policyCatalog)}`]
      : policyOverrides;
    const workspace = await probe(overrides, (request) =>
      readWorkspaceCatalog(request, options, {
        apiKey,
        url,
        masked,
        privateRoute,
      }),
    );
    if ("program" in workspace) return workspace.program;
    const readProgram = (request: AppServerRequest) =>
      catalogProgram(
        workspace.model,
        request,
        options.onWarning,
        options.workflow,
        workspace.retryMissing,
      );
    if ("catalogFile" in workspace) {
      if (workspace.catalogFile)
        policyOverrides.push(
          `model_catalog_json=${inlineToml(workspace.catalogFile)}`,
        );
      return await probe(policyOverrides, readProgram);
    }

    // The project route stays in a private file and the key only travels over stdin.
    await writeCodexConfig(
      join(scratch, "config.toml"),
      workspace.projectConfig,
    );
    const isolated = { ...env };
    for (const name of Object.keys(isolated))
      if (["CODEX_ACCESS_TOKEN", "CODEX_HOME"].includes(name.toUpperCase()))
        delete isolated[name];
    isolated["CODEX_HOME"] = scratch;
    return await probe(
      [],
      async (request) => {
        await request("account/login/start", {
          type: "apiKey",
          apiKey: workspace.apiKey,
        });
        return readProgram(request);
      },
      isolated,
    );
  } catch (error) {
    signal.throwIfAborted();
    throw error;
  } finally {
    await cleanupSdkDirectory(scratch);
  }
}
