import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { CyberAccessProgram } from "@openai/codex-sdk";
import { z } from "zod";
import { ScanSettingsSchema } from "./scan-settings.js";
import {
  configuredCodexHome,
  environmentEntry,
  withoutProviderKeys,
} from "./auth.js";
import {
  daybreakAccountType,
  daybreakFeatures,
  daybreakUnavailable,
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
import { asRecord, isRecord } from "./record.js";
import {
  cleanupSdkDirectory,
  expandHome,
  prepareOutputDir,
  type CodexCommand,
} from "./runtime.js";
import { notify } from "./value.js";

export const ScanCyberAccessSchema = z.object({
  model: z.string(),
  program: ScanSettingsSchema.shape.cyberAccessProgram,
  source: z.enum(["automatic", "explicit", "native"]),
  status: z.enum(["advertised", "unavailable", "disabled", "unverified"]),
});
export type ScanCyberAccess = z.infer<typeof ScanCyberAccessSchema>;

interface ScanCyberAccessOptions {
  requested?: CyberAccessProgram;
  requireDaybreak?: boolean;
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

type Selection = Pick<
  ScanCyberAccessOptions,
  "requested" | "requireDaybreak" | "workflow" | "onWarning"
>;

export function appServerProgram(program: CyberAccessProgram | undefined) {
  if (program === "daybreak_blue") return "daybreakBlue";
  if (program === "daybreak_red") return "daybreakRed";
  return program;
}

function selection(
  model: string,
  { requested, requireDaybreak, workflow = "scan", onWarning }: Selection,
  access?: Awaited<ReturnType<typeof modelCyberAccess>>,
): ScanCyberAccess {
  const programs = access?.programs;
  const program =
    requested ??
    (programs?.includes("daybreakBlue")
      ? "daybreak_blue"
      : programs?.includes("standard")
        ? "standard"
        : undefined);
  if (program) {
    const unavailable =
      (program !== "standard" && daybreakUnavailable(access?.availability)) ||
      (requested &&
        programs?.length &&
        !programs.includes(appServerProgram(requested)));
    return {
      model,
      program,
      source: requested ? "explicit" : "automatic",
      status: unavailable
        ? "unavailable"
        : programs?.length
          ? "advertised"
          : "unverified",
    };
  }
  if (programs?.includes("daybreakRed"))
    throw new ConfigurationError(
      `Model ${model} requires Daybreak Red. Choose a model that supports Standard or Daybreak Blue, or explicitly select ${workflow === "skill" ? "--codex daybreak=true" : "--cyber-access-program daybreak_red"}.`,
    );

  // An omitted program can default to Red. Make the Standard fallback visible.
  if (!requireDaybreak) {
    const advice =
      workflow === "scan"
        ? " To require Daybreak Blue, select it explicitly."
        : "";
    notify(() =>
      onWarning?.(
        `Could not verify Cyber access programs for ${model}. Requesting Standard.${advice}`,
      ),
    );
  }
  return {
    model,
    program: "standard",
    source: "automatic",
    status: "unverified",
  };
}

async function catalogProgram(
  model: string,
  request: AppServerRequest,
  options: Selection,
) {
  const lookup = modelCyberAccess(model, request);
  const access = await (options.workflow === "skill"
    ? lookup.catch(() => undefined)
    : lookup);
  return selection(model, options, access);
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
  return (
    await catalogProgram(String(config["model"]), request, {
      onWarning: warn,
      workflow: "skill",
    })
  ).program;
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
  options: ScanCyberAccessOptions,
  route: {
    apiKey?: string;
    url?: string;
    masked: boolean;
    privateRoute: boolean;
  },
) {
  const { cwd, environment, config } = options;
  let { model } = options;
  const { apiKey, masked } = route;
  const response = await request("config/read", { cwd, includeLayers: masked });
  const settings = response["config"];
  if (
    !isRecord(settings) ||
    (settings["daybreak"] === true &&
      !options.requested &&
      !options.requireDaybreak) ||
    (settings["model_provider"] ?? "openai") !== "openai"
  )
    return { decision: undefined };
  const { requirements } = await request("configRequirements/read", {});
  const policy = isRecord(requirements) ? requirements : {};
  if ((policy["modelProvider"] ?? "openai") !== "openai")
    return { decision: undefined };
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
      return { decision: undefined };
  } else if (accountType !== "chatgpt") return { decision: undefined };

  if (typeof settings["model"] === "string") model = settings["model"];
  if (
    requiresStandard(accountType, settings, enabled) &&
    (!options.requested || options.requireDaybreak)
  )
    return {
      decision: {
        model,
        program: "standard",
        source: "automatic",
        status: "disabled",
      } as const,
    };
  if (!apiKey && !masked)
    return {
      decision: await catalogProgram(model, request, options),
    };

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
  const required = openAiProvider(policy["modelProviders"]);
  const provider = required ?? openAiProvider(settings["model_providers"]);
  const nativeUrl = provider?.["model_catalog_url"];
  const catalogUrl = required ? nativeUrl : (route.url ?? nativeUrl);
  if (!apiKey) {
    // A private provider URL cannot be passed through app-server argv.
    if (!catalogFile && (route.privateRoute || catalogUrl !== nativeUrl))
      return { decision: selection(model, options) };
    return { model, catalogFile };
  }
  const store = policy["cliAuthCredentialsStore"];
  if (
    (store != null && store !== "ephemeral") ||
    (!catalogFile &&
      (enabled("api_key_model_discovery") === false ||
        hasManagedRoute(policy, layers)))
  )
    return { decision: selection(model, options) };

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
  return { model, projectConfig, apiKey };
}

/** Discover the selected model's programs using the scan's identity before its first turn. */
export async function resolveScanCyberAccessProgram(
  options: ScanCyberAccessOptions,
): Promise<CyberAccessProgram | undefined> {
  return (await inspectScanCyberAccess(options)).program;
}

export async function inspectScanCyberAccess(
  options: ScanCyberAccessOptions,
): Promise<ScanCyberAccess> {
  const decision: ScanCyberAccess = (await discover(options)) ?? {
    model: options.model,
    program: options.requested,
    source: options.requested ? "explicit" : "native",
    status: "unverified",
  };
  if (
    options.requireDaybreak &&
    (decision.status !== "advertised" ||
      decision.program === "standard" ||
      !decision.program)
  ) {
    const reason =
      decision.status === "disabled"
        ? "Daybreak is disabled"
        : decision.status === "unverified"
          ? "Could not verify Daybreak support"
          : decision.status === "unavailable"
            ? `The requested program ${decision.program} is unavailable`
            : "Automatic selection would request Standard";
    throw new ConfigurationError(
      `${reason} for ${decision.model}. This scan requires Daybreak. Check the selected credentials and model, or choose a compatible program.`,
    );
  }
  return decision;
}

async function discover(
  options: ScanCyberAccessOptions,
): Promise<ScanCyberAccess | undefined> {
  const { command, cwd, environment, config: resolved, signal } = options;
  const provider = openAiProvider(resolved["model_providers"]);
  // The launcher has already resolved its profile. Re-serializing into TOML
  // here would move dotted overrides before the tables they override.
  if (
    command.args?.length ||
    !isBundledExecutable(command.command) ||
    (resolved["daybreak"] === true &&
      !options.requested &&
      !options.requireDaybreak) ||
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
    if ("decision" in workspace) return workspace.decision;
    const readProgram = (request: AppServerRequest) =>
      catalogProgram(workspace.model, request, options);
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
