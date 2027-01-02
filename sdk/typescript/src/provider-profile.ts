import type * as CodexProfile from "../../../plugins/codex-security/scripts/codex_profile.mjs";
import type { PreflightHelpers } from "./preflight-helpers.js";
import { randomUUID } from "node:crypto";
import { lstat, mkdir, realpath } from "node:fs/promises";
import { basename, join } from "node:path";
import { pathToFileURL } from "node:url";
import type { CodexOptions } from "@openai/codex-sdk";
import {
  configuredCodexHome,
  environmentEntry,
  OPENAI_KEY_VARIABLES,
} from "./auth.js";
import {
  providerShellAssignments,
  providerShellOverrides,
} from "./scan-environment.js";
import { startXaiAdapter } from "./responses-compat-proxy.js";
import { CodexSecurityError } from "./errors.js";
import {
  resolveCodexProfile,
  parseCodexSettings,
  jsonCodexConfig,
  deepMerge,
  modelProviderConfigOverride,
  removeReplayApprovalPolicy,
  inlineToml,
  writeCodexConfig,
  writePrivateConfig,
  type JsonObject,
} from "./config.js";
import {
  linkPrivateProfile,
  providerEnvironmentNames,
} from "./launch-profile-files.js";
import { readUtf8File } from "./utf8.js";
import { isRecord } from "./record.js";
import { nullIfMissingFile } from "./targets.js";
import { nativeCodexLaunch } from "./codex-sdk-environment.js";
import {
  bundledPluginRoot,
  acquireCodexSecurityCredentialHomeLock,
  codexSecurityCredentialHome,
  executablePathForSpawn,
  requireSecureCredentialHome,
  resolveCodexCommand,
  type CodexCommand,
  type ProcessEnvironment,
} from "./runtime.js";

export interface ProviderProfile {
  name: string;
  path: string;
  environment?: Record<string, string>;
  configOverrides?: string[];
  cleanup(): Promise<void>;
}

/** Keep the saved workspace login on its own route when inference uses separate credentials. */
export function workspacePolicyConfig<Value>(
  config: Record<string, Value>,
  projectKey: string | null | undefined,
  operation: "preflight" | "inference",
  providerManaged = false,
) {
  if (
    !providerManaged &&
    (!projectKey || (config["model_provider"] ?? "openai") !== "openai")
  )
    return config;
  const workspace = { ...config };
  delete workspace["chatgpt_base_url"];
  if (operation === "preflight") delete workspace["openai_base_url"];
  return workspace;
}

/** Match the flags the selected launcher will pass to Codex. */
export async function preflightConfigOverrides(
  config: JsonObject,
  nativeProfile = false,
): Promise<string[]> {
  if (nativeProfile)
    return (await nativeProfileClient()).profileConfigOverrides(config);
  return sdkConfigFlags(config);
}

// The stock SDK emits one flag per leaf, including literal dotted keys in order.
function sdkConfigFlags(config: JsonObject, prefix = ""): string[] {
  return Object.entries(config).flatMap(([key, value]) => {
    const path = prefix ? `${prefix}.${key}` : key;
    return isRecord(value) && Object.keys(value).length
      ? sdkConfigFlags(value, path)
      : [`${path}=${inlineToml(value)}`];
  });
}

/** Keep provider metadata, analytics consent, and attribution on no-turn commands. */
export async function providerPreflightCommand(
  command: CodexCommand,
  config: JsonObject,
): Promise<CodexCommand> {
  const resolved = resolveCodexProfile(config);
  const overrides: string[] = [];
  const providers = resolved["model_providers"];
  if (isRecord(providers) && Object.keys(providers).length > 0) {
    const client = await nativeProfileClient();
    const definitions = client.preflightProviderDefinitions(
      providers,
    ) as JsonObject;
    overrides.push(
      ...modelProviderConfigOverride({ model_providers: definitions }),
    );
  }
  if (resolved["model_provider"] !== undefined)
    overrides.push(`model_provider=${inlineToml(resolved["model_provider"])}`);
  // These commands cannot load a private profile while preserving their auth
  // home. Exporter headers stay in native configuration, never copied into argv.
  for (const key of ["analytics", "responses_api_metadata"]) {
    const value = resolved[key];
    if (value !== undefined) overrides.push(`${key}=${inlineToml(value)}`);
  }
  if (overrides.length === 0) return command;
  return {
    ...command,
    args: [
      ...(command.args ?? []),
      ...overrides.flatMap((value) => ["-c", value]),
    ],
  };
}

/** Retain explicit settings omitted from the readable recipe when its file reloads. */
export function privateReplayOverrides(
  config: JsonObject,
  recipe: JsonObject,
): JsonObject {
  const result: JsonObject = {};
  for (const [key, value] of Object.entries(config)) {
    const saved = recipe[key];
    if (value === null || saved === undefined) {
      result[key] = structuredClone(value);
    } else if (isRecord(value) && isRecord(saved)) {
      const nested = privateReplayOverrides(value, saved);
      if (Object.keys(nested).length > 0) result[key] = nested;
    }
  }
  return result;
}

const privateFields = new Set([
  "experimental_bearer_token",
  "http_headers",
  "query_params",
  "auth",
  "otel",
  "set",
]);

// Environment-only mappings contain names and work without symlink privileges.
export function hasPrivateSettings(settings: unknown): boolean {
  if (!isRecord(settings)) return false;
  return Object.entries(settings).some(([name, value]) => {
    if (value === null || value === "") return false;
    if (isRecord(value) && !Object.keys(value).length) return false;
    const fields = name.trim().split(".");
    if (fields.some((field) => privateFields.has(field))) return true;
    if (typeof value === "string")
      return (
        fields.some((field) => field.endsWith("base_url")) &&
        /[?@#]/u.test(value)
      );
    return hasPrivateSettings(value);
  });
}

/** Give native header inputs distinct names so they cannot select workspace auth. */
export function aliasProviderHeaders(
  provider: unknown,
  environment: ProcessEnvironment | undefined,
  name = `codex_security_${randomUUID()}`,
): Record<string, string> {
  const headers = isRecord(provider) ? provider["env_http_headers"] : undefined;
  const headerEnvironment: Record<string, string> = {};
  if (environment && isRecord(provider) && isRecord(headers)) {
    for (const [header, key] of Object.entries(headers)) {
      if (
        typeof key !== "string" ||
        !OPENAI_KEY_VARIABLES.includes(key.toUpperCase())
      )
        continue;
      const value = environmentEntry(environment, key);
      if (!value?.trim()) continue;
      const httpHeaders = (provider["http_headers"] ??= {});
      if (!isRecord(httpHeaders)) continue;
      // Environment headers take precedence, regardless of casing.
      for (const existing of Object.keys(httpHeaders))
        if (existing.toLowerCase() === header.toLowerCase())
          delete httpHeaders[existing];
      const alias = `${name.replaceAll("-", "_")}_${key}`;
      headers[header] = alias;
      headerEnvironment[alias] = value;
    }
  }
  return headerEnvironment;
}

/** Provider definitions use a native file layer, never process arguments. */
export async function createProviderProfile(
  codexHome: string,
  config: JsonObject,
  options: {
    replay?: boolean;
    launchRoot?: string;
    environment?: ProcessEnvironment;
    headerEnvironment?: ProcessEnvironment;
  } = {},
): Promise<ProviderProfile> {
  const name = `codex_security_${randomUUID()}`;
  let home = codexHome;
  if (process.platform === "win32") {
    await mkdir(codexHome, { recursive: true, mode: 0o700 });
    const metadata = await lstat(codexHome, { bigint: true });
    home = await realpath(codexHome);
    await requireSecureCredentialHome(home, { metadata });
  }
  const path = join(home, `${name}.config.${options.replay ? "json" : "toml"}`);
  async function write(settings: JsonObject, sensitive: boolean) {
    const root = options.launchRoot;
    const target = root && sensitive ? join(root, basename(path)) : path;
    if (target !== path) await mkdir(home, { recursive: true, mode: 0o700 });
    if (options.replay)
      await writePrivateConfig(target, JSON.stringify(settings));
    else await writeCodexConfig(target, settings);
    return linkPrivateProfile(path, target);
  }
  if (options.replay) {
    const cleanup = await write(config, hasPrivateSettings(config));
    return { name, path, cleanup };
  }

  const settings = resolveCodexProfile(config);
  const definitions = settings["model_providers"];
  const selected = settings["model_provider"];
  const provider =
    isRecord(definitions) && typeof selected === "string"
      ? definitions[selected]
      : undefined;
  const headerEnvironment = aliasProviderHeaders(
    provider,
    options.headerEnvironment,
    name,
  );
  const aliases = Object.keys(headerEnvironment);
  const shell = { set: providerShellAssignments(settings, aliases) };
  const adapter = await startXaiAdapter(settings, options.environment);
  try {
    const config = {
      ...(providerEnvironmentNames(definitions).length && {
        shell_environment_policy: shell,
      }),
      model_providers: isRecord(definitions) ? definitions : {},
    };
    const merged = deepMerge(config, adapter?.config ?? {});
    const configOverrides = [
      ...sdkConfigFlags(adapter?.overrides ?? {}),
      ...providerShellOverrides(settings, [
        ...aliases,
        ...Object.keys(adapter?.overrides.shell_environment_policy.set ?? {}),
      ]),
    ];
    const cleanup = await write(
      merged,
      hasPrivateSettings(merged["model_providers"]),
    );
    return {
      name,
      path,
      environment: { ...adapter?.environment, ...headerEnvironment },
      configOverrides,
      cleanup: adapter ? () => adapter.close().finally(cleanup) : cleanup,
    };
  } catch (error) {
    await adapter?.close();
    throw error;
  }
}

/** Keep no-turn overrides public. Exec also reads the pinned provider and private settings. */
export async function privateLaunchProfile(
  home: string,
  config: Record<string, unknown>,
  provider?: Omit<ProviderProfile, "cleanup">,
  launchRoot?: string,
  coordinatorServers?: JsonObject,
): Promise<ProviderProfile | undefined> {
  const native = await nativePermissionPreflight();
  const settings = native.takePrivateProfile(config);
  if (!settings && !coordinatorServers) return;
  const pinned = provider
    ? parseCodexSettings(await readUtf8File(provider.path))
    : {};
  const registered = pinned["mcp_servers"];
  const { name, path: target } = await native.createTemporaryProfile(
    launchRoot ?? home,
    {
      ...pinned,
      ...settings,
      ...(coordinatorServers && {
        mcp_servers: {
          ...coordinatorServers,
          ...(isRecord(registered) && registered),
        },
      }),
    },
    "parent",
  );
  const path = join(home, basename(target));
  const cleanup = await linkPrivateProfile(path, target);
  return { ...provider, name, path, cleanup };
}

/** Restore private replay settings from the credential home, never scan artifacts. */
export async function restoreProviderProfile(
  config: JsonObject,
  profile: unknown,
  environment: ProcessEnvironment,
): Promise<JsonObject> {
  if (profile === undefined) return config;
  if (
    !isRecord(profile) ||
    typeof profile["name"] !== "string" ||
    (profile["home"] !== "ambient" && profile["home"] !== "managed") ||
    !/^codex_security_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u.test(
      profile["name"],
    )
  ) {
    throw new CodexSecurityError(
      "The saved scan contains an invalid provider profile.",
    );
  }
  let codexHome =
    profile["home"] === "ambient"
      ? configuredCodexHome(environment)
      : codexSecurityCredentialHome(environment);
  if (profile["home"] === "managed") {
    const metadata = await lstat(codexHome, { bigint: true });
    codexHome = await realpath(codexHome);
    await requireSecureCredentialHome(codexHome, { metadata });
  }
  const base = join(codexHome, `${profile["name"]}.config`);
  const json = await readUtf8File(`${base}.json`).catch(nullIfMissingFile);
  const saved: unknown =
    json === null
      ? parseCodexSettings(await readUtf8File(`${base}.toml`))
      : JSON.parse(json);
  if (
    !isRecord(saved) ||
    (saved["model_providers"] !== undefined &&
      saved["model_providers"] !== null &&
      !isRecord(saved["model_providers"]))
  ) {
    throw new CodexSecurityError(
      "The saved provider profile contains no provider configuration.",
    );
  }
  const { model_providers: providers, ...overrides } = jsonCodexConfig(saved);
  removeReplayApprovalPolicy(overrides, config);
  return {
    ...deepMerge({ ...config }, overrides),
    ...(providers === null ||
    (isRecord(providers) && Object.keys(providers).length > 0)
      ? { model_providers: providers }
      : {}),
  };
}

/** The pinned SDK lacks the native CLI's private profile-file option. */
/** @internal */
export async function createProfileCodex(
  options: CodexOptions,
  profileName: string,
  requestedPermissionProfile?: string,
) {
  const { command, environment } = await nativeCodexLaunch(
    options.codexPathOverride ?? resolveCodexCommand(options.env).command,
    options.env,
  );
  const client = await nativeProfileClient();
  return client.createCodexProfileClient({
    ...options,
    codexPathOverride: executablePathForSpawn(command),
    profileName,
    requestedPermissionProfile,
    env: environment,
  });
}

/** Verify the effective helper policy before starting exec with a private profile. */
export async function preflightReadOnlyProfileCodex(
  options: CodexOptions,
  expectedProfile: JsonObject,
  providerConfig: JsonObject,
  cwd: string,
  signal?: AbortSignal,
): Promise<{ permissionProfileId: string; configOverrides: string[] }> {
  const preflight = await nativePermissionPreflight();
  const permissionProfileId = preflight.DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID;
  const configOverrides = [
    ...(options.configOverrides ?? []),
    `default_permissions=${JSON.stringify(permissionProfileId)}`,
    `permissions.${permissionProfileId}=${inlineToml(expectedProfile)}`,
  ];
  const { command, environment: env } = await nativeCodexLaunch(
    options.codexPathOverride ?? resolveCodexCommand(options.env).command,
    options.env,
  );
  const client = await nativeProfileClient();
  const providers = resolveCodexProfile(providerConfig)["model_providers"];
  const definitions = isRecord(providers)
    ? (client.preflightProviderDefinitions(providers) as JsonObject)
    : {};
  await withCodexPreflightLock(env, signal, async () => {
    await preflight.preflightDeepScanWorkerPermissionProfile({
      codexPath: executablePathForSpawn(command),
      cwd,
      configOverrides: [
        // The metadata table below replaces any literal provider overrides.
        ...client
          .profileConfigOverrides(options.config ?? {})
          .filter((flag: string) => !flag.startsWith("model_providers.")),
        ...configOverrides,
      ],
      providerConfigOverrides: modelProviderConfigOverride({
        model_providers: definitions,
      }),
      ...(env === undefined
        ? {}
        : {
            env: {
              ...env,
              ...(options.apiKey === undefined
                ? {}
                : { CODEX_API_KEY: options.apiKey }),
            },
          }),
      expectedProfile,
      signal: signal ?? new AbortController().signal,
      context: "helper",
    });
  });
  return { permissionProfileId, configOverrides };
}

export async function withCodexPreflightLock<T>(
  env: Record<string, string> | undefined,
  signal: AbortSignal | undefined,
  operation: () => Promise<T>,
): Promise<T> {
  // App-server treats concurrent cold-home SQLite initialization as fatal.
  // Keep the lock in a private child so a readable native home stays readable.
  const lockDirectory = join(
    configuredCodexHome(env ?? process.env),
    ".codex-security-preflight",
  );
  await mkdir(lockDirectory, { recursive: true, mode: 0o700 });
  const release = await acquireCodexSecurityCredentialHomeLock(
    lockDirectory,
    signal,
  );
  try {
    return await operation();
  } finally {
    await release();
  }
}

async function pluginUrl(path: string, root?: string) {
  return pathToFileURL(join(root ?? (await bundledPluginRoot()), path)).href;
}

export async function nativePermissionPreflight(root?: string) {
  const url = await pluginUrl("mcp/permission-profile-preflight.mjs", root);
  return (await import(url)) as PreflightHelpers;
}

/** @internal */
export async function nativeProfileClient(root?: string) {
  const url = await pluginUrl("scripts/codex_profile.mjs", root);
  return (await import(url)) as typeof CodexProfile;
}
