import { randomUUID } from "node:crypto";
import { lstat, mkdir, readFile, realpath, rm } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import type { Codex, CodexOptions } from "@openai/codex-sdk";
import { parse } from "smol-toml";
import { configuredCodexHome, environmentEntry } from "./auth.js";
import { CodexSecurityError } from "./errors.js";
import {
  resolveCodexProfile,
  HUGGINGFACE_CODEX_PROVIDER,
  deepMerge,
  modelProviderConfigOverride,
  inlineToml,
  writeCodexConfig,
  writePrivateConfig,
  type JsonObject,
} from "./config.js";
import { isRecord } from "./record.js";
import { startHuggingFaceResponsesAdapter } from "./huggingface-responses.js";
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
  loopback?: boolean;
  cleanup(): Promise<void>;
}

/** Keep the local adapter connection local, preserving existing proxy exclusions. */
export function profileProxyExclusions(
  profile: Pick<ProviderProfile, "loopback"> | undefined,
  environment: ProcessEnvironment,
): Record<string, string> {
  if (!profile?.loopback) return {};
  const upper = environmentEntry(environment, "NO_PROXY");
  const lower = environmentEntry(environment, "no_proxy");
  const exclude = (value?: string) => {
    if (!value) return "127.0.0.1";
    if (value === "*" || value.split(",").includes("127.0.0.1")) return value;
    return `${value},127.0.0.1`;
  };
  return {
    NO_PROXY: exclude(upper ?? lower),
    ...(process.platform === "win32"
      ? {}
      : { no_proxy: exclude(lower ?? upper) }),
  };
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
      const nested = privateReplayOverrides(
        value as JsonObject,
        saved as JsonObject,
      );
      if (Object.keys(nested).length > 0) result[key] = nested;
    }
  }
  return result;
}

/** A worker can select the HF declaration even when its parent uses another provider. */
export async function adaptHuggingFaceProviders(
  providers: JsonObject,
  environment?: ProcessEnvironment,
) {
  const hf = providers["huggingface"];
  const upstream = HUGGINGFACE_CODEX_PROVIDER.base_url;
  if (
    !isRecord(hf) ||
    (hf["base_url"] !== upstream && hf["base_url"] !== upstream + "/") ||
    (hf["wire_api"] ?? "responses") !== "responses" ||
    hf["supports_websockets"] === true
  )
    return { providers, loopback: false, cleanup: async () => {} };
  const adapter = await startHuggingFaceResponsesAdapter(upstream, environment);
  return {
    providers: {
      ...providers,
      huggingface: { ...hf, base_url: adapter.baseUrl },
    },
    loopback: true,
    cleanup: adapter.close,
  };
}

/** Provider definitions use a native file layer, never process arguments. */
export async function createProviderProfile(
  codexHome: string,
  config: JsonObject,
  options: {
    replay?: boolean;
    environment?: ProcessEnvironment;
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
  if (options.replay) {
    await writePrivateConfig(path, JSON.stringify(config));
    return { name, path, cleanup: () => rm(path, { force: true }) };
  }
  const providers = resolveCodexProfile(config)["model_providers"];
  const adapted = await adaptHuggingFaceProviders(
    isRecord(providers) ? providers : {},
    options.environment,
  );
  try {
    await writeCodexConfig(path, { model_providers: adapted.providers });
  } catch (error) {
    await adapted.cleanup();
    throw error;
  }
  return {
    name,
    path,
    loopback: adapted.loopback,
    cleanup: async () => {
      try {
        await adapted.cleanup();
      } finally {
        await rm(path, { force: true });
      }
    },
  };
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
  let saved: unknown;
  try {
    saved = JSON.parse(
      await readFile(join(codexHome, `${profile["name"]}.config.json`), "utf8"),
    );
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    saved = parse(
      await readFile(join(codexHome, `${profile["name"]}.config.toml`), "utf8"),
    );
  }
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
  const { model_providers: providers, ...overrides } = saved;
  return {
    ...deepMerge({ ...config }, overrides as JsonObject),
    ...(providers === null ||
    (isRecord(providers) && Object.keys(providers).length > 0)
      ? { model_providers: providers as JsonObject | null }
      : {}),
  };
}

/** The pinned SDK lacks the native CLI's private profile-file option. */
export async function createProfileCodex(
  options: CodexOptions,
  profileName: string,
  requestedPermissionProfile?: string,
): Promise<Codex> {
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
  }) as Codex;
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
  const permissionProfileId =
    preflight.DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID as string;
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
        ...client.profileConfigOverrides(options.config ?? {}),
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

export async function nativePermissionPreflight() {
  return await import(
    pathToFileURL(
      join(
        await bundledPluginRoot(),
        "mcp",
        "permission-profile-preflight.mjs",
      ),
    ).href
  );
}

export async function nativeProfileClient() {
  return await import(
    pathToFileURL(
      join(await bundledPluginRoot(), "scripts", "codex_profile.mjs"),
    ).href
  );
}
