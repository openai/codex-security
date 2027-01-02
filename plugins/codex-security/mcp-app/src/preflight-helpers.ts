import type { DeepSession } from "./deep-scan/session-schema.js";

type Settings = Record<string, unknown>;

interface PreflightOptions {
  codexPath: string;
  cwd: string;
  configOverrides: readonly string[];
  env?: Record<string, string>;
  signal: AbortSignal;
  commandArgs?: readonly string[];
  context?: "helper" | "parent-config" | "scan-catalog";
}

// The MCP app checks these SDK-facing exports without requiring either
// package to include the other's implementation in its build.
export interface PreflightHelpers {
  DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID: string;
  takePrivateProfile: (config: Settings) => Settings | undefined;
  createTemporaryProfile: (
    home: string,
    settings: Settings,
    role: "parent",
  ) => Promise<{ name: string; path: string }>;
  preflightDeepScanWorkerPermissionProfile: (
    options: PreflightOptions & {
      context: "helper";
      providerConfigOverrides: string[];
      expectedProfile: Settings;
    },
  ) => Promise<unknown>;
  readDeepScanRuntimeConfig: (
    options: PreflightOptions & {
      configCwd?: string;
      plugin?: { marketplacePath: string; pluginName: string };
    },
    inspect?: (
      config: Settings,
      hasEmptyCatalog: (server: string) => Promise<boolean>,
    ) => Promise<Settings>,
  ) => Promise<Settings | undefined>;
  readDeepScanRuntimeConfigWithOrigins: (
    options: PreflightOptions & { appServerArgs: readonly string[] },
  ) => Promise<Settings>;
  prepareCliDeepScanSession: (
    options: PreflightOptions & { prompt: string },
  ) => Promise<DeepSession>;
  withPreflightClient: <T>(
    options: PreflightOptions,
    operation: (client: {
      request: (method: string, params: Settings) => Promise<Settings>;
    }) => Promise<T>,
  ) => Promise<T>;
}
