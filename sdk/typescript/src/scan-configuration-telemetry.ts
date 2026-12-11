import type { ScanAuthentication, ScanOptions } from "./api.js";
import type { JsonObject } from "./config.js";
import {
  pricingRoute,
  publicModelLabel,
  type ScanPricingContext,
} from "./cost-model.js";
import type { ResolvedDeepScanConfig } from "./deep-config.js";
import type { ConfigurationSources, ProvenanceKey } from "./project-config.js";
import { asRecord } from "./record.js";
import {
  effortLabel,
  member,
  providerFamily,
  serviceTiers,
} from "./runtime-labels.js";
import {
  COST_LIMIT_BASES,
  CYBER_ACCESS_PROGRAMS,
  SCAN_AUTH_MODES,
  SCAN_SEVERITIES,
  type DeepScanOptions,
} from "./scan-settings.js";
import { DiffTarget } from "./targets.js";

export const programSources = [
  "discovery",
  "fallback",
  "disabled",
  "rejected",
  "explicit",
  "saved",
  "native_default",
] as const;

export interface ScanProgramSelection {
  source: (typeof programSources)[number];
  advertisedCyberAccessPrograms?: readonly (typeof CYBER_ACCESS_PROGRAMS)[number][];
}

// Keep CLI context out of saved recipes, JSON and workflow request digests.
export const scanLaunch = Symbol("scan launch");
export const origins = [
  "run",
  "scan",
  "scans resume",
  "scans rerun",
  "scan-components",
  "bulk-scan",
  "hosted",
] as const;
export interface ScanLaunch {
  origin: (typeof origins)[number];
  sources?: ConfigurationSources;
  auth?: ScanOptions["auth"];
  patch?: boolean;
  patchSeverity?: ScanOptions["failureSeverity"];
  validate?: boolean;
  createPr?: boolean;
  headless?: boolean;
  outputFormat?: string;
  fullOutput?: boolean;
}

// Dynamic provenance keys can contain profile names and provider aliases.
export const sourceKeys = {
  mode: "scan.mode",
  target: "scan.scope",
  auth: "auth",
  model: "codex.model",
  providerFamily: "codex.model_provider",
  reasoningEffort: "codex.model_reasoning_effort",
  daybreak: "codex.daybreak",
  cyberAccessProgram: "scan.cyber_access_program",
  failureSeverity: "policy.fail_on_severity",
  maxCostUsd: "limits.max_cost_usd_per_scan",
  maxTokens: "limits.max_tokens_per_scan",
  costLimitBasis: "limits.cost_limit_basis",
  maxTimeMinutes: "scan.max_time_minutes",
  workers: "scan.deep.workers",
  subagents: "scan.deep.subagents_per_worker",
  maxDiscoveryRuns: "scan.deep.max_discovery_runs",
} as const satisfies Record<string, ProvenanceKey>;

type LaunchOptions = Omit<ScanOptions, "validationProvider">;

// Keep the same numeric fields on receipts (absent if unknown) and cohorts (null).
export function numericLimits<T extends null | undefined>(
  options: Pick<ScanOptions, "maxTokens" | "maxCostUsd" | "maxTimeMinutes">,
  deep: DeepScanOptions,
  missing: T,
) {
  const amount = (value?: number) =>
    value !== undefined && Number.isFinite(value) ? value : missing;
  const hours = amount(deep.maxTimeHours);
  return {
    maxTokens: amount(options.maxTokens),
    maxCostUsd: amount(options.maxCostUsd),
    maxTimeMinutes:
      amount(options.maxTimeMinutes) ??
      (hours == null ? missing : amount(hours * 60)),
    workers: amount(deep.workers),
    subagents: amount(deep.subagents),
    maxDiscoveryRuns: amount(deep.maxDiscoveryRuns),
    stopAfterNoNew: amount(deep.stopAfterNoNew),
    stopAfterConsecutiveErrors: amount(deep.stopAfterConsecutiveErrors),
  };
}

function featureFlags(options: LaunchOptions, overrides: JsonObject) {
  const launch = options[scanLaunch];
  return {
    profile: overrides["profile"] !== undefined,
    workflow: options.workflowId !== undefined,
    knowledgeBase: Boolean(options.knowledgeBasePaths?.length),
    scanPrompt: Boolean(options.scanPromptFile || options.scanPrompt),
    validationPrompt: Boolean(
      options.validationPromptFile || options.validationPrompt,
    ),
    postScanPrompt: Boolean(
      options.postScanPromptFile || options.postScanPrompt,
    ),
    rubric: Boolean(options.rubricPath || options.severityRubric),
    ownerSuggestions: options.ownerSuggestions === true,
    patch: launch?.patch === true,
    validate: launch?.validate === true,
    createPr: launch?.createPr === true,
    headless: launch?.headless === true,
  };
}

export const featureKeys = Object.keys(
  featureFlags({}, {}),
) as (keyof ReturnType<typeof featureFlags>)[];

function nativeSettings(config: JsonObject, resolved: boolean) {
  const model = config["model"];
  const effort = config["model_reasoning_effort"];
  const provider = config["model_provider"];
  const daybreak = config["daybreak"];
  const tier = config["service_tier"];
  const cyberFeature = asRecord(config["features"])?.[
    "api_key_cyber_access_programs"
  ];
  return {
    model: typeof model === "string" ? publicModelLabel(model) : undefined,
    providerFamily:
      provider !== undefined || resolved ? providerFamily(provider) : undefined,
    reasoningEffort: effortLabel(effort),
    serviceTier:
      tier === undefined ? undefined : (member(serviceTiers, tier) ?? "custom"),
    apiKeyCyberAccessEnabled:
      typeof cyberFeature === "boolean" ? cyberFeature : undefined,
    daybreak: typeof daybreak === "boolean" ? daybreak : undefined,
  };
}

/** Content-free launch settings. Runtime describes wrapper selection, never provider treatment. */
export type ScanConfigurationTelemetry = ReturnType<
  typeof scanConfigurationTelemetry
>;

export function scanConfigurationTelemetry(
  options: LaunchOptions,
  overrides: JsonObject = {},
  runtime?: {
    config: JsonObject;
    authentication: ScanAuthentication;
    pricingContext?: ScanPricingContext;
    deep?: ResolvedDeepScanConfig;
    cyberAccessProgram?: ScanOptions["cyberAccessProgram"];
    selection?: ScanProgramSelection;
  },
) {
  const launch = options[scanLaunch];
  const advertised = runtime?.selection?.advertisedCyberAccessPrograms;
  const provenance = launch?.sources;
  const sources =
    provenance &&
    Object.freeze(
      Object.fromEntries(
        Object.entries(sourceKeys).map(([name, key]) => [
          name,
          member(["cli", "project", "legacy", "default"], provenance[key]),
        ]),
      ),
    );
  const target = options.target;
  const deep = runtime?.deep?.settings ?? options;
  const metadata = asRecord(
    (runtime?.config ?? overrides)["responses_api_metadata"],
  );
  return Object.freeze({
    origin: member(origins, launch?.origin) ?? "run",
    integration:
      metadata?.["codex_security_integration"] === "github_action"
        ? ("github_action" as const)
        : undefined,
    sources,
    outputFormat: member(
      ["default", "json", "jsonl", "yaml", "toon"],
      launch?.outputFormat,
    ),
    fullOutput: launch?.fullOutput === true,
    target:
      target instanceof DiffTarget
        ? member(["refs", "working_tree"], target.kind)
        : Array.isArray(target) && target.length
          ? "paths"
          : "repository",
    pathCount: Array.isArray(target) ? target.length : undefined,
    excludedPathCount: Array.isArray(options.excludePaths)
      ? options.excludePaths.length
      : 0,
    failureSeverity: member(SCAN_SEVERITIES, options.failureSeverity),
    requested: Object.freeze({
      ...nativeSettings(overrides, false),
      auth: member(SCAN_AUTH_MODES, launch?.auth ?? options.auth ?? "auto"),
      cyberAccessProgram: member(
        CYBER_ACCESS_PROGRAMS,
        options.cyberAccessProgram,
      ),
    }),
    runtime:
      runtime &&
      Object.freeze({
        ...nativeSettings(
          runtime.config,
          runtime.authentication.method !== "host",
        ),
        cyberAccessProgram: member(
          CYBER_ACCESS_PROGRAMS,
          runtime.cyberAccessProgram,
        ),
        pricingRoute:
          runtime.authentication.method === "host"
            ? "unknown"
            : pricingRoute(runtime.pricingContext),
        advertisedCyberAccessPrograms:
          advertised && Object.freeze([...advertised]),
        programSource:
          runtime.selection?.source ??
          (options.cyberAccessProgram ? "explicit" : "native_default"),
        authMethod: runtime.authentication.method,
        storedCredentialType:
          runtime.authentication.method === "stored_credentials"
            ? runtime.authentication.credentialType
            : undefined,
      }),
    limits: Object.freeze({
      ...numericLimits(options, deep, undefined),
      costLimitBasis: member(COST_LIMIT_BASES, options.costLimitBasis),
    }),
    features: Object.freeze({
      ...featureFlags(options, overrides),
      patchSeverity: member(SCAN_SEVERITIES, launch?.patchSeverity),
    }),
  });
}
