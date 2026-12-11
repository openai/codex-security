import type { ScanAuthentication, ScanOptions } from "./api.js";
import type { JsonObject } from "./config.js";
import { publicModelLabel, type ScanPricingContext } from "./cost-model.js";
import type { ResolvedDeepScanConfig } from "./deep-config.js";
import type { ConfigurationSources, ProvenanceKey } from "./project-config.js";
import { asRecord } from "./record.js";
import { effortLabel, providerFamily } from "./runtime-labels.js";
import {
  SCAN_AUTH_MODES,
  SCAN_SEVERITIES,
  ScanSettingsSchema,
} from "./scan-settings.js";
import { DiffTarget } from "./targets.js";

// Keep public telemetry types independent of the native client's declarations.
export interface ScanProgramSelection {
  source: "discovery" | "fallback" | "disabled" | "rejected";
  advertisedCyberAccessPrograms?: readonly NonNullable<
    ScanOptions["cyberAccessProgram"]
  >[];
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

function member<T extends string>(values: readonly T[], value: unknown) {
  return values.find((item) => item === value);
}

function number(value: unknown) {
  return typeof value === "number" && Number.isFinite(value)
    ? value
    : undefined;
}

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
      tier === undefined
        ? undefined
        : (member(
            ["auto", "default", "standard", "fast", "priority", "flex"],
            tier,
          ) ?? "custom"),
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
  options: Omit<ScanOptions, "validationProvider">,
  overrides: JsonObject = {},
  runtime?: {
    config: JsonObject;
    authentication: ScanAuthentication;
    pricingContext?: ScanPricingContext;
    deep?: ResolvedDeepScanConfig;
    cyberAccessProgram?: ScanOptions["cyberAccessProgram"];
    selection?: ScanProgramSelection;
    savedProgram?: boolean;
  },
) {
  const launch = options[scanLaunch];
  const programs = ScanSettingsSchema.shape.cyberAccessProgram.unwrap().options;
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
  const hours = number(deep.maxTimeHours);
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
      cyberAccessProgram: member(programs, options.cyberAccessProgram),
    }),
    runtime:
      runtime &&
      Object.freeze({
        ...nativeSettings(
          runtime.config,
          runtime.authentication.method !== "host",
        ),
        cyberAccessProgram: member(programs, runtime.cyberAccessProgram),
        pricingRoute:
          runtime.authentication.method === "host"
            ? "unknown"
            : runtime.pricingContext?.provider === "gcp" &&
                runtime.pricingContext.managedEndpoint === false
              ? "unknown"
              : runtime.pricingContext?.provider,
        advertisedCyberAccessPrograms:
          advertised && Object.freeze([...advertised]),
        programSource:
          runtime.selection?.source ??
          (runtime.savedProgram
            ? "saved"
            : options.cyberAccessProgram !== undefined
              ? "explicit"
              : runtime.cyberAccessProgram !== undefined
                ? "discovery"
                : "native_default"),
        authMethod: runtime.authentication.method,
        storedCredentialType:
          runtime.authentication.method === "stored_credentials"
            ? runtime.authentication.credentialType
            : undefined,
      }),
    limits: Object.freeze({
      maxCostUsd: number(options.maxCostUsd),
      costLimitBasis: member(["baseline", "upper"], options.costLimitBasis),
      maxTokens: number(options.maxTokens),
      maxTimeMinutes:
        number(options.maxTimeMinutes) ??
        (hours === undefined ? undefined : number(hours * 60)),
      workers: number(deep.workers),
      subagents: number(deep.subagents),
      maxDiscoveryRuns: number(deep.maxDiscoveryRuns),
      stopAfterNoNew: number(deep.stopAfterNoNew),
      stopAfterConsecutiveErrors: number(deep.stopAfterConsecutiveErrors),
    }),
    features: Object.freeze({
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
      patchSeverity: member(SCAN_SEVERITIES, launch?.patchSeverity),
      validate: launch?.validate === true,
      createPr: launch?.createPr === true,
      headless: launch?.headless === true,
    }),
  });
}
