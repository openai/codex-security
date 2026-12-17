import { z } from "zod";
import type { JsonObject } from "./config.js";
import { CodexSecurityError } from "./errors.js";
import { resolveScanPrompts } from "./prompt-files.js";
import { restoreProviderProfile } from "./provider-profile.js";
import { isRecord } from "./record.js";
import { resolveInputPath } from "./runtime.js";
import { resolveLeadSources } from "./scan-leads.js";
import {
  DEFAULT_SCAN_AUTH,
  DEEP_SCAN_SETTINGS,
  DeepScanSettingsSchema,
  ScanSettingsSchema,
  type ScanPromptSettings,
} from "./scan-settings.js";
import { severityRubricSchema } from "./severity-rubric.js";
import { savedTargetSchema } from "./target-schema.js";
import { DiffTarget, type ScanTarget } from "./targets.js";
import { isNonEmptyString } from "./value.js";

// Saved recipes use the historical failOnSeverity spelling, plus a nested Deep table.
const settings = ScanSettingsSchema.shape;
const savedSettings = z.object({
  mode: settings.mode.unwrap(),
  leadSources: settings.leadSources,
  failOnSeverity: settings.failureSeverity,
  maxCostUsd: settings.maxCostUsd,
  maxTimeMinutes: settings.maxTimeMinutes,
  excludePaths: settings.excludePaths,
  deepScan: DeepScanSettingsSchema.optional(),
  ownerSuggestions: settings.ownerSuggestions,
  cyberAccessProgram: settings.cyberAccessProgram,
  auth: settings.auth,
  leadWorkers: settings.leadWorkers,
  onLeadResolutionFailure: settings.onLeadResolutionFailure,
});

const invalidSettings: Readonly<Record<string, string>> = {
  mode: "an invalid mode",
  leadSources: "invalid scan inputs",
  failOnSeverity: "an invalid severity policy",
  maxCostUsd: "an invalid cost limit",
  maxTimeMinutes: "an invalid investigation time limit",
  excludePaths: "an invalid excluded paths",
  deepScan: "invalid deep scan settings",
  ownerSuggestions: "an invalid owner suggestions setting",
  cyberAccessProgram: "an invalid Cyber access program",
  auth: "an invalid authentication choice",
  leadWorkers:
    "an invalid reviewer count. Start a new scan with a positive integer for --dependency-workers or --lead-workers",
  onLeadResolutionFailure: "an invalid lead resolution failure policy",
} satisfies Record<keyof typeof savedSettings.shape, string>;

function invalidRecipe(detail: string): never {
  throw new CodexSecurityError(`The saved scan recipe ${detail}.`);
}

function replayTarget(value: unknown): ScanTarget {
  const parsed = savedTargetSchema.safeParse(value);
  if (!parsed.success) invalidRecipe("contains an invalid target or paths");
  const target = parsed.data;
  switch (target.kind) {
    case "repository":
      return "repository";
    case "paths":
      // Saved scopes contain literal repository names, not home-relative inputs.
      return target.paths.map((path) =>
        path === "~" || path.startsWith("~/") || path.startsWith("~\\")
          ? `./${path}`
          : path,
      );
    case "refs":
    case "working_tree": {
      const base = target.baseRef ?? target.base;
      if (target.headRef === "") invalidRecipe("has an invalid Git head");
      if (target.kind === "working_tree")
        return DiffTarget.workingTree({ base });
      if (!base) invalidRecipe("has an invalid Git base");
      return DiffTarget.refs({ base, head: target.headRef });
    }
  }
}

export async function prepareScanArgumentsFromRecipe(
  { recipe, userContext }: JsonObject,
  operation: "resume" | "rerun",
  directory: string,
  environment: NodeJS.ProcessEnv,
  {
    scanPromptFile,
    validationPromptFile,
    dependencySource,
  }: Pick<ScanPromptSettings, "scanPromptFile" | "validationPromptFile"> & {
    dependencySource?: string[];
  } = {},
) {
  if (recipe === undefined || !isRecord(recipe)) {
    throw new CodexSecurityError(
      "This scan does not have a saved launch recipe.",
    );
  }
  const requiresRerunPrompt =
    operation === "rerun" && recipe["requiresScanPrompt"] === true;
  if (requiresRerunPrompt && scanPromptFile === undefined) {
    throw new CodexSecurityError(
      "This scan used additional instructions. Supply --scan-prompt-file to rerun it.",
    );
  }
  if (
    recipe["validationMode"] === "custom" &&
    validationPromptFile === undefined
  ) {
    throw new CodexSecurityError(
      "This scan used custom validation. Supply --validation-prompt-file to rerun it.",
    );
  }
  const repository = recipe["repository"];
  if (!isNonEmptyString(repository)) {
    invalidRecipe("does not contain a repository");
  }
  const target = replayTarget(recipe["target"]);
  const knowledgeBasePaths = recipe["knowledgeBasePaths"] ?? [];
  if (
    !Array.isArray(knowledgeBasePaths) ||
    !knowledgeBasePaths.every(isNonEmptyString)
  ) {
    invalidRecipe("contains invalid knowledge base paths");
  }
  const parsed = savedSettings.safeParse(recipe);
  if (!parsed.success) {
    const key = parsed.error.issues[0]?.path[0];
    invalidRecipe(
      `contains ${invalidSettings[String(key)] ?? "invalid settings"}`,
    );
  }
  const {
    mode,
    leadSources,
    failOnSeverity: failureSeverity,
    maxCostUsd,
    maxTimeMinutes,
    excludePaths,
    ownerSuggestions,
    cyberAccessProgram,
    auth,
    deepScan,
    leadWorkers,
    onLeadResolutionFailure,
  } = parsed.data;
  if (
    recipe["dependencySourcesSha256"] !== undefined &&
    !dependencySource?.length
  )
    throw new CodexSecurityError(
      `Supply --dependency-source again to ${operation} this scan with external dependencies.`,
    );
  const config = recipe["config"];
  if (config === undefined || !isRecord(config)) {
    invalidRecipe("contains invalid configuration");
  }
  if (
    recipe["deepScanResolved"] === true &&
    DEEP_SCAN_SETTINGS.some(([name]) => deepScan?.[name] === undefined)
  ) {
    invalidRecipe("is missing resolved deep scan settings");
  }
  if (
    mode !== "deep" &&
    deepScan !== undefined &&
    Object.keys(deepScan).length > 0
  ) {
    invalidRecipe("contains deep scan settings for a standard scan");
  }
  const safetyIdentifier = recipe["safetyIdentifier"];
  const postScanPrompt = recipe["postScanPrompt"];
  const severityRubric =
    operation === "rerun"
      ? severityRubricSchema.optional().parse(recipe["severityRubric"])
      : undefined;
  if (
    (safetyIdentifier !== undefined && typeof safetyIdentifier !== "string") ||
    (postScanPrompt !== undefined && typeof postScanPrompt !== "string")
  ) {
    invalidRecipe("contains invalid launch settings");
  }
  const scanPrompt =
    operation === "resume" && typeof userContext === "string"
      ? userContext
      : undefined;
  const prompts = await resolveScanPrompts(
    { scanPrompt, scanPromptFile, validationPromptFile },
    repository,
    directory,
  );
  if (requiresRerunPrompt && !prompts.scanPrompt?.trim()) {
    throw new CodexSecurityError(
      "This scan used additional instructions. The --scan-prompt-file must not be empty.",
    );
  }
  const replayConfig = await restoreProviderProfile(
    config,
    recipe["providerProfile"],
    environment,
  );
  return {
    repository,
    auth: auth ?? DEFAULT_SCAN_AUTH,
    cyberAccessProgram,
    ownerSuggestions,
    excludePaths,
    ...(severityRubric === undefined ? {} : { severityRubric }),
    target,
    leadSources: leadSources && resolveLeadSources(leadSources, directory),
    dependencySources: dependencySource?.map((path) =>
      resolveInputPath(path, directory),
    ),
    leadWorkers,
    onLeadResolutionFailure,
    knowledgeBasePaths: knowledgeBasePaths.map((path) =>
      resolveInputPath(path, directory),
    ),
    ...prompts,
    safetyIdentifier,
    postScanPrompt,
    mode,
    ...deepScan,
    archiveExisting: false,
    codexOverrides: Object.hasOwn(replayConfig, "approval_policy")
      ? replayConfig
      : { ...replayConfig, approval_policy: "never" },
    failureSeverity,
    maxCostUsd,
    maxTimeMinutes,
    dryRun: false,
    ...(recipe["mock"] === true ? { mock: true } : {}),
    ...(operation === "rerun"
      ? { rerunInputIdentity: recipe["scanInputs"] ?? null }
      : { scanInputs: recipe["scanInputs"] }),
    // Resumes use the installed engine with the saved checkpoints.
    expectedPluginVersion:
      operation === "rerun" && typeof recipe["pluginVersion"] === "string"
        ? recipe["pluginVersion"]
        : undefined,
  };
}
