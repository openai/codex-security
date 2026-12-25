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

function invalidRecipe(detail: string): never {
  throw new CodexSecurityError(`The saved scan recipe ${detail}.`);
}

// Only replay settings explicitly saved for this purpose. In particular a
// recipe cannot grant access to prompt files or external dependency sources.
function field<T>(schema: z.ZodType<T>, error: string) {
  return schema.catch(() => invalidRecipe(`contains ${error}`));
}
const settings = ScanSettingsSchema.shape;
const savedSettings = z.object({
  mode: field(settings.mode.unwrap(), "an invalid mode"),
  chaining: field(settings.chaining, "an invalid chaining setting"),
  leadSources: field(settings.leadSources, "invalid scan inputs"),
  failOnSeverity: field(settings.failureSeverity, "an invalid severity policy"),
  maxCostUsd: field(settings.maxCostUsd, "an invalid cost limit"),
  maxTimeMinutes: field(
    settings.maxTimeMinutes,
    "an invalid investigation time limit",
  ),
  excludePaths: field(settings.excludePaths, "an invalid excluded paths"),
  knowledgeBasePaths: field(
    settings.knowledgeBasePaths.nullable(),
    "invalid knowledge base paths",
  ),
  deepScan: field(
    DeepScanSettingsSchema.optional(),
    "invalid deep scan settings",
  ),
  ownerSuggestions: field(
    settings.ownerSuggestions,
    "an invalid owner suggestions setting",
  ),
  requireDaybreak: field(
    z.boolean().optional(),
    "an invalid Daybreak requirement",
  ),
  cyberAccessProgram: field(
    settings.cyberAccessProgram,
    "an invalid Cyber access program",
  ),
  auth: field(
    settings.auth.default(DEFAULT_SCAN_AUTH),
    "an invalid authentication choice",
  ),
  leadWorkers: field(
    settings.leadWorkers,
    "an invalid reviewer count. Start a new scan with a positive integer for --dependency-workers or --lead-workers",
  ),
  onLeadResolutionFailure: field(
    settings.onLeadResolutionFailure,
    "an invalid lead resolution failure policy",
  ),
  safetyIdentifier: field(z.string().optional(), "invalid launch settings"),
  postScanPrompt: field(settings.postScanPrompt, "invalid launch settings"),
});

function replayTarget(value: unknown): ScanTarget {
  if (!isRecord(value)) invalidRecipe("contains no target");
  const parsed = savedTargetSchema.safeParse(value);
  if (!parsed.success) {
    const key = parsed.error.issues[0]?.path[0];
    if (key === "baseRef" || key === "base")
      invalidRecipe("has an invalid Git base");
    if (key === "headRef") invalidRecipe("has an invalid Git head");
    if (
      key === "paths" &&
      (!Array.isArray(value["paths"]) ||
        !value["paths"].every(isNonEmptyString))
    )
      invalidRecipe("contains invalid paths");
    invalidRecipe("contains an invalid target");
  }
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
  if (!isRecord(recipe))
    throw new CodexSecurityError(
      "This scan does not have a saved launch recipe.",
    );
  const rerun = operation === "rerun";
  const requiresPrompt = rerun && recipe["requiresScanPrompt"] === true;
  if (requiresPrompt && scanPromptFile === undefined)
    throw new CodexSecurityError(
      "This scan used additional instructions. Supply --scan-prompt-file to rerun it.",
    );
  if (
    recipe["validationMode"] === "custom" &&
    validationPromptFile === undefined
  )
    throw new CodexSecurityError(
      "This scan used custom validation. Supply --validation-prompt-file to rerun it.",
    );
  const { repository, config, pluginVersion } = recipe;
  if (!isNonEmptyString(repository))
    invalidRecipe("does not contain a repository");
  const target = replayTarget(recipe["target"]);
  const {
    leadSources,
    failOnSeverity: failureSeverity,
    deepScan,
    knowledgeBasePaths,
    ...options
  } = savedSettings.parse(recipe);
  if (
    recipe["dependencySourcesSha256"] !== undefined &&
    !dependencySource?.length
  )
    throw new CodexSecurityError(
      `Supply --dependency-source again to ${operation} this scan with external dependencies.`,
    );
  if (!isRecord(config)) invalidRecipe("contains invalid configuration");
  if (
    recipe["deepScanResolved"] === true &&
    DEEP_SCAN_SETTINGS.some(([name]) => deepScan?.[name] === undefined)
  )
    invalidRecipe("is missing resolved deep scan settings");
  if (options.mode !== "deep" && deepScan && Object.keys(deepScan).length)
    invalidRecipe("contains deep scan settings for a standard scan");
  const scanPrompt =
    !rerun && typeof userContext === "string" ? userContext : undefined;
  const prompts = await resolveScanPrompts(
    { ...options, scanPrompt, scanPromptFile, validationPromptFile },
    repository,
    directory,
  );
  if (requiresPrompt && !prompts.scanPrompt?.trim())
    throw new CodexSecurityError(
      "This scan used additional instructions. The --scan-prompt-file must not be empty.",
    );
  const overrides = await restoreProviderProfile(
    config,
    recipe["providerProfile"],
    environment,
  );
  const inputPath = (path: string) => resolveInputPath(path, directory);
  return {
    ...options,
    ...prompts,
    ...deepScan,
    repository,
    target,
    failureSeverity,
    leadSources: leadSources && resolveLeadSources(leadSources, directory),
    dependencySources: dependencySource?.map(inputPath),
    knowledgeBasePaths: (knowledgeBasePaths ?? []).map(inputPath),
    archiveExisting: false,
    codexOverrides: { approval_policy: "never", ...overrides },
    dryRun: false,
    ...(recipe["mock"] === true && { mock: true }),
    scanInputs: recipe["scanInputs"],
    ...(rerun &&
      recipe["severityRubric"] !== undefined && {
        severityRubric: severityRubricSchema.parse(recipe["severityRubric"]),
      }),
    // Resumes use the installed engine with the saved checkpoints.
    expectedPluginVersion:
      rerun && typeof pluginVersion === "string" ? pluginVersion : undefined,
  };
}
