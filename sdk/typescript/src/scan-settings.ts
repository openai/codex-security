import { z } from "zod";
import { DEFAULT_DEEP_SCAN_SETTINGS } from "./deep-scan-defaults.js";
import { ConfigurationError } from "./errors.js";
import type { Finding, SeverityLevel } from "./models.js";
import type { AbsolutePath } from "./config-path.js";
import { SCAN_MODES, type ScanMode } from "./scan-modes.js";
import type { ScanTarget } from "./targets.js";

export const SCAN_AUTH_MODES = ["auto", "chatgpt", "api-key"] as const;
export type ScanAuthMode = (typeof SCAN_AUTH_MODES)[number];
export const DEFAULT_SCAN_AUTH = "auto";
export const DEFAULT_SCAN_MODE = "standard";
export const DEFAULT_LEAD_WORKERS = 1;
export const DEFAULT_ON_LEAD_RESOLUTION_FAILURE = "warn";
export const REPORTABLE_SEVERITIES = [
  "critical",
  "high",
  "medium",
  "low",
] as const;
export const SCAN_SEVERITIES = [
  ...REPORTABLE_SEVERITIES,
  "informational",
] as const satisfies readonly SeverityLevel[];
export const FailureSeveritySchema = z.enum(REPORTABLE_SEVERITIES);
export type FailureSeverity = z.infer<typeof FailureSeveritySchema>;

export type ReportableFinding = Finding & {
  severity: { level: FailureSeverity };
};

export function isReportableFinding(
  finding: Finding,
): finding is ReportableFinding {
  return FailureSeveritySchema.validate(finding.severity.level);
}

export { DEEP_SCAN_SETTINGS } from "./deep-scan-defaults.js";

const positiveIntegerError = "must be a positive integer";
const positiveInteger = z
  .int({ error: positiveIntegerError })
  .positive({ error: positiveIntegerError });
const nonnegativeIntegerError = "must be a non-negative integer";
const nonnegativeInteger = z
  .int({ error: nonnegativeIntegerError })
  .nonnegative({ error: nonnegativeIntegerError });
const maximumHours = 96;
const hoursError = `must be a positive number no greater than ${maximumHours}`;

export const DeepScanSettingsSchema = z.strictObject({
  workers: positiveInteger.optional().meta({
    default: DEFAULT_DEEP_SCAN_SETTINGS.workers,
    description: "Maximum concurrent deep-scan discovery workers.",
  }),
  subagents: nonnegativeInteger.optional().meta({
    default: DEFAULT_DEEP_SCAN_SETTINGS.subagents,
    description: "Subagents available to each deep-scan worker. Zero is valid.",
  }),
  stopAfterNoNew: positiveInteger.optional().meta({
    default: DEFAULT_DEEP_SCAN_SETTINGS.stopAfterNoNew,
    description:
      "Stop after this many consecutive discovery runs find no new issues.",
  }),
  stopAfterConsecutiveErrors: positiveInteger.optional().meta({
    default: DEFAULT_DEEP_SCAN_SETTINGS.stopAfterConsecutiveErrors,
    description:
      "Limit consecutive discovery errors and consecutive failed draft submissions within each Deep worker attempt.",
  }),
  maxDiscoveryRuns: positiveInteger.optional().meta({
    default: DEFAULT_DEEP_SCAN_SETTINGS.maxDiscoveryRuns,
    description: "Maximum deep-scan discovery runs.",
  }),
  maxTimeHours: z
    .number({ error: hoursError })
    .positive({ error: hoursError })
    .max(maximumHours, { error: hoursError })
    .optional()
    .meta({
      default: DEFAULT_DEEP_SCAN_SETTINGS.maxTimeHours,
      deprecated: true,
      description:
        "Deprecated Deep-only alias for maxTimeMinutes / --max-time, in hours (default: 96; maximum: 96).",
    }),
});

const discoveryChoice = z.string().min(1).optional();
export const DeepScanOptionsSchema = DeepScanSettingsSchema.extend({
  discoveryModel: discoveryChoice,
  discoveryReasoningEffort: discoveryChoice,
});
export type DeepScanOptions = z.infer<typeof DeepScanOptionsSchema>;

const inputPath = z.string().min(1);

const validationOptions = {
  wait_minutes: z.number().positive().max(240).optional(),
  console_base_url: z.string().min(1).optional(),
};

export const ValidationProviderSettingsSchema = z.strictObject({
  provider: z.string().min(1).optional(),
  continuum: z
    .strictObject({
      environment_id: z.string().min(1),
      aws_profile: z.string().min(1).optional(),
      aws_region: z.string().min(1).optional(),
      include_local_validation: z.boolean().optional(),
      ...validationOptions,
    })
    .optional(),
  tenzai: z
    .strictObject({
      target_url: z.string().min(1),
      application_id: z.string().min(1),
      ...validationOptions,
    })
    .optional(),
});

export type ValidationProviderSettings = z.infer<
  typeof ValidationProviderSettingsSchema
>;

export const ScanSettingsSchema = DeepScanOptionsSchema.extend({
  auth: z.enum(SCAN_AUTH_MODES).optional().meta({ default: DEFAULT_SCAN_AUTH }),
  cyberAccessProgram: z
    .enum(["standard", "daybreak_blue", "daybreak_red"])
    .optional()
    .describe(
      "Experimental Cyber access program for OpenAI scan turns. With bundled Codex, scans request Daybreak Blue when the selected model advertises it for the scan credentials.",
    ),
  mode: z.enum(SCAN_MODES).optional().meta({ default: DEFAULT_SCAN_MODE }),
  chaining: z.boolean().optional().meta({
    default: true,
    description:
      "By default, check whether one finding makes another exploitable. Use --no-chaining to skip this review.",
  }),
  leadSources: z
    .array(inputPath)
    .optional()
    .describe(
      "List SARIF 2.1.0 files. Include 'dependencies' to check local package versions against OSV.",
    ),
  dependencySources: z.array(inputPath).optional(),
  leadWorkers: positiveInteger.optional().meta({
    default: DEFAULT_LEAD_WORKERS,
    description:
      "Maximum concurrent lead reviewers, including the coordinator (default 1).",
  }),
  onLeadResolutionFailure: z.enum(["fail", "warn"]).optional().meta({
    default: DEFAULT_ON_LEAD_RESOLUTION_FAILURE,
    description:
      "If a matched version lacks readable local source, warn and skip it (default) or fail before Standard review. Requires --include-dependencies or dependencies in scan.inputs.",
  }),
  maxTimeMinutes: z
    .number()
    .positive()
    .optional()
    .describe(
      "Investigation minutes: advisory in Standard (default: unset); enforced Deep discovery limit (default and maximum: 5760). Scans may finish early; reporting may run longer.",
    ),
  knowledgeBasePaths: z.array(inputPath).optional(),
  excludePaths: z.array(inputPath).optional(),
  scanPrompt: z.string().optional(),
  scanPromptFile: inputPath.optional(),
  validationPrompt: z.string().optional(),
  validationPromptFile: inputPath.optional(),
  validationProvider: ValidationProviderSettingsSchema.optional(),
  postScanPrompt: z.string().optional(),
  postScanPromptFile: inputPath.optional(),
  outputDir: inputPath.optional(),
  failureSeverity: z.enum(SCAN_SEVERITIES).optional(),
  maxCostUsd: z.number().positive().optional(),
  ownerSuggestions: z
    .boolean()
    .optional()
    .describe(
      "Generate optional owner-suggestions.json after a committed scan (default: false).",
    ),
});

/** Scan settings shared by SDK calls, CLI flags, and project files. */
export interface ScanSettings extends z.infer<typeof ScanSettingsSchema> {
  target?: ScanTarget;
}

export interface ResolvedScanSettings extends ScanSettings {
  auth: ScanAuthMode;
  mode: ScanMode;
  target: ScanTarget;
  knowledgeBasePaths: AbsolutePath[];
  leadSources?: (AbsolutePath | "dependencies")[];
  dependencySources?: AbsolutePath[];
  scanPromptFile?: AbsolutePath;
  validationPromptFile?: AbsolutePath;
  postScanPromptFile?: AbsolutePath;
  outputDir?: AbsolutePath;
}

export type ScanPromptSettings = Pick<
  ScanSettings,
  | "scanPrompt"
  | "scanPromptFile"
  | "validationPrompt"
  | "validationPromptFile"
  | "postScanPrompt"
  | "postScanPromptFile"
>;

const settingKeys: (keyof ScanSettings)[] = [
  "target",
  ...ScanSettingsSchema.keyof().options,
];

/** Pick defined scan settings without copying callbacks or workflow controls. */
export function pickScanSettings(settings: ScanSettings): ScanSettings {
  const selected: ScanSettings = {};
  settingKeys.forEach(<K extends keyof ScanSettings>(key: K) => {
    const value = settings[key];
    if (value !== undefined) selected[key] = value;
  });
  return selected;
}

export function atOrAboveSeverity(threshold: SeverityLevel) {
  const rank = SCAN_SEVERITIES.indexOf(threshold);
  if (rank < 0)
    throw new ConfigurationError(
      `Unknown severity threshold: ${String(threshold)}.`,
    );
  return ({ severity }: Pick<Finding, "severity">) => {
    const current = SCAN_SEVERITIES.indexOf(severity.level);
    return current >= 0 && current <= rank;
  };
}
