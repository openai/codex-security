import { z } from "zod";
import { dependencyScopeSchema } from "./exploitability/caller-scope.js";
import {
  DeepScanSettingsSchema,
  FailureSeveritySchema,
  ScanSettingsSchema,
  ValidationProviderSettingsSchema,
} from "./scan-settings.js";

const nonempty = z.string().min(1);

export const DEFAULT_DECISIONS_CUTOFF = 0.95;
export const DEFAULT_EVENT_BATCH_SIZE = 10;
export const DEFAULT_EVENT_MAX_WAIT_SECONDS = 600;
export const ReviewEventSettingsSchema = z.strictObject({
  batch_size: z.number().int().positive().optional().meta({
    default: DEFAULT_EVENT_BATCH_SIZE,
    description:
      "Maximum number of JSONL records per live review window (default 10).",
  }),
  max_wait_seconds: z.number().positive().max(2_147_483.647).optional().meta({
    default: DEFAULT_EVENT_MAX_WAIT_SECONDS,
    description:
      "Maximum seconds from the first pending record to flush a live window (default 600).",
  }),
  screen_with_decisions: z.boolean().optional().meta({
    default: false,
    description:
      "Screen event groups with the OpenAI Decisions API (requires OPENAI_API_KEY).",
  }),
  decisions_cutoff: z.number().min(0).max(1).optional().meta({
    default: DEFAULT_DECISIONS_CUTOFF,
    description:
      "Minimum confidence for a routine Decisions answer to skip full review (0–1, default 0.95).",
  }),
});

export const ProjectScopeSchema = z.union([
  z.strictObject({
    paths: z
      .array(nonempty)
      .min(1)
      .describe("Literal paths relative to the selected repository."),
  }),
  z.strictObject({
    diff: z.strictObject({
      base: nonempty,
      head: nonempty.optional().meta({ default: "HEAD" }),
    }),
  }),
  z.strictObject({
    working_tree: z.strictObject({
      base: nonempty.optional().meta({ default: "HEAD" }),
    }),
  }),
]);

export const dependencyAnalyzersSchema = z
  .strictObject({
    repository: z
      .strictObject({})
      .optional()
      .describe("Investigate callers and dependency copies in the checkout."),
    stacks: z
      .strictObject({
        input: nonempty
          .regex(/\S/u)
          .optional()
          .describe(
            "Capture file, directory or glob, relative to this config file.",
          ),
      })
      .optional()
      .describe("Investigate a captured stack when input is supplied."),
  })
  .refine(
    (value) => Object.keys(value).length > 0,
    "Select at least one analyzer.",
  )
  .meta({ minProperties: 1 });

export const ProjectConfigInputSchema = z.strictObject({
  $schema: nonempty
    .optional()
    .describe(
      "Editor schema URI or relative path. The CLI does not fetch or select a validator from this value.",
    ),
  auth: ScanSettingsSchema.shape.auth.describe(
    "Credential-source choice only; never a credential value.",
  ),
  review_events: ReviewEventSettingsSchema.optional(),
  scan: z
    .strictObject({
      mode: ScanSettingsSchema.shape.mode,
      max_time_minutes: ScanSettingsSchema.shape.maxTimeMinutes,
      cyber_access_program: ScanSettingsSchema.shape.cyberAccessProgram,
      owner_suggestions: ScanSettingsSchema.shape.ownerSuggestions,
      scope: ProjectScopeSchema.optional().describe(
        "One scope variant. Omit for the whole repository. Mode compatibility is checked after overrides.",
      ),
      exclude_paths: ScanSettingsSchema.shape.excludePaths.describe(
        "Literal files or directories relative to the selected repository. Exclusions take precedence over inclusions.",
      ),
      knowledge_base: ScanSettingsSchema.shape.knowledgeBasePaths.describe(
        "Context files or directories, relative to this file. An empty list selects no additional context.",
      ),
      instructions_file: ScanSettingsSchema.shape.scanPromptFile.describe(
        "Additional scan instructions, relative to this file.",
      ),
      validation_file: ScanSettingsSchema.shape.validationPromptFile.describe(
        "Custom validation instructions, relative to this file; not supported in active deep scans.",
      ),
      validation: ValidationProviderSettingsSchema.optional().describe(
        "Optional host-side follow-up validation provider. Omit to use Codex static validation.",
      ),
      deep: z
        .strictObject({
          workers: DeepScanSettingsSchema.shape.workers,
          subagents_per_worker: DeepScanSettingsSchema.shape.subagents,
          stop_after_no_new: DeepScanSettingsSchema.shape.stopAfterNoNew,
          stop_after_consecutive_errors:
            DeepScanSettingsSchema.shape.stopAfterConsecutiveErrors,
          max_discovery_runs: DeepScanSettingsSchema.shape.maxDiscoveryRuns,
          max_time_hours: DeepScanSettingsSchema.shape.maxTimeHours,
        })
        .optional()
        .describe(
          "Deep defaults; a valid block may be retained while standard mode is selected.",
        ),
    })
    .optional(),
  exploitability: z
    .strictObject({
      scope: dependencyScopeSchema,
      analyzers: dependencyAnalyzersSchema
        .optional()
        .describe(
          "Omit to enable all analyzers. An explicit map enables only the named analyzers. Stacks runs only when given input.",
        ),
      evidence_sources: z
        .array(
          z.strictObject({
            server: nonempty.describe("Server name in codex.mcp_servers."),
            instructions: z
              .string()
              .regex(/\S/u)
              .describe(
                "When to use this server and what evidence its tools can provide.",
              ),
          }),
        )
        .optional()
        .describe(
          "MCP servers the investigator can query during a reviewed dependency check.",
        ),
    })
    .optional(),
  codex: z
    .object({
      model: nonempty.optional(),
      model_reasoning_effort: nonempty.optional(),
      model_provider: nonempty.optional(),
    })
    .catchall(z.json())
    .optional()
    .describe(
      "Native Codex overrides. Common key types are checked here; existing native and wrapper restrictions still apply.",
    ),
  limits: z
    .strictObject({
      max_cost_usd_per_scan: ScanSettingsSchema.shape.maxCostUsd.describe(
        "Estimated USD limit per launched scan attempt, not a total batch budget. Omit for no limit.",
      ),
    })
    .optional(),
  policy: z
    .strictObject({
      fail_on_severity: FailureSeveritySchema.optional().describe(
        "Exit threshold; does not filter retained findings. Omit for report-only behavior.",
      ),
    })
    .optional(),
  output: z
    .strictObject({
      directory: ScanSettingsSchema.shape.outputDir.describe(
        "Artifact directory relative to this file; existing outside-worktree checks still apply.",
      ),
    })
    .optional(),
});

export type ProjectConfigInput = z.infer<typeof ProjectConfigInputSchema>;
export type ProjectScope = z.infer<typeof ProjectScopeSchema>;

export function projectConfigJsonSchema() {
  return {
    ...z.toJSONSchema(ProjectConfigInputSchema, {
      target: "draft-07",
      io: "input",
      unrepresentable: "throw",
    }),
    title: "Codex Security project configuration",
    description:
      "Input schema for explicitly selected YAML or JSON project files. Filesystem, active scan combinations, native configuration, and runtime availability are checked separately.",
    $comment:
      "Generated from ProjectConfigInputSchema. Defaults are annotations; apply defaults only after merging input layers.",
  };
}
