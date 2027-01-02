import { z } from "zod";
import { dependencyScopeSchema } from "./validation/caller-scope.js";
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

const ProjectScopeSchema = z.union([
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
            "Stack capture file, directory, or glob relative to the project file.",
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

const validationSettingsSchema = z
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
  .optional();

const projectConfig = z.strictObject({
  $schema: nonempty
    .optional()
    .describe(
      "Schema URI or path for your editor. The CLI does not fetch it or use it to choose a validator.",
    ),
  auth: ScanSettingsSchema.shape.auth.describe(
    "Choose where to read credentials. Do not put a credential value here.",
  ),
  review_events: ReviewEventSettingsSchema.optional(),
  scan: z
    .strictObject({
      mode: ScanSettingsSchema.shape.mode,
      inputs: ScanSettingsSchema.shape.leadSources,
      lead_workers: ScanSettingsSchema.shape.leadWorkers,
      on_lead_resolution_failure:
        ScanSettingsSchema.shape.onLeadResolutionFailure,
      max_time_minutes: ScanSettingsSchema.shape.maxTimeMinutes,
      cyber_access_program: ScanSettingsSchema.shape.cyberAccessProgram,
      owner_suggestions: ScanSettingsSchema.shape.ownerSuggestions,
      scope: ProjectScopeSchema.optional().describe(
        "Choose paths, a committed diff, or working-tree changes. Omit to scan the whole repository. The selected mode must support the scope after overrides.",
      ),
      exclude_paths: ScanSettingsSchema.shape.excludePaths.describe(
        "Literal files or directories relative to the selected repository. Exclusions take precedence over inclusions.",
      ),
      knowledge_base: ScanSettingsSchema.shape.knowledgeBasePaths.describe(
        "Context files or directories relative to the project file. An empty list adds no context.",
      ),
      instructions_file: ScanSettingsSchema.shape.scanPromptFile.describe(
        "File containing additional scan instructions, relative to the project file.",
      ),
      validation_file: ScanSettingsSchema.shape.validationPromptFile.describe(
        "File containing custom validation instructions, relative to the project file. Not supported in Deep mode.",
      ),
      validation: ValidationProviderSettingsSchema.optional().describe(
        "Host-side validation settings. Configure one or both providers. Omit provider to require an explicit choice for external validation.",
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
          "Settings for Deep mode. You can keep this block in the file when using standard mode.",
        ),
    })
    .optional(),
  validation: validationSettingsSchema.describe(
    "Scope, analyzers and evidence sources for cs validate.",
  ),
  exploitability: validationSettingsSchema.meta({
    deprecated: true,
    description:
      "Deprecated alias for validation. Specify only one of the two keys.",
  }),
  codex: z
    .object({
      model: nonempty.optional(),
      model_reasoning_effort: nonempty.optional(),
      model_provider: nonempty.optional(),
    })
    .catchall(z.json())
    .optional()
    .describe(
      "Codex configuration overrides. Common keys are type-checked here; Codex and scan restrictions also apply.",
    ),
  limits: z
    .strictObject({
      max_cost_usd_per_scan: ScanSettingsSchema.shape.maxCostUsd.describe(
        "Estimated cost limit in USD for each scan attempt. This is not a total batch budget. Omit for no limit.",
      ),
    })
    .optional(),
  policy: z
    .strictObject({
      fail_on_severity: FailureSeveritySchema.optional().describe(
        "Fail when a reported finding reaches this severity. All findings are retained. Omit to report without failing on findings.",
      ),
    })
    .optional(),
  output: z
    .strictObject({
      directory: ScanSettingsSchema.shape.outputDir.describe(
        "Artifact directory relative to the project file. It must be outside the scan target and enclosing Git worktrees.",
      ),
    })
    .optional(),
});

export const validationConfigConflict =
  "Combine validation and exploitability settings under validation.";

export const ProjectConfigInputSchema = projectConfig
  .refine(
    (input) =>
      input.validation === undefined || input.exploitability === undefined,
    validationConfigConflict,
  )
  .meta({
    not: {
      properties: { validation: true, exploitability: true },
      required: ["validation", "exploitability"],
    },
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
      "Schema for YAML or JSON project files selected by the user. Paths, scan settings, Codex configuration, and runtime availability are checked separately.",
    $comment:
      "Generated from ProjectConfigInputSchema. Defaults are annotations; apply defaults only after merging input layers.",
  };
}
