import { preloadIntegrationClients } from "./integration-clients.js";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { errorMessage } from "./errors.js";
import { bundledPluginRoot, pluginMetadata } from "./runtime.js";
import { normalizeRepository, repositoryRevision } from "./targets.js";
import {
  parseFindingPatch,
  parseFindingVerifications,
  remediationPrompt,
  standaloneRemediationText,
  VerificationModeSchema,
  type FindingPatch,
  type FindingVerification,
} from "./remediation.js";
import {
  hostedExecutionSchema,
  ScanExecutionResultSchema,
  type HostedExecutionOptions,
  type ScanExecutionResult,
} from "./scan-executor.js";
import type {
  MultiPassPatchResult,
  RoundRecord,
} from "./multi-pass/contracts.js";
import type { PatchRole } from "./multi-pass/turn.js";
import { VERSION } from "./version.js";
import { notify } from "./value.js";

export const HostedRemediationInputSchema = hostedExecutionSchema
  .extend({
    version: z.literal(1),
    operation: z.enum(["patch", "verify"]),
    mode: z.enum(["standard", "multi-pass"]).optional(),
    candidates: z.int().positive().optional(),
    allowNoPatch: z.boolean().optional(),
    maxRounds: z.int().positive().optional(),
    finding: z.strictObject({
      id: z.string().min(1),
      context: z.string().trim().min(1),
    }),
    instructions: z.string().optional(),
    validationInstructions: z.string().optional(),
    verificationMode: VerificationModeSchema.optional(),
  })
  .refine(
    (input) => input.operation === "patch" || input.mode === undefined,
    "Patch mode requires operation patch.",
  )
  .refine(
    (input) =>
      input.mode === "multi-pass" ||
      (input.candidates === undefined &&
        input.allowNoPatch === undefined &&
        input.maxRounds === undefined),
    "candidates, allowNoPatch and maxRounds require multi-pass mode.",
  )
  .refine(
    (input) => !input.allowNoPatch || input.candidates !== undefined,
    "allowNoPatch requires candidates.",
  )
  .refine(
    (input) =>
      input.mode !== "multi-pass" || input.verificationMode === undefined,
    "verificationMode is only available for standard remediation.",
  );

export type HostedRemediationInput = z.infer<
  typeof HostedRemediationInputSchema
>;

type RemediationTarget = Pick<
  HostedRemediationInput,
  "version" | "repository" | "revision" | "identity"
> & {
  findingId: string;
};

/** The host mounts only this role's workspace and starts in directory. */
type RoleWorkspace = {
  workspace: string;
  directory: string;
  outputSchema: PatchRole["outputSchema"];
};

export type RemediationExecutionRequest = RemediationTarget & {
  requestId: string;
  prompt: string;
  model: string;
  reasoningEffort: string;
  runtime: { pluginRoot: string; pluginVersion: string };
} & (
    | { operation: "verify"; sandbox: "read-only"; multiPass?: never }
    | {
        operation: "patch";
        sandbox: "workspace-write";
        multiPass?: RoleWorkspace & { role: "solver" };
      }
    | {
        operation: "patch";
        sandbox: "read-only";
        multiPass: RoleWorkspace & {
          role: Exclude<PatchRole["role"], "solver">;
        };
      }
  );

export type RemediationExecutionResult = ScanExecutionResult;
export type RemediationExecutionEvent = Readonly<Record<string, unknown>>;

export type RemediationOptions<Receipt = RemediationExecutionResult> =
  HostedExecutionOptions<
    RemediationExecutionRequest,
    RemediationExecutionEvent,
    Receipt
  >;
type RemediationExecutorContract = RemediationOptions["executor"];
export interface RemediationExecutor extends RemediationExecutorContract {}
export interface HostedRemediationOptions extends RemediationOptions {
  executor: RemediationExecutor;
}

type RoleExecution = RemediationExecutionResult & { role: PatchRole["role"] };
type HostedPatchOutcome = MultiPassPatchResult & {
  reason?: string;
  evidence: (Omit<RoundRecord, "candidate" | "attempts"> & {
    attempts?: (Omit<
      NonNullable<RoundRecord["attempts"]>[number],
      "candidate"
    > & {
      patch_id?: string;
    })[];
  })[];
};

export type HostedRemediationBase = RemediationTarget & {
  provenance: { cliVersion: string; pluginVersion: string; buildId: string };
};

export type HostedRemediationResult = HostedRemediationBase &
  (
    | ({
        status: "completed";
        execution: Extract<RemediationExecutionResult, { status: "completed" }>;
        error?: never;
        executions?: never;
        multiPass?: never;
      } & (
        | { operation: "patch"; patch: FindingPatch; verification?: never }
        | {
            operation: "verify";
            verification: FindingVerification;
            patch?: never;
          }
      ))
    | {
        operation: "patch";
        status: "completed";
        multiPass: HostedPatchOutcome;
        executions: RoleExecution[];
        execution?: never;
        patch?: never;
        verification?: never;
        error?: never;
      }
    | {
        operation: HostedRemediationInput["operation"];
        executions?: RoleExecution[];
        multiPass?: never;
        status: Exclude<RemediationExecutionResult["status"], "completed">;
        // A valid execution can still fail during finalization.
        execution?: RemediationExecutionResult;
        /** Only present when the host reply could not be parsed as a receipt. */
        rawExecution?: unknown;
        patch?: never;
        verification?: never;
        error?: {
          code: "EXECUTION_FAILED" | "INVALID_RESULT";
          message: string;
          reason?: "revision_changed";
        };
      }
  );

export class HostedRemediationPreparationError extends Error {
  readonly reason = "revision_mismatch";
  constructor() {
    super("Checkout does not match the frozen revision.");
    this.name = "HostedRemediationPreparationError";
  }
}

/**
 * Run one patch or verification through the supplied host executor.
 * The host prepares the candidate checkout, enforces the requested sandbox,
 * and owns patch artifacts, durable attempts, usage, and reconciliation.
 */
export function runHostedRemediation(
  value: HostedRemediationInput,
  options: HostedRemediationOptions,
): Promise<HostedRemediationResult> {
  return runHostedRemediationInternal(value, options);
}

/** @internal The JSON-RPC transport supplies an unparsed execution reply. */
export async function runHostedRemediationInternal(
  value: unknown,
  options: RemediationOptions<unknown>,
): Promise<HostedRemediationResult> {
  const input = HostedRemediationInputSchema.parse(value);
  const signal = options.signal ?? new AbortController().signal;
  signal.throwIfAborted();
  const repository = await normalizeRepository(input.repository, signal);
  if ((await repositoryRevision(repository, signal)) !== input.revision)
    throw new HostedRemediationPreparationError();
  const pluginRoot = await bundledPluginRoot();
  const { version: pluginVersion } = await pluginMetadata(pluginRoot);
  const target = {
    version: input.version,
    repository,
    revision: input.revision,
    identity: input.identity,
    findingId: input.finding.id,
  };
  const base = {
    ...target,
    operation: input.operation,
    provenance: {
      cliVersion: VERSION,
      pluginVersion,
      buildId: input.identity.buildId,
    },
  };
  const onEvent = (event: RemediationExecutionEvent) =>
    queueMicrotask(() => notify(() => options.onEvent?.(event)));
  if (input.mode === "multi-pass") {
    await preloadIntegrationClients();
    const { runHostedMultiPass } = await import("./multi-pass/hosted.js");
    return runHostedMultiPass(
      input,
      { ...base, operation: "patch" },
      { pluginRoot, pluginVersion },
      { executor: options.executor, signal, onEvent },
    );
  }
  let prompt = await remediationPrompt({
    operation: input.operation,
    pluginRoot,
    contents: [
      {
        occurrenceId: input.finding.id,
        context: standaloneRemediationText(input.finding.context),
      },
    ],
    structuredPatch: true,
    verificationIds: [input.finding.id],
    instructions: input.instructions,
    validationInstructions: input.validationInstructions,
    verificationMode: input.verificationMode,
  });
  if (input.operation === "patch") {
    prompt = [
      "Work in the supplied checkout and leave all patch edits uncommitted for the host to capture, even if repository or validation instructions ask you to commit or use a separate worktree.",
      'Before editing, check each planned patch path from the repository root. Only an exact blob match in `git --literal-pathspecs ls-tree -z HEAD -- "$file"` counts as tracked. For new paths run `git check-ignore --no-index -- "./$file"` (0 ignored, 1 unignored, otherwise resolve the error).',
      'Do not create or force-add new ignored files as part of the patch. If no eligible path works, undo only your own edits where safe, return blocked with "files": [], and explain the blocker and any remaining edits in "reason".',
      `Keep HEAD at the pinned revision ${input.revision}. After validation, confirm git rev-parse HEAD and check each reported path against git status --short --untracked-files=all. Repeat git check-ignore --no-index for new patch files, even if staged.`,
      prompt,
    ].join("\n");
  }
  const request: RemediationExecutionRequest = {
    ...target,
    requestId: randomUUID(),
    prompt,
    model: input.model,
    reasoningEffort: input.reasoningEffort,
    ...(input.operation === "verify"
      ? { operation: "verify", sandbox: "read-only" }
      : { operation: "patch", sandbox: "workspace-write" }),
    runtime: { pluginRoot, pluginVersion },
  };
  let execution: RemediationExecutionResult | undefined;
  try {
    if (request.sandbox === "workspace-write")
      await preloadIntegrationClients();
    signal.throwIfAborted();
    const rawExecution = await options.executor.run(structuredClone(request), {
      signal,
      onEvent,
    });
    const parsed = ScanExecutionResultSchema.safeParse(rawExecution);
    if (!parsed.success) {
      return {
        ...base,
        status: "failed",
        rawExecution,
        error: { code: "INVALID_RESULT", message: errorMessage(parsed.error) },
      };
    }
    execution = parsed.data;
    if (execution.requestId !== request.requestId)
      throw new Error(
        "Execution receipt does not match the remediation request.",
      );
    if (execution.status !== "completed")
      return { ...base, status: execution.status, execution };
    const revision = await repositoryRevision(repository);
    if (revision === null)
      throw new Error("Could not resolve HEAD after remediation execution.");
    if (revision !== input.revision) {
      return {
        ...base,
        status: "failed",
        execution,
        error: {
          code: "INVALID_RESULT",
          reason: "revision_changed",
          message:
            "Checkout changed from the frozen revision during execution.",
        },
      };
    }
    const response = execution.finalResponse ?? "";
    const completed = { ...base, status: "completed" as const, execution };
    return input.operation === "patch"
      ? {
          ...completed,
          operation: "patch",
          patch: parseFindingPatch(response, input.finding.id),
        }
      : {
          ...completed,
          operation: "verify",
          verification: parseHostedVerification(response, input.finding.id),
        };
  } catch (error) {
    return {
      ...base,
      status: signal.aborted && execution === undefined ? "canceled" : "failed",
      ...(execution === undefined ? {} : { execution }),
      error: {
        code: execution === undefined ? "EXECUTION_FAILED" : "INVALID_RESULT",
        message: errorMessage(error),
      },
    };
  }
}

function parseHostedVerification(response: string, findingId: string) {
  const verification = parseFindingVerifications(response, [findingId])[0]!;
  if (verification.status !== "fixed") return verification;
  // Recognize SDK 0.6.0 checks in the original report without requiring them.
  const checks = z
    .array(
      z.object({
        name: z.string().trim().min(1),
        status: z.enum(["passed", "failed", "not_run"]),
        evidence: z.string().trim().min(1),
        command: z.string().trim().min(1).optional(),
      }),
    )
    .safeParse(JSON.parse(response).results[0].checks);
  if (checks.success && checks.data.some(({ status }) => status !== "passed")) {
    throw new Error(
      "A fixed verification result contradicts a failed or unrun required check.",
    );
  }
  return verification;
}
