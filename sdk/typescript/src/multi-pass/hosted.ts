import { randomUUID } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { dirname, join, relative } from "node:path";
import { errorMessage } from "../errors.js";
import { workflowDigest } from "../finding-workflow.js";
import type {
  HostedRemediationInput,
  HostedRemediationBase,
  RemediationOptions,
  HostedRemediationResult,
  RemediationExecutionRequest,
} from "../hosted-remediation.js";
import {
  standaloneRemediationText,
  STANDALONE_REMEDIATION_EVIDENCE,
} from "../remediation.js";
import {
  hostedScanFailureStatus,
  ScanExecutionError,
  ScanExecutionResultSchema,
} from "../scan-executor.js";
import {
  enclosingGitWorktreeRoot,
  gitOutput,
  repositoryRevision,
  validatedGitEnvironment,
} from "../targets.js";
import type { RunPatchTurn } from "./turn.js";
import { runMultiPassWorker } from "./patch.js";
import { fingerprintSubmodules, snapshotSubmodules } from "./workspace.js";

class RevisionChanged extends Error {
  constructor() {
    super("Checkout changed from the frozen revision.");
  }
}

const gitEnvironment = { GIT_NO_REPLACE_OBJECTS: "1" };

async function checkCheckout(
  repository: string,
  revision: string,
  signal: AbortSignal,
) {
  if (
    await gitOutput(
      repository,
      [
        "status",
        "--porcelain",
        "-z",
        "--untracked-files=all",
        "--ignore-submodules=none",
      ],
      signal,
      gitEnvironment,
    )
  )
    throw new Error("Hosted multi-pass patching requires a clean checkout.");
  await checkRevision(repository, revision, signal);
}

async function checkRevision(
  repository: string,
  revision: string,
  signal: AbortSignal,
) {
  const head = await repositoryRevision(repository, signal);
  if (head === null)
    throw new Error("Could not resolve the hosted checkout HEAD.");
  if (head !== revision) throw new RevisionChanged();
}

/** One execution receipt per native agent. The host owns the agent session,
 * sandbox, usage and binding between progress events and the dispatched turn. */
export async function runHostedMultiPass(
  input: HostedRemediationInput,
  base: HostedRemediationBase & { operation: "patch" },
  runtime: RemediationExecutionRequest["runtime"],
  { executor, signal, onEvent }: Required<RemediationOptions<unknown>>,
): Promise<HostedRemediationResult> {
  const { repository, revision } = base;
  const { model, reasoningEffort, candidates, maxRounds } = input;
  const executions: NonNullable<HostedRemediationResult["executions"]> = [];
  const result = { ...base, executions };
  validatedGitEnvironment();
  const checkout = await enclosingGitWorktreeRoot(repository, signal, {
    requireIfPresent: true,
  });
  if (!checkout || relative(repository, checkout) !== "")
    throw new Error(
      "Hosted multi-pass patching requires the Git checkout root.",
    );
  await checkCheckout(repository, revision, signal);
  const submodules = await snapshotSubmodules(
    repository,
    await gitOutput(
      repository,
      ["ls-tree", "-r", "-z", revision],
      signal,
      gitEnvironment,
    ),
    signal,
  );
  const instructions: string[] = [];
  if (input.instructions)
    instructions.push(
      "Repository instructions: " + JSON.stringify(input.instructions),
    );
  if (input.validationInstructions)
    instructions.push(
      "Requested checks within this role's permissions: " +
        JSON.stringify(input.validationInstructions),
    );
  let acceptanceUnknown = false;
  const runTurn: RunPatchTurn = async (turn) => {
    const { role, directory, outputSchema } = turn;
    const requestId = randomUUID();
    const workspace = {
      directory,
      workspace: role === "judge" ? directory : dirname(directory),
      outputSchema,
    };
    const receipt = ScanExecutionResultSchema.parse(
      await executor.run(
        {
          version: 1,
          operation: "patch",
          requestId,
          identity: structuredClone(base.identity),
          findingId: base.findingId,
          repository,
          revision,
          runtime: { ...runtime },
          model,
          reasoningEffort,
          prompt: [...instructions, turn.prompt].join("\n\n"),
          ...(role === "solver"
            ? { sandbox: "workspace-write", multiPass: { ...workspace, role } }
            : { sandbox: "read-only", multiPass: { ...workspace, role } }),
        },
        {
          signal: turn.signal,
          onEvent(event) {
            // Progress is correlated by the transport. Only actual command items
            // reach the shared tree verifier, never a claim in finalResponse.
            turn.onEvent(event);
            onEvent({ requestId, role, event });
          },
        },
      ),
    );
    executions.push({ ...receipt, role });
    if (receipt.requestId !== requestId) {
      throw new Error("Execution receipt does not match the patch request.");
    }
    if (receipt.status === "acceptance_unknown") acceptanceUnknown = true;
    if (receipt.status !== "completed") throw new ScanExecutionError(receipt);
    return receipt.finalResponse ?? "";
  };

  async function finalize(root: string, patch?: string) {
    // Prepare a private index against the frozen revision. The host receives
    // unstaged changes and retains its own index.
    const env = { ...gitEnvironment, GIT_INDEX_FILE: join(root, "index") };
    const path = join(root, "accepted.patch");
    if (patch !== undefined) {
      // A new commit can also make the private index refresh fail. Keep the
      // revision_changed result distinct from an uncommitted worktree edit.
      await checkRevision(repository, revision, signal);
      await writeFile(path, patch, { flag: "wx", mode: 0o600 });
      await gitOutput(repository, ["read-tree", revision], signal, env);
      await gitOutput(
        repository,
        ["update-index", "--ignore-submodules", "--refresh"],
        signal,
        env,
      );
    }
    if (
      (await fingerprintSubmodules(repository, submodules.paths, {
        signal,
      })) !== submodules.fingerprint
    )
      throw new Error("Submodule contents changed during multi-pass review.");
    await checkCheckout(repository, revision, signal);
    if (patch === undefined) return;
    signal.throwIfAborted();
    // Once application starts, wait for Git to finish the edit.
    await gitOutput(
      repository,
      ["apply", "--binary", "--index", "--whitespace=nowarn", "--", path],
      undefined,
      env,
    );
  }

  let evidence: NonNullable<HostedRemediationResult["multiPass"]>["evidence"] =
    [];
  try {
    const outcome = await runMultiPassWorker(
      {
        repository,
        commit: revision,
        submodules,
        signal,
        candidates,
        allowNoPatch: input.allowNoPatch,
        maxRounds,
        finding:
          STANDALONE_REMEDIATION_EVIDENCE +
          "\n\n" +
          standaloneRemediationText(input.finding.context),
        async finalizeHosted(outcome, root, rounds) {
          signal.throwIfAborted();
          evidence = rounds.map(({ candidate, attempts, ...decision }) => ({
            ...decision,
            attempts: attempts?.map(({ candidate, ...attempt }) => ({
              ...attempt,
              patch_id: candidate?.patch_id,
            })),
          }));
          const patch =
            outcome.status === "accepted"
              ? outcome.candidate.output.patch
              : undefined;
          await finalize(root, patch);
        },
      },
      workflowDigest({ base, instructions, model, reasoningEffort }),
      process.env,
      runTurn,
    );
    return {
      ...result,
      status: "completed",
      multiPass: {
        ...outcome,
        evidence,
        ...(outcome.status === "failed" && {
          reason: evidence.at(-1)?.aggregator_justification,
        }),
      },
    };
  } catch (error) {
    const status = acceptanceUnknown
      ? "acceptance_unknown"
      : hostedScanFailureStatus(error, signal);
    return {
      ...result,
      status,
      error: {
        code:
          error instanceof ScanExecutionError ||
          (!executions.length && !(error instanceof RevisionChanged))
            ? "EXECUTION_FAILED"
            : "INVALID_RESULT",
        message: errorMessage(error),
        ...(error instanceof RevisionChanged && {
          reason: "revision_changed" as const,
        }),
      },
    };
  }
}
