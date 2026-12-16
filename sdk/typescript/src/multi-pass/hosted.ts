import { randomUUID } from "node:crypto";
import { readdir, writeFile } from "node:fs/promises";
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
  repositoryRevision,
  validatedGitEnvironment,
} from "../targets.js";
import type { RunPatchTurn } from "./turn.js";
import {
  checkPatchDirectories,
  patchHost,
  runMultiPassWorker,
} from "./patch.js";
import { cleanupSdkDirectory } from "../runtime.js";
import {
  snapshotSubmodules,
  initializeGit,
  localGit,
  submoduleDirectory,
  type WorkspaceSource,
} from "./workspace.js";

class RevisionChanged extends Error {
  constructor() {
    super("Checkout changed from the frozen revision.");
  }
}

// Only read the host index. Git operations that inspect or write worktree
// bytes must not load the checkout's filters, hooks or local attributes.
async function cleanCheckout(source: WorkspaceSource) {
  const { repository, commit, root, signal } = source;
  const dirty = () =>
    new Error("Hosted multi-pass patching requires a clean checkout.");
  const original = localGit(source, repository);
  if (
    await original(
      "diff",
      "--cached",
      "--no-ext-diff",
      "--no-textconv",
      "--name-only",
      "-z",
      "--no-renames",
      "--ignore-submodules=none",
      commit,
      "--",
    )
  )
    throw dirty();
  const metadata = join(root, randomUUID());
  const git = await initializeGit(source, repository, metadata);
  await git("update-ref", "HEAD", commit);
  await git("read-tree", commit);
  // Never let Git run a nested status with a submodule's own configuration.
  if (
    await git(
      "status",
      "--porcelain",
      "-z",
      "--untracked-files=all",
      "--ignore-submodules=dirty",
    )
  )
    throw dirty();
  const entries = await git("ls-tree", "-r", "-z", commit);
  const submodules = await snapshotSubmodules(repository, entries, signal);
  const index = new Set(submodules.paths.length ? entries.split("\0") : []);
  for (const name of submodules.paths) {
    const directory = await submoduleDirectory(repository, name);
    if (!directory || !(await readdir(directory)).length) continue;
    const nested = localGit(source, directory);
    if (!/^\r?\n$/u.test(await nested("rev-parse", "--show-prefix")))
      throw dirty();
    const revision = (await nested("rev-parse", "--verify", "HEAD")).trim();
    if (!index.has("160000 commit " + revision + "\t" + name)) throw dirty();
    await cleanCheckout({ ...source, repository: directory, commit: revision });
  }
  await checkRevision(repository, commit, signal);
  return { metadata, submodules };
}

async function checkCheckout(
  repository: string,
  revision: string,
  signal: AbortSignal,
  accepted?: { patch?: string; fingerprint: string },
) {
  await checkRevision(repository, revision, signal);
  const host = await patchHost(repository, process.env, signal);
  const root = await host.openRoot();
  try {
    const source = {
      repository,
      commit: revision,
      root,
      git: host.git,
      environment: host.environment,
      signal,
    };
    const { metadata, submodules } = await cleanCheckout(source);
    if (accepted && submodules.fingerprint !== accepted.fingerprint)
      throw new Error("Submodule contents changed during multi-pass review.");
    if (accepted?.patch !== undefined) {
      const path = join(root, "accepted.patch");
      await writeFile(path, accepted.patch, { flag: "wx", mode: 0o600 });
      const apply = localGit(
        { ...source, signal: new AbortController().signal },
        repository,
        metadata,
      );
      const args = ["apply", "--binary", "--whitespace=nowarn"];
      const paths = await apply(
        ...args,
        "--index",
        "--check",
        "--numstat",
        "-z",
        "--",
        path,
      );
      await checkPatchDirectories(repository, paths);
      signal.throwIfAborted();
      // Omit --index so Git checks the worktree as it applies the patch.
      // Finish local application even if cancellation arrives while Git runs.
      await apply(...args, "--", path);
    }
    return submodules;
  } finally {
    await cleanupSdkDirectory(root);
  }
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
  const submodules = await checkCheckout(repository, revision, signal);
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
        async finalizeHosted(outcome, rounds) {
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
          await checkCheckout(repository, revision, signal, {
            patch,
            fingerprint: submodules.fingerprint,
          });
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
