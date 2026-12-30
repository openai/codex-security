import { randomUUID } from "node:crypto";
import { lstat, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { z } from "zod";
import { HostedRemediationInputSchema } from "../hosted-remediation.js";
import { readRegularInputFile } from "../prompt-files.js";
import { writeAtomicJson } from "../publication-state.js";
import { asRecord, canonicalDigest, isRecord } from "../record.js";
import {
  acquireSqliteExecutionLock,
  prepareOutputDir,
  requirePrivateOutputDirectory,
  validatePreparedOutputDir,
} from "../runtime.js";
import {
  enclosingGitWorktreeRoot,
  normalizeRepository,
  nullIfMissingFile,
  repositoryRevision,
  requireCleanSubmodules,
} from "../targets.js";
import { VERSION } from "../version.js";
import { patchId, type Backend, type RunState } from "./contracts.js";
import { PendingPatchTurn, readState, runController } from "./controller.js";
import {
  standaloneRemediationText,
  STANDALONE_REMEDIATION_EVIDENCE,
} from "./finding.js";
import { patchHost } from "./patch.js";
import { flow, reviewerRole } from "./prompts.js";
import {
  savedCheckout,
  stepWorkspaces,
  type SavedCheckout,
  type StepSource,
} from "./step-workspace.js";
import { createBackend } from "./workers.js";
import { localGit, snapshotSubmodules } from "./workspace.js";

const inputSchema = HostedRemediationInputSchema.omit({
  verificationMode: true,
}).extend({
  operation: z.literal("patch"),
  mode: z.literal("multi-pass"),
  candidates: z.int().positive().optional(),
  maxRounds: z.int().positive().default(flow.maxRounds),
});
const submission = z.strictObject({
  requestId: z.uuid(),
  sessionId: z.string().min(1).optional(),
  finalResponse: z.string().min(1),
});

const roles = z.enum(["solver", "judge", ...reviewerRole.options]);
const requestFields = {
  requestId: submission.shape.requestId,
  workspace: z.string(),
  directory: z.string(),
  prompt: z.string(),
  outputSchema: z.record(z.string(), z.json()),
};
const requestSchema = z.discriminatedUnion("sandbox", [
  z.object({
    ...requestFields,
    sandbox: z.literal("workspace-write"),
    role: z.literal("solver"),
  }),
  z.object({
    ...requestFields,
    sandbox: z.literal("read-only"),
    role: roles.exclude(["solver"]),
  }),
]);

// z.record omits __proto__. Losing a pending request could reset a live checkout.
function savedRecord<T extends z.ZodType>(key: z.ZodString, value: T) {
  return z.preprocess(
    (raw) =>
      isRecord(raw) && Object.hasOwn(raw, "__proto__") ? undefined : raw,
    z.record(key, value),
  );
}

const savedRun = z.object({
  controller: z.unknown().transform(readState).optional(),
  input: inputSchema,
  fingerprint: z.string(),
  pending: savedRecord(
    z.string(),
    z.object({
      request: requestSchema,
      correction: z.custom<object>(isRecord).optional(),
    }),
  ),
  slots: savedRecord(z.string().regex(/^[1-9]\d*$/u), savedCheckout),
  entries: savedRecord(
    patchId,
    z.object({
      path: z.string(),
      patch_path: z.string(),
      tree: savedCheckout.shape.tree,
      inspection_command: z.string(),
    }),
  ),
  trees: savedRecord(patchId, savedCheckout.shape.tree),
  executions: z.array(
    submission.omit({ finalResponse: true }).extend({ role: roles }),
  ),
});
type Run = z.infer<typeof savedRun>;

export type PatchStep =
  | { action: "init"; input: string }
  | { action: "next" }
  | { action: "finalize" }
  | { action: "submit"; result: string };

async function json(path: string): Promise<unknown> {
  return JSON.parse(await readRegularInputFile(path, null));
}

async function directory(path: string) {
  const stat = await lstat(path, { bigint: true }).catch(nullIfMissingFile);
  if (!stat?.isDirectory()) throw new Error("Invalid patch workspace.");
  return stat;
}

async function validateCheckout(
  workspace: string,
  location: string,
  saved: SavedCheckout | undefined,
) {
  await directory(workspace);
  const { dev, ino } = await directory(join(workspace, "repo"));
  if (
    saved?.location !== location ||
    saved.dev !== String(dev) ||
    saved.ino !== String(ino)
  )
    throw new Error("Invalid patch workspace.");
}

// A resumed "next" returns pending requests without re-entering checkout().
async function validatePending(run: Run, root: string) {
  const ids = new Set(run.executions.map(({ requestId }) => requestId));
  if (ids.size !== run.executions.length)
    throw new Error("Invalid saved patch run. Duplicate completed request ID.");
  if (!run.pending["judge"] && Object.keys(run.entries).length)
    throw new Error(
      "Invalid saved patch run. Judge entries without a pending judge.",
    );
  const pending = Object.entries(run.pending);
  if (!pending.length) return;
  await directory(root);
  for (const [key, { request }] of pending) {
    if (ids.has(request.requestId))
      throw new Error("Invalid pending patch request.");
    ids.add(request.requestId);
    const { role } = request;
    const judge = role === "judge";
    const slot = Number(key.slice(role.length + 1));
    if (
      judge
        ? key !== role
        : !Number.isSafeInteger(slot) || slot < 1 || key !== role + "-" + slot
    )
      throw new Error("Invalid pending patch request.");
    const location = judge || role === "solver" ? role : "review";
    const workspace = join(root, judge ? location : location + "-" + slot);
    const repo = join(workspace, "repo");
    if (
      workspace !== request.workspace ||
      request.directory !== (judge ? workspace : repo)
    )
      throw new Error("Invalid patch workspace.");
    if (judge) await directory(workspace);
    else await validateCheckout(workspace, location, run.slots[slot]);
  }
}

async function advance(run: Run, source: StepSource, step: PatchStep) {
  const { input } = run;
  const { candidates, maxRounds } = input;
  const result =
    step.action === "submit"
      ? submission.parse(await json(step.result))
      : undefined;
  if (
    result &&
    !Object.values(run.pending).some(
      ({ request }) => request.requestId === result.requestId,
    )
  )
    throw new Error("No pending role for this request ID.");
  const finding =
    STANDALONE_REMEDIATION_EVIDENCE +
    "\n\n" +
    standaloneRemediationText(input.finding.context);
  const instructions = [
    input.instructions &&
      "Repository instructions: " + JSON.stringify(input.instructions),
    input.validationInstructions &&
      "Requested checks within this role's permissions: " +
        JSON.stringify(input.validationInstructions),
  ].filter(Boolean);
  const work = stepWorkspaces(source, run.slots, !!result);
  let consumed = false;

  // The controller skips finished turns on replay. Only next dispatches new
  // work. A submit can issue one correction in the same solver checkout.
  function task(key: string) {
    const pending = run.pending[key];
    if (
      step.action === "finalize" ||
      (result
        ? consumed || pending?.request.requestId !== result.requestId
        : !!pending)
    )
      throw new PendingPatchTurn();
    const dispatch = {
      ...work,
      entries: run.entries,
      correction: pending?.correction,
    };
    return createBackend({ ...source, dispatch }, finding, async (turn) => {
      const { role, directory, outputSchema } = turn;
      const prompt = [...instructions, turn.prompt].join("\n\n");
      const workspace = role === "judge" ? directory : dirname(directory);
      if (result && !consumed) {
        const request = pending!.request;
        if (
          request.role !== role ||
          request.directory !== directory ||
          request.workspace !== workspace ||
          request.prompt !== prompt
        )
          throw new Error("The pending role, prompt or workspace changed.");
        consumed = true;
        const { requestId, sessionId, finalResponse } = result;
        run.executions.push({ role, requestId, sessionId });
        delete run.pending[key];
        return finalResponse;
      }
      run.pending[key] = {
        correction: dispatch.correction,
        request: {
          directory,
          outputSchema,
          workspace,
          prompt,
          requestId: randomUUID(),
          ...(role === "solver"
            ? { role, sandbox: "workspace-write" }
            : { role, sandbox: "read-only" }),
        },
      };
      throw new PendingPatchTurn();
    });
  }

  const backend: Backend = {
    async solve(...args) {
      const slot = args[6] ?? 1;
      const solved = await task("solver-" + slot).solve(...args);
      await work.retainSolver(slot);
      return solved;
    },
    async review(role, candidate, signal, slot) {
      return task(role + "-" + slot).review(role, candidate, signal, slot);
    },
    async rank(attempts, ...args) {
      // Replay supplies the exact slots for this judgment, even when
      // reassessing an earlier round. Unused cached slots may be gone.
      if (run.pending["judge"]) {
        const judge = work.judgeDirectory;
        const ids = Object.keys(run.entries);
        if (ids.length !== attempts.length)
          throw new Error("Invalid patch workspace.");
        for (const { slot, candidate } of attempts) {
          const id = candidate.patch_id;
          const primary = id === ids[0];
          const location = primary ? "judge" : "patch-" + id;
          const workspace = primary ? judge : join(judge, location);
          const entry = run.entries[id];
          const saved = run.slots[slot];
          if (
            entry?.path !== join(workspace, "repo") ||
            entry.patch_path !== join(workspace, "candidate.patch") ||
            entry.tree !== saved?.tree
          )
            throw new Error("Invalid patch workspace.");
          await validateCheckout(workspace, location, saved);
        }
      }
      const judgment = await task("judge").rank(attempts, ...args);
      for (const [id, entry] of Object.entries(run.entries))
        run.trees[id] = entry.tree;
      run.entries = {};
      return judgment;
    },
  };
  try {
    return await runController(
      {
        checkpoint: run,
        fingerprint: run.fingerprint,
        candidates,
        maxRounds,
        signal: source.signal,
      },
      backend,
    );
  } catch (error) {
    if (!(error instanceof PendingPatchTurn)) throw error;
    if (step.action === "finalize")
      throw new Error("This patch run is still awaiting role submissions.");
    if (result && !consumed) throw new Error("This role has already finished.");
  } finally {
    await work.cleanup();
  }
}

function evidenceFor({ rounds }: RunState) {
  return rounds.map(
    ({
      attempts,
      aggregator_container_calls,
      reassessment_container_calls,
      ...decision
    }) => ({
      ...decision,
      cli_tree_checks: aggregator_container_calls,
      reassessment_tree_checks: reassessment_container_calls,
      attempts: attempts.map(({ candidate, reviews, rating }) => ({
        patch_id: candidate!.patch_id,
        reviews,
        rating,
      })),
    }),
  );
}

export async function runPatchStep(
  state: string,
  step: PatchStep,
  signal: AbortSignal,
  environment: NodeJS.ProcessEnv,
) {
  const fresh = step.action === "init";
  if (!fresh) {
    state = await validatePreparedOutputDir(state, undefined, true);
    requirePrivateOutputDirectory(await lstat(state), state);
  }
  const input = inputSchema.parse(
    fresh
      ? await json(step.input)
      : asRecord(await json(join(state, "run.json")))?.["input"],
  );
  const repository = await normalizeRepository(input.repository, signal);
  if (
    repository !==
      (await enclosingGitWorktreeRoot(repository, signal, {
        requireIfPresent: true,
      })) ||
    input.revision !== (await repositoryRevision(repository, signal))
  )
    throw new Error("Use the pinned Git checkout root for this patch run.");
  input.repository = repository;
  const host = await patchHost(repository, environment, signal);
  const git = localGit({ ...host, signal }, repository);
  const submodules = await snapshotSubmodules(
    repository,
    await git("ls-tree", "-r", "-z", input.revision),
    signal,
  );
  // A role sees local submodule files, but the exported tree stores only
  // their pinned commits. The fingerprint checks the contents between steps.
  if (fresh || step.action === "finalize")
    await requireCleanSubmodules(
      repository,
      submodules.paths,
      input.revision,
      signal,
    );
  if (fresh) {
    state = await prepareOutputDir(state, "patch", undefined, host.outside);
    requirePrivateOutputDirectory(await lstat(state), state);
  } else host.outside(state);

  const release = await acquireSqliteExecutionLock(
    join(state, "lock.sqlite3"),
    "This patch is already running.",
  );
  try {
    const path = join(state, "run.json");
    const root = join(state, "work");
    const fingerprint = canonicalDigest({
      version: VERSION,
      flow,
      input,
      state,
      submodules,
    });
    if (fresh) {
      const run: Run = {
        input,
        fingerprint,
        pending: {},
        slots: {},
        entries: {},
        trees: {},
        executions: [],
      };
      await writeAtomicJson(path, run);
      return { status: "initialized", revision: input.revision };
    }

    // A submission may have committed between reading the input and locking.
    const parsed = savedRun.safeParse(await json(path));
    if (!parsed.success) {
      const pending = parsed.error.issues.some(
        (issue) => issue.path[0] === "pending",
      );
      throw new Error(
        pending ? "Invalid pending patch request." : "Invalid saved patch run.",
        { cause: parsed.error },
      );
    }
    const run = parsed.data;
    if (run.fingerprint !== fingerprint || !isDeepStrictEqual(run.input, input))
      throw new Error("The saved patch inputs or runtime changed.");
    await validatePending(run, root);
    const completed = await advance(
      run,
      {
        root,
        repository,
        commit: input.revision,
        submodules,
        signal,
        git: host.git,
        environment: host.environment,
      },
      step,
    );
    if (completed) run.slots = {};
    await writeAtomicJson(path, run);
    if (completed) await rm(root, { force: true, recursive: true });
    if (step.action === "finalize" && completed) {
      const evidence = evidenceFor(run.controller!);
      return {
        ...completed,
        evidence,
        trees: run.trees,
        ...(completed.status === "failed" && {
          reason: evidence.at(-1)?.aggregator_justification,
        }),
        executions: run.executions,
        revision: input.revision,
        identity: input.identity,
      };
    }
    return {
      status: completed ? "ready" : "running",
      ...(step.action === "submit"
        ? { requestId: run.executions.at(-1)!.requestId }
        : {
            model: input.model,
            reasoningEffort: input.reasoningEffort,
            requests: Object.values(run.pending).map(({ request }) => request),
          }),
    };
  } finally {
    release();
  }
}
