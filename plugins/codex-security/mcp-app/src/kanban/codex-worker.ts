import Ajv2020 from "ajv/dist/2020.js";
import type {
  SourceDelivery,
  StructuredReviewExecutor,
} from "./review-executor.ts";
import type { BoardConnection } from "./index.ts";
import {
  KanbanError,
  newId,
  type Claim,
  type EmptyClaim,
  type FinishResult,
  type Request,
} from "./types.ts";
import { message } from "./worker/files.ts";
import { ClaimSession, retry } from "./worker/session.ts";

export type CodexFinish = Pick<
  Request,
  "prepared" | "dependencies" | "files" | "links"
> & {
  text: string;
  stage: string;
};

export interface CodexAssignment {
  /** Record reader delivery for this file during the turn. */
  sourcePath?: string;
  prompt: string;
  schema: Record<string, unknown>;
  /** Verify the evidence against the assigned inputs before authorizing any board mutations. */
  accept(
    result: unknown,
    signal: AbortSignal,
    delivery?: SourceDelivery,
  ): CodexFinish | Promise<CodexFinish>;
  dispose?(): Promise<void>;
}

export interface CodexTicketOptions {
  connection: BoardConnection;
  boardId: string;
  stage: string;
  worker: string;
  /** Supplied by the scan host. Tickets and model responses cannot choose a checkout. */
  workingDirectory: string;
  executor: StructuredReviewExecutor;
  /** Account for a claim even if cancellation arrives before preparation. */
  onClaim?(ticketId: string): void;
  prepare(
    claim: Claim,
    signal: AbortSignal,
  ): CodexAssignment | Promise<CodexAssignment>;
  signal: AbortSignal;
}

class UnsupportedAssignment extends Error {}

function hasWork(claim: Claim | EmptyClaim): claim is Claim {
  return claim.id !== "";
}

/** Run one ready ticket with the host's read-only Codex executor. The board
 * owns retries after worker crashes. A replacement starts a fresh model turn
 * with the new claim and the last committed dependency reports. */
export async function runCodexTicket(
  options: CodexTicketOptions,
): Promise<FinishResult | undefined> {
  const { connection, boardId, stage, worker, signal } = options;
  if (!stage.trim()) throw new Error("Select a stage before claiming work.");
  const runtime = { client: connection, opts: { poll: 1_000 } };
  const request = {
    board_id: boardId,
    stage,
    worker,
    isolated: false,
    request_id: newId(),
  };
  const settle = async (
    op: "fail" | "release",
    body: Request,
    error: unknown,
  ) => {
    const cleanup = AbortSignal.timeout(5_000);
    try {
      await retry(runtime, cleanup, () => connection.call(op, body, cleanup));
    } catch (writeError) {
      if (
        op === "release" &&
        writeError instanceof KanbanError &&
        (writeError.status === 404 || writeError.claim_state)
      )
        return;
      throw new AggregateError(
        [error, writeError],
        "Unable to record the worker outcome. An outstanding claim will expire.",
        { cause: error },
      );
    }
  };
  signal.throwIfAborted();
  const claim = await retry(runtime, signal, () =>
    connection.call("claim", request, signal),
  ).catch(async (error) => {
    if (signal.aborted) {
      // The board may have committed the claim before we learned its ticket ID.
      await settle(
        "release",
        {
          board_id: boardId,
          claim_id: request.request_id,
          text: message(signal.reason),
        },
        signal.reason,
      );
      throw signal.reason;
    }
    throw error;
  });
  if (!hasWork(claim)) return;

  const session = new ClaimSession(runtime, claim, signal);
  const renewal = session.renew({ stopAtDeadline: true });
  let assignment: CodexAssignment | undefined;
  try {
    options.onClaim?.(claim.ticket.id);
    session.signal.throwIfAborted();
    if (
      claim.isolated ||
      claim.ticket.confidential ||
      claim.board.stages.some((stage) => stage.confidential) ||
      claim.inputs?.some((input) => input.confidential)
    )
      throw new UnsupportedAssignment(
        "This claim requires an isolated worker.",
      );
    if (
      claim.board.id !== boardId ||
      claim.ticket.board_id !== boardId ||
      claim.ticket.stage !== stage
    )
      throw new UnsupportedAssignment(
        "Claim does not match the assigned board and stage.",
      );

    assignment = await options.prepare(claim, session.signal);
    const ajv = new Ajv2020({ strict: false });
    const validate = ajv.compile(assignment.schema);
    session.signal.throwIfAborted();
    session.waiting++;
    const { finalResponse, delivery, ...receipt } =
      await options.executor.review({
        ...(assignment.sourcePath !== undefined && {
          sourcePath: assignment.sourcePath,
        }),
        workingDirectory: options.workingDirectory,
        prompt: assignment.prompt,
        schema: assignment.schema,
        attemptId: claim.id,
        signal: session.signal,
      });
    session.signal.throwIfAborted();
    const evidence: unknown = JSON.parse(finalResponse);
    if (!validate(evidence))
      throw new Error(
        "Invalid worker response: " + ajv.errorsText(validate.errors),
      );
    const finish = await assignment.accept(evidence, session.signal, delivery);
    for (const proposal of finish.prepared ?? []) {
      if (session.stage(proposal.stage).verifier)
        throw new UnsupportedAssignment(
          "Use the command worker to submit to a stage requiring a proposal verifier.",
        );
    }
    // Native attribution is useful even if Finish later fails. Only the
    // atomic Finish report and attachments count as accepted evidence.
    await connection
      .call(
        "activity",
        session.request({ kind: "codex-turn", text: JSON.stringify(receipt) }),
        AbortSignal.any([session.signal, AbortSignal.timeout(1_000)]),
      )
      .catch(() => {});
    return await session.finish(finish);
  } catch (error) {
    if (signal.aborted) {
      // Release also settles an in-flight Finish. If Finish committed first,
      // the board keeps its report and refuses to reopen the ticket.
      await settle(
        "release",
        session.request({ text: message(signal.reason) }),
        signal.reason,
      );
      throw signal.reason;
    }
    if (!session.abandoned) {
      const body = session.request({
        kind:
          error instanceof UnsupportedAssignment ||
          options.executor.isNonRetryable?.(error)
            ? "review"
            : "execution",
        text: message(error),
      });
      await settle("fail", body, error);
    }
    throw error;
  } finally {
    session.cancel();
    await renewal;
    try {
      await assignment?.dispose?.();
    } catch (error) {
      console.error(
        "Could not remove temporary inputs for ticket %s: %s",
        claim.ticket.id,
        message(error),
      );
    }
  }
}
