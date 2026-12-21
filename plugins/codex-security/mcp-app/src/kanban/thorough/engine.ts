import { setImmediate } from "node:timers/promises";
import type { BoardConnection } from "../index.ts";
import type { Ticket } from "../types.ts";
import {
  candidate,
  type challengeTask,
  fileAssignment,
  openQuestions,
  parents,
  readPlan,
  readTask,
  reports,
} from "./board-plan.ts";
import {
  challengeResolved,
  type Candidate,
  type Challenge,
  type Coverage,
  type FileCoverage,
  type Inventory,
} from "./contracts.ts";
import { Evidence } from "./evidence.ts";
import {
  candidateReceipt,
  challengeReceipt,
  fileReceipt,
  modelReceipt,
  type Predecessor,
} from "./receipts.ts";
import { unsupported } from "./schemas.ts";

export type * from "./contracts.ts";
export { CoverageCache } from "./coverage-cache.ts";
export { loadPlan, seed, start } from "./board-plan.ts";
export { inventory } from "./inventory.ts";
export { stages } from "./stages.ts";

function invalidateChallenge(c: Challenge, reason: string) {
  c.status = "invalid";
  c.reason = reason;
  delete c.evidence;
  delete c.candidateId;
}

// Reconstruct coverage from the pinned tree and current receipts. Count work
// once per source identity, regardless of tickets, retries or findings.
// Insertion order ensures producers precede the tasks they create.
export async function reconcile(
  c: BoardConnection,
  inv: Inventory,
  boardId: string,
  { signal }: { signal?: AbortSignal } = {},
): Promise<Coverage> {
  const b = { board_id: boardId };
  const clock = async () =>
    (await c.call("changes", { ...b, limit: 1 }, signal)).upper;
  const before = await clock();
  readPlan(await c.call("board", b, signal), inv);
  const ev = new Evidence(inv),
    issues: string[] = [];
  const files = inv.files.map((e): FileCoverage => ({
    key: e.key,
    path: e.path,
    oid: e.oid,
    lines: e.lines,
    functions: e.functions.length,
    unknownFunctions: e.unknownFunctions ?? e.unsupported,
    status: "pending",
    reason: "Missing ticket.",
  }));
  const rows = new Map(files.map((r) => [r.key, r]));
  const challenges = new Map<
    string,
    {
      result: Challenge;
      task: ReturnType<typeof challengeTask>;
      file: Predecessor;
    }
  >();
  type CandidateTask = ReturnType<typeof candidate>;
  const candidates = new Map<
    string,
    {
      result: Candidate;
      task: CandidateTask;
      file: Predecessor;
      challenge?: Predecessor;
    }
  >();
  function expectCandidate(
    task: CandidateTask,
    file: Predecessor,
    challenge?: Predecessor,
  ) {
    const { title, hypothesis, at } = task.suspicion;
    candidates.set(task.id, {
      task,
      file,
      challenge,
      result: {
        id: task.id,
        ...(challenge && {
          challengeId: task.challengeId,
          challengeTicketId: challenge.id,
        }),
        title,
        hypothesis,
        path: at.path,
        start: at.start,
        end: at.end,
        status: "unvalidated",
      },
    });
  }
  let gate: Predecessor | undefined,
    badModel = false,
    threatModel: string | undefined,
    threatModelGap: Coverage["threatModelGap"],
    inFlight = false;
  const message = (e: unknown) => (e instanceof Error ? e.message : String(e));
  async function consume(t: Ticket) {
    const task = readTask(inv, t);
    if (!t.closed) {
      inFlight = true;
      if (t.hold && task.kind === "candidate")
        issues.push(t.id + ": " + t.hold);
    }
    if (task.kind === "model") {
      try {
        if (gate) throw Error("Duplicate threat-model ticket.");
        gate = { id: t.id };
        const receipt = await modelReceipt(ev, t);
        if (receipt) {
          gate = receipt;
          threatModel = receipt.markdown;
        } else
          threatModelGap = {
            ticketId: t.id,
            status: t.hold ? "held" : "pending",
            reason: t.hold || "Awaiting review.",
          };
      } catch (error) {
        badModel = true;
        throw error;
      }
      return;
    }
    const e = ev.files.get(task.key),
      row = rows.get(task.key);
    if (!row || !e) throw Error("Ticket outside inventory.");
    if (task.kind === "file") {
      try {
        if (row.ticketId) throw Error("Duplicate file ticket.");
        row.ticketId = t.id;
        if (!gate) throw Error("Missing threat-model ticket.");
        if (e.unsupported) {
          if (
            t.assignment !== fileAssignment(inv, e) ||
            !t.closed ||
            t.stage !== unsupported
          )
            throw Error("Unsupported entry has changed.");
          parents(t);
          reports(t, 0);
          row.status = "unsupported";
          row.reason = e.unsupported;
          return;
        }
        const receipt = await fileReceipt(ev, t, e, gate);
        if (!receipt) {
          row.reason = t.hold || "Awaiting review.";
          return;
        }
        const { id, hash, review } = receipt;
        row.status = review.deferred.length ? "deferred" : "reviewed";
        row.reason = review.deferred.length
          ? review.deferred.join("\n")
          : undefined;
        const file = { id, hash };
        for (const s of review.suspicions)
          expectCandidate(candidate(inv, e.key, s), file);
        for (const task of openQuestions(inv, e.key, review.assumptions)) {
          const a = task.assumption;
          challenges.set(task.id, {
            task,
            file,
            result: {
              ...a.at,
              id: task.id,
              sourceTicketId: id,
              condition: a.condition,
              consequence: a.consequence,
              question: a.question,
              status: "pending",
            },
          });
        }
      } catch (error) {
        row.status = "invalid";
        row.reason = message(error);
        throw error;
      }
      return;
    }
    if (task.kind === "challenge") {
      const match = challenges.get(task.id);
      if (!match || !gate)
        throw Error("Challenge without a discovery receipt.");
      const { result, file } = match;
      try {
        if (result.ticketId) throw Error("Duplicate challenge ticket.");
        result.ticketId = t.id;
        const receipt = await challengeReceipt(ev, t, match.task, file, gate);
        if (!receipt) {
          if (t.hold) {
            result.status = "held";
            result.reason = t.hold;
          }
          return;
        }
        const { status, reasoning, evidence, suspicion } = receipt.decision;
        result.status = status;
        result.reason = reasoning;
        result.evidence = evidence;
        if (suspicion) {
          const next = candidate(inv, task.key, suspicion, task.id);
          expectCandidate(next, file, receipt);
          result.candidateId = next.id;
        }
      } catch (error) {
        invalidateChallenge(result, message(error));
        throw error;
      }
      return;
    }

    const match = candidates.get(task.id);
    if (!match || !gate) throw Error("Candidate without a discovery receipt.");
    const { result } = match;
    if (result.ticketId) {
      result.status = "unvalidated";
      delete result.severity;
      delete result.attackPath;
      delete result.validation;
      throw Error("Duplicate candidate ticket.");
    }
    result.ticketId = t.id;
    const receipt = await candidateReceipt(
      ev,
      t,
      match.task,
      match.file,
      gate,
      match.challenge,
    );
    if (receipt) {
      result.status = receipt.a?.status ?? receipt.v.status;
      result.validation = receipt.v.reasoning;
      if (receipt.a) {
        result.severity = receipt.a.severity ?? undefined;
        result.attackPath = [
          receipt.a.prerequisites,
          receipt.a.path,
          receipt.a.impact,
        ].join("\n");
      }
    }
  }

  let cursor = 0,
    upper: number | undefined;
  for (;;) {
    await setImmediate();
    signal?.throwIfAborted();
    const page = await c.call(
      "ticket-page",
      { ...b, cursor, upper, limit: 200 },
      signal,
    );
    for (const t of page.tickets) {
      signal?.throwIfAborted();
      try {
        await consume(t);
      } catch (e) {
        issues.push(t.id + ": " + message(e));
      }
    }
    upper = page.upper;
    if (page.next === upper) break;
    if (page.next <= cursor) throw Error("Invalid ticket pagination.");
    cursor = page.next;
  }
  if ((await clock()) !== before)
    throw Error(
      "Board changed during reconciliation. Retry against a stable board.",
    );
  if (!gate) issues.push("Missing threat-model ticket.");

  const totals: Coverage["totals"] = {
    files: files.length,
    reviewed: 0,
    pending: 0,
    deferred: 0,
    unsupported: 0,
    invalid: 0,
    functions: 0,
    reviewedFunctions: 0,
    filesWithUnknownFunctions: 0,
    lines: 0,
    reviewedLines: 0,
  };
  for (const f of files) {
    if (badModel && f.status === "reviewed") {
      f.status = "invalid";
      f.reason = "Threat-model evidence is invalid.";
    }
    totals[f.status]++;
    totals.functions += f.functions;
    totals.lines += f.lines;
    if (f.unknownFunctions) totals.filesWithUnknownFunctions++;
    if (f.status === "reviewed") {
      totals.reviewedFunctions += f.functions;
      totals.reviewedLines += f.lines;
    }
  }
  // A duplicate ticket may appear after its descendants. Check the entire
  // chain before giving any verdict or finding credit.
  const checkedChallenges: Challenge[] = [];
  for (const { task, result } of challenges.values()) {
    if (badModel || rows.get(task.key)?.status === "invalid")
      invalidateChallenge(
        result,
        "The source review or threat model is invalid.",
      );
    else if (!result.ticketId) {
      invalidateChallenge(result, "Missing challenge ticket.");
      issues.push("Missing challenge ticket for " + result.id);
    }
    checkedChallenges.push(result);
  }
  const outcomes: Candidate[] = [];
  for (const { task, result } of candidates.values()) {
    if (badModel || rows.get(task.key)?.status === "invalid") continue;
    if (result.challengeId) {
      const parent = challenges.get(result.challengeId)?.result;
      if (parent?.status !== "counterexample") continue;
      if (result.ticketId) parent.candidateTicketId = result.ticketId;
    }
    if (!result.ticketId)
      issues.push("Missing validation ticket for " + result.id);
    outcomes.push(result);
  }
  const workflowComplete =
    !!threatModel &&
    !badModel &&
    !inFlight &&
    !issues.length &&
    !totals.pending &&
    !totals.deferred &&
    checkedChallenges.every(challengeResolved) &&
    outcomes.every(
      (c) => c.status === "reportable" || c.status === "dismissed",
    );
  const fileReviewComplete = totals.reviewed === files.length;
  const functionReviewComplete =
    fileReviewComplete && !totals.filesWithUnknownFunctions;
  return {
    boardId,
    cursor: before,
    plan: inv.plan,
    threatModel: badModel ? undefined : threatModel,
    threatModelGap: badModel ? undefined : threatModelGap,
    workflowComplete,
    fileReviewComplete,
    functionReviewComplete,
    complete: workflowComplete && functionReviewComplete,
    files,
    candidates: outcomes,
    challenges: checkedChallenges,
    totals,
    issues,
  };
}
