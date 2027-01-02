import type { Proposal } from "../types.ts";
import type { AgentCommand } from "./agent.ts";
import { freeze } from "./inputs.ts";
import type { Session } from "./session.ts";
import { verify } from "./verify.ts";

const pretty = (value: unknown) => JSON.stringify(value, null, 2);

export function commands(s: Session, dir: string, work: string) {
  let prepared: Proposal[] | undefined,
    busy = false;

  async function prepare(q: AgentCommand) {
    const p: Proposal = {
      ...q.Proposal,
      dependencies: q.Proposal.dependencies.length
        ? q.Proposal.dependencies
        : undefined,
    };
    if (
      !p.ref?.startsWith("@") ||
      p.ref.length < 2 ||
      p.ref === "@self" ||
      !p.title.trim() ||
      !p.assignment.trim()
    )
      throw new Error(
        "prepare requires an unused @reference, title and assignment",
      );
    const stage = s.stage(p.stage);
    // Verifier prompts and feedback go back to this submitter.
    if (
      stage.confidential &&
      stage.name !== s.claim.ticket.stage &&
      stage.verifier
    )
      throw new Error(
        "cannot submit to a different confidential stage with private verifier instructions",
      );
    if (prepared?.some((x) => x.ref === p.ref))
      throw new Error("reference already prepared; discard it first");
    p.files = await freeze(s, dir, work, q.Paths);
    const v = stage.verifier ? await verify(s, dir, stage, p) : undefined;
    if (v && !v.accept) throw new Error("rejected: " + v.feedback);
    s.signal.throwIfAborted();
    (prepared ??= []).push(p);
    return "Prepared " + p.ref + (v ? "\n" + v.feedback : "");
  }

  async function finish(q: AgentCommand) {
    const files = await freeze(s, dir, work, q.Paths);
    const links = q.Links.map((l) => ({
      ...l,
      source: l.source === "." ? s.claim.ticket.id : l.source,
    }));
    const result = await s.finish({
      stage: q.Proposal.stage,
      text: q.Report,
      dependencies: q.Proposal.dependencies,
      files,
      links,
      prepared,
    });
    if (!s.claim.isolated) return pretty(result);
    const count = Object.keys(result.created ?? {}).length;
    return `Published ticket ${s.claim.ticket.id} revision ${result.ticket.revision} (${result.ticket.status}); created ${count} tickets.`;
  }

  async function dispatch(q: AgentCommand) {
    if (q.Op === "stage") {
      const st = s.stage(q.Arg);
      return pretty(
        st.confidential && st.name !== s.claim.ticket.stage
          ? { ...st, prompt: undefined, verifier: undefined }
          : st,
      );
    }
    if (q.Op === "prepared") return pretty(prepared ?? null);
    if (q.Op === "find" || q.Op === "show") {
      const value = pretty(
        await s.call(`agent-${q.Op}`, {
          search: q.Arg,
          limit: q.Op === "find" ? 25 : undefined,
        }),
      );
      await s.activity("observation", value);
      return value;
    }
    if (s.signal.aborted || s.committed || s.stale)
      throw new Error("attempt has ended");
    if (busy) throw new Error("busy: another mutation is in progress");
    busy = true;
    try {
      if (q.Op === "prepare") return await prepare(q);
      if (q.Op === "finish") return await finish(q);
      const index = prepared?.findIndex((t) => t.ref === q.Arg) ?? -1;
      if (index < 0)
        throw new Error("unknown prepared reference " + JSON.stringify(q.Arg));
      prepared?.splice(index, 1);
      return "Discarded " + q.Arg;
    } finally {
      busy = false;
    }
  }

  return async (q: AgentCommand) => {
    if (!["find", "show", "prepare", "finish"].includes(q.Op))
      return dispatch(q);
    s.waiting++;
    try {
      return await dispatch(q);
    } finally {
      if (--s.waiting === 0 && !s.committed) s.generator?.mark("work resumed");
    }
  };
}
