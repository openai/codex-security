import type { Ticket } from "../types.ts";
import {
  body,
  candidate,
  closingHash,
  fileAssignment,
  parents,
  readTask,
  reports,
} from "./board-plan.ts";
import type { Entry } from "./contracts.ts";
import { Evidence } from "./evidence.ts";
import { digest } from "./inventory.ts";
import {
  attack,
  decisionColumn,
  discovery,
  fileColumn,
  threat,
  trace,
  validate,
  validation,
} from "./schemas.ts";

export type Predecessor = { id: string; hash?: string };
export function waiting(t: Ticket, stage: string, receipts = 0) {
  if (t.closed || t.stage !== stage)
    throw Error("Expected an open " + stage + " ticket.");
  reports(t, receipts);
}

export async function modelReceipt(ev: Evidence, t: Ticket) {
  if (readTask(ev.inv, t).kind !== "model")
    throw Error("Missing threat-model assignment.");
  parents(t);
  if (!t.closed) {
    waiting(t, threat);
    return;
  }
  const hash = closingHash(t);
  const { markdown } = await ev.model(
    body(reports(t, 1)[0], threat, t, ev.inv.plan.digest),
  );
  return { id: t.id, hash, markdown };
}

export async function fileReceipt(
  ev: Evidence,
  t: Ticket,
  e: Entry,
  gate: Predecessor,
) {
  if (e.unsupported || fileAssignment(ev.inv, e) !== t.assignment)
    throw Error("File assignment differs from inventory.");
  parents(t, gate.id);
  if (!t.closed) {
    waiting(t, discovery);
    return;
  }
  if (!gate.hash) throw Error("Missing threat model.");
  const review = await ev.review(
    e,
    body(reports(t, 1)[0], discovery, t, gate.hash),
  );
  const hash = closingHash(t, fileColumn(review));
  return { id: t.id, hash, review };
}

export async function candidateReceipt(
  ev: Evidence,
  t: Ticket,
  expected: ReturnType<typeof candidate>,
  file: Predecessor,
  gate: Predecessor,
) {
  if (
    t.assignment !== JSON.stringify(expected) ||
    !file.hash ||
    t.parent !== file.id
  )
    throw Error("Candidate does not match its discovery receipt.");
  parents(t, file.id, gate.id);
  if (t.stage === validate) {
    waiting(t, validate);
    return;
  }
  const r = reports(t, t.reports?.length ?? 0);
  if (!r.length) throw Error("Missing validation receipt.");
  const v = await ev.decision(
    validation,
    expected.id,
    body(r[0], validate, t, file.hash),
  );
  if (!t.closed) {
    waiting(t, trace, 1);
    if (v.status !== "validated")
      throw Error("Attack-path analysis requires a validated candidate.");
    return { v };
  }
  reports(t, v.status === "validated" ? 2 : 1);
  if (v.status === "validated") {
    const a = await ev.decision(
      attack,
      expected.id,
      body(r[1], trace, t, digest(t.reports![0].text)),
    );
    closingHash(t, decisionColumn[a.status]);
    return { v, a };
  }
  closingHash(t, decisionColumn[v.status]);
  return { v };
}
