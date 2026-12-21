import type { IntentAuditResult } from "./index.ts";

export function summarizeIntentAudit(result: IntentAuditResult) {
  const { mode, boardId, snapshot, complete, inventory, tickets } = result;
  const decisions = tickets.flatMap((t) =>
    t.receipt?.body.kind === "validation" ? t.receipt.body.decisions : [],
  );
  const pending = tickets.filter((t) => !t.receipt);
  const functions = inventory.filter((u) => u.path.endsWith(".mjs"));
  return [
    mode === "live"
      ? "Photo pickup · live Codex audit"
      : "Photo pickup · scripted replay, no model called",
    ...decisions.map(
      (d) => `${d.disposition.toUpperCase()} · ${d.path} — ${d.consequence}`,
    ),
    "",
    `${complete ? "Complete" : "Incomplete"} · ${functions.filter((f) => f.reviewedBy).length}/${functions.length} functions reviewed`,
    ...inventory.map(
      (u) =>
        `  ${u.path}:${u.start}–${u.end}  ${u.reviewedBy ? u.reviewedBy.id + " · rev " + u.reviewedBy.revision : "awaiting publication"}`,
    ),
    ...pending.map((t) => `  ${t.hold ?? t.status} · ${t.title} · ${t.id}`),
    "",
    "Board " + boardId,
    "Source SHA-256 " + snapshot,
  ].join("\n");
}
