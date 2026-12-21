import type { Session } from "../server.ts";
import type { Board } from "../types.ts";
import { boardPath, call, markup, ticketPath } from "./html.ts";
function age(ms: number) {
  if (!Number.isFinite(ms)) return "Not reported";
  const s = Math.max(0, Math.floor(ms / 1000));
  return s < 60
    ? s + "s ago"
    : s < 3600
      ? Math.floor(s / 60) + "m ago"
      : Math.floor(s / 3600) + "h " + Math.floor((s % 3600) / 60) + "m ago";
}
export function runs(s: Session, b: Board) {
  const at = Date.now(),
    states = new Map(
      Object.entries({
        generating: "Generating",
        verifying: "Verifying",
        setup: "Setting up",
        working: "Working on board",
        publishing: "Publishing",
      }),
    );
  const rows = call(s, "active-runs", { board_id: b.id }).map((r) => {
    const checkIn = at - Date.parse(r.checked_in);
    const active = ["generating", "verifying"].includes(
      r.progress?.phase ?? "",
    );
    const idle = active ? checkIn + (r.progress?.idle_ms ?? 0) : NaN;
    return { ...r, checkIn, idle, quiet: idle >= 600_000 };
  });
  const workers = new Set(rows.map((r) => r.worker)).size;
  return markup`<a class="back-link" href="${boardPath(b.id)}">← Back to board</a>
    <div class="page-heading"><div><span class="eyebrow">${b.name}</span><h1>Worker activity</h1><p>Workers holding tickets on this board.</p></div>
      <label class="run-refresh"><input type="checkbox" id="run-live" checked>Auto-refresh every 15s</label></div>
    <p class="notice attention" id="run-refresh-error" role="status" hidden>Could not refresh. Showing the last snapshot.</p>
    <section id="run-snapshot" class="panel" aria-label="Active work"><div class="section-heading"><div>
      <h2>${workers} active worker${workers !== 1 && "s"} · ${rows.length} ticket${rows.length !== 1 && "s"}</h2>
      <p>${rows.filter((r) => r.progress?.phase === "generating").length} generating · ${rows.filter((r) => r.progress?.phase === "verifying").length} verifying · ${rows.filter((r) => r.quiet).length} quiet</p></div>
      <span class="section-meta">As of ${new Date(at).toISOString().slice(11, 19)} UTC</span></div>
      ${
        rows.length
          ? markup`<div class="table-scroll" role="region" aria-label="Active tickets" tabindex="0"><table class="run-table">
        <thead><tr><th>Ticket / stage</th><th>Worker</th><th>State</th><th>Worker check-in</th><th>Last Codex activity</th></tr></thead>
        <tbody>${rows.map(
          (
            r,
          ) => markup`<tr><td><a href="${ticketPath(b.id!, r.ticket_id)}">${r.title}</a><small>${r.stage}</small></td>
          <td>${r.worker}</td><td>${states.get(r.progress?.phase ?? "") ?? "Claimed"} ${r.quiet && markup`<span class="badge attention">Quiet</span>`}</td>
          <td title="${r.checked_in}">${age(r.checkIn)}</td><td>${age(r.idle)}<small>${r.progress?.event}</small></td></tr>`,
        )}
        </tbody></table></div><p class="small muted">Quiet means no Codex activity for ten minutes. A long-running command may still be making progress.</p>`
          : markup`<p>No active claims.</p>`
      }</section>`;
}
export function members(s: Session, b: Board) {
  const people = call(s, "members", { board_id: b.id }),
    grants = call(s, "worker-grants", { board_id: b.id });
  const base = boardPath(b.id);
  const remove = (
    op: string,
    field: string,
    id: string,
    label: string,
  ) => markup`<form method="post" action="${base}/members">
    <input type="hidden" name="action" value="${op}"><input type="hidden" name="${field}" value="${id}"><button class="text-button">${label}</button></form>`;
  return markup`<div class="page-heading"><div><h1>Members and workers</h1><p>Give someone access, then send them the <a href="${base}">board link</a>.</p></div></div>
    <section class="panel board-manager"><h2>People</h2><p>Readers see published work in ordinary columns. Editors can see confidential work and change prompts and tickets.</p>
    <form method="post" action="${base}/members"><input type="hidden" name="action" value="member-set">
      <label>Employee ID <input name="employee_id" required></label><label>Access <select name="role"><option value="reader">Reader</option><option value="editor">Editor</option></select></label>
      <button class="button primary">Give access</button></form><ul>${people.map(
        (p) => markup`<li><code>${p.employee_id}</code> · ${p.role}
        ${p.role !== "owner" && remove("member-set", "employee_id", p.employee_id, "Remove access")}</li>`,
      )}</ul></section>
    <section class="panel board-manager"><h2>Worker credentials</h2><p>Issue a separate credential for each machine. <a href="/setup/">Set up with Codex</a></p>
      <pre>kanban worker-grant --board ${b.id} --out worker.cred</pre>
      ${
        grants.length
          ? markup`<ul>${grants.map(
              (
                g,
              ) => markup`<li><code>${g.id}</code> · issued by ${g.issuer} · expires ${g.expires_at}
        ${g.revoked ? " · revoked" : remove("worker-revoke", "grant_id", g.id, "Revoke credential")}</li>`,
            )}</ul>`
          : "No worker credentials issued yet."
      }</section>`;
}
