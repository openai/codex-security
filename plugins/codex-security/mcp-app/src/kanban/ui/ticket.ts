import { auditReport, auditAssignment } from "./audit.ts";
import type { Session } from "../server.ts";
import type { Board, Detail, Request, Ticket, Report } from "../types.ts";
import { stageDialog } from "./board.ts";
import { fileList, markdown } from "./files.ts";
import { ticketDialog } from "./forms.ts";
import {
  badge,
  boardPath,
  call,
  markup,
  missing,
  offset,
  pager,
  query,
  refresh,
  submit,
  ticketPath,
  timer,
} from "./html.ts";
import { relationships } from "./relationships.ts";

function holdNotice({ ticket, hold_diagnostic: diagnostic }: Detail) {
  if (!diagnostic)
    return markup`<p class="notice attention">${ticket.hold}</p>`;
  return markup`<aside class="notice attention hold-diagnostic" aria-label="Provider diagnostic">
    <strong>${diagnostic.remediation}</strong>
    <blockquote>${diagnostic.message}</blockquote>
  </aside>`;
}

function overview(b: Board, t: Ticket, prefix: string, latest?: Report) {
  const recorded = latest?.revision === t.revision;
  const facts = {
    Stage: t.stage,
    Dependencies: t.dependencies?.length ?? 0,
    "Published reports": t.reports?.length ?? 0,
    "Consecutive failures": t.failures,
    "Active worker": t.worker,
  };
  return markup`<div class="detail-layout"><div class="detail-main">
    <section class="panel" id="${recorded ? "assignment" : "recorded-context"}"><h2>Assignment</h2>${auditAssignment(b, t) ?? markdown(t.assignment, t.files)}</section>
    <section class="panel" id="${recorded ? "recorded-context" : "latest-report"}"><h2>Latest report</h2>
    ${
      latest
        ? markup`<p class="section-meta">Published in revision ${latest.revision}</p>${auditReport(b, latest) ?? markdown(latest.text, latest.files)}
      ${latest.files?.length ? markup`<h3>Report files</h3>${fileList(prefix, latest.files)}` : null}`
        : "No report has been published yet."
    }</section>
    </div><aside class="detail-aside"><section class="panel compact"><h2>Ticket files</h2>${fileList(prefix, t.files)}</section>
    <section class="panel compact"><h2>At a glance</h2><dl class="facts">${Object.entries(
      facts,
    )
      .filter(([, v]) => v !== undefined)
      .map(
        ([k, v]) => markup`<div><dt>${k}</dt><dd>${v}</dd></div>`,
      )}</dl></section></aside></div>`;
}
const kinds = new Map(
  Object.entries({
    task: "Exact task",
    settings: "Codex instructions and settings",
    verifier: "Verifier feedback",
    observation: "Observed inputs",
    exit: "Process logs",
    expired: "Claim expired",
  }),
);
function activity(d: Detail, url: URL) {
  const rows = [...(d.activity ?? [])].sort((a, b) => b.at.localeCompare(a.at));
  return markup`<div class="panel"><div class="section-heading"><h2>Activity and agent evidence</h2>
    <label><span class="sr-only">Filter activity</span><select data-activity-filter><option value="all">All activity</option>${[...kinds].map(([k, v]) => markup`<option value="${k}">${v}</option>`)}</select></label></div>
    ${rows.some((r) => ["expired", "incomplete", "upload_incomplete"].includes(r.kind)) && markup`<p class="notice attention">An attempt ended before all its diagnostics arrived. Published reports are available in Overview.</p>`}
    <div class="activity-list">${
      rows.length
        ? rows.map(
            (r) => markup`<details class="activity-item" data-kind="${r.kind}">
      <summary><span class="activity-icon ${r.kind}"></span><span class="activity-summary"><strong>${kinds.get(r.kind) ?? r.kind}</strong>
      <span><time datetime="${r.at}">${r.at}</time> ${r.claim_id && " · Attempt " + r.claim_id.slice(0, 8)}</span></span></summary>
      <div class="activity-body"><a data-event-source href="${query(url, "event", r.id ?? "")}">Open original text</a>
        <button type="button" class="text-button" data-copy hidden>Copy text</button><span role="status" class="small muted"></span></div></details>`,
          )
        : "No diagnostic activity yet."
    }</div>
    ${pager(url, "activity", 100, rows.length === 100, "Activity")}</div>`;
}
function history(
  b: Board,
  t: Ticket,
  prefix: string,
  reports: Report[],
  current: number,
) {
  return markup`<div class="panel"><div class="section-heading"><h2>Immutable history</h2>
    <form class="revision-form" method="get"><label>View revision <input name="revision" type="number" min="1" max="${current}" value="${t.revision}" required></label><button class="button secondary">Open</button></form></div>
    <nav class="revision-navigation" aria-label="Ticket revisions">
      ${t.revision > 1 && markup`<a href="?revision=${t.revision - 1}">← Previous revision</a>`}
      ${t.revision < current && markup`<a href="?revision=${t.revision + 1}">Next revision →</a>`}</nav>
    ${reports.length ? reports.map((r) => markup`<details class="report-history"><summary>Report published in revision ${r.revision}</summary>${auditReport(b, r) ?? markdown(r.text, r.files)}${fileList(prefix, r.files)}</details>`) : "No reports yet."}</div>`;
}

export function ticket(s: Session, b: Board, id: string, url: URL) {
  const tabs = [
    "Overview",
    ...(!s.readOnly ? ["Activity"] : []),
    "Relationships",
    "History",
  ];
  const tab = url.searchParams.get("tab") || "overview";
  if (!tabs.some((x) => x.toLowerCase() === tab)) missing();
  const revision = offset(url, "revision"),
    path = ticketPath(b.id!, id);
  const req: Request = {
    board_id: b.id,
    ticket_id: id,
    revision,
    detail_part: "ticket",
  };
  if (tab === "relationships")
    Object.assign(req, {
      detail_part: "relationships",
      limit: 20,
      offset: offset(url, "relations"),
    });
  if (tab === "activity")
    Object.assign(req, {
      detail_part: "activity",
      limit: 100,
      offset: offset(url, "activity"),
    });
  const event = url.searchParams.get("event");
  if (event !== null) {
    if (tab !== "activity" || !event) missing();
    const rows = call(s, "show", {
      ...req,
      detail_part: "event",
      activity_id: event,
    }).activity;
    if (rows?.length !== 1 || rows[0].id !== event) missing();
    return { event: rows[0].text };
  }
  const d = call(s, "show", req),
    t = d.ticket;
  const stage = b.stages.find((x) => x.name === t.stage) ?? { name: t.stage };
  const prefix = path + "/revision/" + t.revision;
  const reports = [...(t.reports ?? [])].sort(
    (a, b) => b.revision - a.revision,
  );
  const canChange = !s.readOnly && !revision && !t.closed;
  const canEdit = canChange && !t.claim_id;
  const current =
    tab === "history" && revision
      ? call(s, "show", { ...req, revision: 0 }).ticket.revision
      : t.revision;
  const panel =
    tab === "history"
      ? history(b, t, prefix, reports, current)
      : tab === "relationships"
        ? relationships(d, url)
        : tab === "activity"
          ? activity(d, url)
          : overview(b, t, prefix, reports[0]);

  return {
    title: t.title,
    prefix,
    content: markup`<a class="back-link" href="${boardPath(b.id)}">← Back to board</a>
    <div class="page-heading ticket-heading"><div><div class="ticket-meta"><span class="ticket-id">${id}</span>${badge(t)}<span>Revision ${t.revision}</span></div>
      <h1>${t.title}</h1>${t.confidential && markup`<span class="badge">Confidential</span>`}
      <div class="ticket-subtitle"><button type="button" class="stage-link" data-open="ticket-stage">${t.stage} ⓘ</button>${t.worker} ${timer(t)}</div></div>
      <div class="heading-actions">${canEdit && markup`<button class="button secondary" data-open="edit-ticket">Edit ticket</button>`}
      ${
        canChange &&
        (t.claim_id || t.hold) &&
        markup`<form method="post" data-mutation="${t.claim_id ? "stop" : "resume"}" data-key="${t.claim_id || id}" data-board="${b.id}" data-ticket="${id}" data-claim="${t.claim_id}" data-expected="${t.revision}">
        ${t.claim_id ? submit("Stop agent", "danger") : submit("Resume")}</form>`
      } ${refresh}</div></div>
    ${
      revision
        ? markup`<div class="notice">Historical revision ${revision}<a href="${path}">View current revision →</a></div>`
        : t.closed
          ? markup`<p class="notice closed-notice">This ticket and its published reports are permanently closed.</p>`
          : t.hold
            ? holdNotice(d)
            : t.claim_id &&
              markup`<p class="notice">Stopping revokes this attempt and holds the ticket. Process termination may take longer.</p>`
    }
    <nav class="ticket-tabs" aria-label="Ticket sections">${tabs.map(
      (label) => {
        const key = label.toLowerCase(),
          params = new URLSearchParams({ tab: key });
        if (revision) params.set("revision", String(revision));
        return markup`<a href="?${String(params)}" data-tab="${key}" class="${tab === key && "active"}" ${tab === key && markup`aria-current="page"`}>${label}</a>`;
      },
    )}</nav><section id="${tab}" class="view-panel" data-panel="${tab}">${panel}</section>
    ${stageDialog(stage, "ticket-stage")}${canEdit && ticketDialog(b, t)}`,
  };
}
