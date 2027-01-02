import type { Board, Stage, Ticket } from "../types.ts";
import type { Session } from "../server.ts";
import { auditHeader } from "./audit.ts";
import {
  boardPath,
  call,
  markup,
  offset,
  pager,
  submit,
  ticketPath,
  refresh,
  closeDialog,
  badge,
  timer,
} from "./html.ts";
import { markdown } from "./files.ts";
import { ticketDialog } from "./forms.ts";

function templates(names: string[]) {
  return markup`<section class="panel board-manager"><h2>Start a board from a template</h2>
    ${
      names.length
        ? markup`<form class="board-form template-form" method="post" data-mutation="board-create" data-key="workspace">
      <label><span id="template-label">Template</span> <select name="template" aria-labelledby="template-label">${names.map((n) => markup`<option value="${n}">${n}</option>`)}</select></label>
      <label>Board name <input name="name" required></label>${submit("Create board")}
    </form>`
        : markup`<p>No templates yet. Open an existing board’s settings to save its workflow.</p>`
    }</section>`;
}

export function home(s: Session, boards: Board[], url: URL) {
  const local = !s.readOnly && !s.employee;
  return markup`<div class="page-heading"><div><span class="eyebrow">WORKSPACE</span><h1>Boards</h1></div>
    ${!s.readOnly && markup`<a class="button secondary" href="/boards/new">Define a board from scratch</a>`}</div>
    ${local && templates(call(s, "templates", {}))}
    ${
      boards.length
        ? markup`<div class="board-grid">${boards.map(
            (b) => markup`<article class="board-card">
      <a class="board-card-link" href="${boardPath(b.id)}"><span class="board-card-icon" aria-hidden="true">▦</span><h2>${b.name}</h2>
      <p>${b.stages.length} stages · Revision ${b.revision}</p>
      <span class="board-card-stages">${b.stages.map((stage) => markup`<span>${stage.name} ${stage.final && markup`<small>final</small>`}</span>`)}</span><span class="card-arrow" aria-hidden="true">→</span></a>
      ${local && markup`<a class="board-settings-link" href="${boardPath(b.id)}/settings">Board settings</a><button type="button" class="text-button card-rename" data-open="rename-${b.id}" aria-label="Rename ${b.name}">Rename</button>`}
    </article>`,
          )}</div>`
        : markup`<section class="empty-state"><h2>No boards yet</h2><p>Boards you can access will appear here.</p></section>`
    }
    ${pager(url, "offset", 50, boards.length === 50, "Board")}`;
}

export function stageDialog(stage: Stage, id: string) {
  return markup`<dialog id="${id}" class="dialog stage-dialog" aria-label="Stage instructions">
    <div class="dialog-heading"><div><span class="eyebrow">STAGE INSTRUCTIONS</span><h2>${stage.name}</h2></div>${closeDialog}</div>
    <div class="dialog-body"><h3>Work instructions</h3>${stage.prompt ? markdown(stage.prompt) : "No work instructions in the current definition."}
    <h3>New-ticket requirements</h3>${stage.verifier ? markdown(stage.verifier) : "No model verification required."}
    <p class="small muted">Active attempts keep their original instructions.</p></div></dialog>`;
}
function card(t: Ticket) {
  const reason =
    t.hold ||
    (/wait|block/i.test(t.status) && "Waiting for dependencies to close") ||
    (!!t.failures &&
      !t.closed &&
      !t.claim_id &&
      "Retry available after an execution failure");
  return markup`<article class="ticket-card"><a class="ticket-card-link" href="${ticketPath(t.board_id, t.id)}">
    <div class="ticket-card-top"><span class="ticket-id">${t.id.slice(0, 8)}</span>${badge(t)}</div><h3>${t.title}</h3>
    ${reason && markup`<p class="ticket-reason">${reason}</p>`}<div class="ticket-card-footer">
    <span class="worker-name">${t.worker ?? "Revision " + t.revision}</span>${timer(t)}</div></a></article>`;
}

export function board(s: Session, b: Board, url: URL) {
  const base = boardPath(b.id),
    search = [...(url.searchParams.get("q") ?? "")].slice(0, 500).join("");
  const counts = new Map(
    call(s, "stage-counts", { board_id: b.id }).map(({ stage, total }) => [
      stage,
      total,
    ]),
  );
  const selected = b.stages.find(
    (x) => x.name === url.searchParams.get("stage"),
  );
  return markup`<div class="page-heading"><div><span class="eyebrow">BOARD · REVISION ${b.revision}</span><h1>${b.name}</h1>
    <p>Running tickets appear first, followed by the most recently updated tickets.</p></div>
    <div class="heading-actions">
      ${s.role === "owner" && markup`<a class="button secondary" href="${base}/members">Share board</a>`}
      ${!s.readOnly && markup`<a class="button secondary" href="${base}/settings">Settings</a>`}
      <a class="button secondary" href="${base}/activity">Worker activity</a>${refresh}
      ${!s.readOnly && markup`<button class="button primary" type="button" data-open="create-ticket">+ New ticket</button>`}
    </div></div>
    ${auditHeader(b, counts) ?? (b.prompt && markup`<details class="shared-prompt"><summary>Shared board instructions</summary>${markdown(b.prompt)}</details>`)}
    <form class="filter-bar" method="get" action="${base}"><label class="search-field"><span class="sr-only">Search tickets</span>
      <input name="q" value="${search}" placeholder="Search tickets…" maxlength="500"></label>
      <label><span class="sr-only">Filter by stage</span><select name="stage"><option value="">All stages</option>
        ${b.stages.map((x) => markup`<option value="${x.name}" ${selected === x ? "selected" : ""}>${x.name}</option>`)}</select></label>
      <button class="button secondary" type="submit">Filter</button>${(search || selected) && markup`<a class="text-button" href="${base}">Clear</a>`}
      <span class="filter-note">Up to 40 tickets per stage</span></form>
    <div class="kanban-board">${(selected ? [selected] : b.stages).map(
      (stage, i) => {
        const key = "offset_" + stage.name;
        const rows = call(s, "find", {
          board_id: b.id,
          stage: stage.name,
          search,
          board_order: true,
          limit: 41,
          offset: offset(url, key),
        });
        return markup`<section class="kanban-column" data-stage="${stage.name}" aria-labelledby="stage-heading-${i}">
        <header class="column-heading"><button class="stage-title" id="stage-heading-${i}" type="button" data-open="stage-${i}">
          <span class="stage-dot ${stage.final && "final"}"></span><span>${stage.name}${stage.confidential && " · confidential"}</span><span class="stage-info" aria-label="View stage instructions">ⓘ</span></button>
          <span class="column-count" title="Total tickets in this stage">${(counts.get(stage.name) ?? 0).toLocaleString("en-US")}</span></header>
        <p class="column-hint">${stage.final ? "Final stage · tickets are closed" : stage.verifier ? "New tickets are verified" : "Work stage"}</p>
        <div class="ticket-list" tabindex="0" role="region" aria-label="${stage.name} tickets">${rows.length ? rows.slice(0, 40).map(card) : markup`<div class="column-empty">No tickets in this view.</div>`}</div>
        ${pager(url, key, 40, rows.length > 40, stage.name, "column-pagination")}</section>${stageDialog(stage, "stage-" + i)}`;
      },
    )}</div>${!s.readOnly && ticketDialog(b)}`;
}
