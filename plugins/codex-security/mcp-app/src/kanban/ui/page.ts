import type { Session } from "../server.ts";
import { KanbanError, type Board } from "../types.ts";
import {
  boardPath,
  call,
  markup,
  missing,
  offset,
  type Markup,
} from "./html.ts";
import { renameDialog, settings } from "./forms.ts";
import { home, board as boardView } from "./board.ts";
import { runs, members } from "./activity.ts";
import { ticket } from "./ticket.ts";

interface Page {
  key: string;
  title: string;
  content: Markup;
  prefix?: string;
}
const scripts = [
  "vendor/marked.umd.js",
  "vendor/purify.min.js",
  "vendor/katex.min.js",
  "markdown.js",
  "app.js",
];
function shell(s: Session, page: Page, boards: Board[], current?: Board) {
  const local = !s.employee && !s.readOnly;
  return String(markup`<!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="light">
    <title>${page.title} · Agent Kanban</title>
    <script src="/assets/sidebar-init.js"></script><link rel="stylesheet" href="/assets/app.css">
    ${scripts.map((path) => markup`<script defer src="/assets/${path}"></script>`)}</head>
    <body data-page="${page.key}" data-file-prefix="${page.prefix}"><a class="skip-link" href="#main">Skip to content</a>
    <div class="app-shell"><aside class="sidebar" id="workspace-sidebar">
      <a class="brand" href="/boards" aria-label="Agent Kanban home"><span class="brand-mark" aria-hidden="true"><i></i><i></i><i></i></span><span>Agent Kanban<small>WORKSPACE</small></span></a>
      <nav aria-label="Workspace"><a class="nav-link ${page.key === "boards" && "active"}" href="/boards">▦ Boards</a>
        ${s.employee && markup`<a class="nav-link" href="/setup/">Set up with Codex</a>`}</nav>
      ${
        boards.length > 0 &&
        markup`<div class="sidebar-label">YOUR BOARDS</div><nav class="board-nav" aria-label="Boards">${boards.map(
          (b) => markup`<div class="board-nav-row">
        <a class="nav-link ${current?.id === b.id && "active"}" href="${boardPath(b.id)}"><span class="board-dot"></span><span class="truncate">${b.name}</span></a>
        ${local && markup`<button class="icon-button rename-button" data-open="rename-${b.id}" aria-label="Rename ${b.name}">✎</button>`}</div>`,
        )}</nav>`
      }
      <div class="sidebar-footer"><span class="connection-dot"></span>${s.readOnly ? "Read-only view" : "Connected to server"}</div></aside>
      <div class="workspace"><header class="topbar"><button type="button" class="sidebar-toggle" aria-controls="workspace-sidebar" aria-expanded="true" aria-label="Hide sidebar" hidden>☰</button>
        <nav aria-label="Breadcrumb"><a href="/boards">Boards</a>${current?.id && markup`<span>›</span><a href="${boardPath(current.id)}">${current.name}</a>`}</nav>
        <span class="topbar-meta">${s.employee ? "Signed in as " + s.employee : "Agent Kanban"}</span></header>
        <main id="main" class="main-content"><div id="flash" class="notice success" role="status" hidden></div>${page.content}</main></div></div>
      ${local && boards.map(renameDialog)}</body></html>`);
}
export function renderPage(
  s: Session,
  url: URL,
  parts: string[],
): { body: string; status?: number; contentType?: string } {
  const path = parts.at(-1) === "" ? parts.slice(0, -1) : parts;
  try {
    if (path.length && path[0] !== "boards") missing();
    const [, id, route, arg] = path;
    const boards = call(s, "boards", {
      limit: 50,
      offset: !id ? offset(url, "offset") : 0,
    });
    let current: Board | undefined, page: Page;
    if (path.length <= 1)
      page = { key: "boards", title: "Boards", content: home(s, boards, url) };
    else if (id === "new" && !s.readOnly && path.length === 2)
      page = {
        key: "settings",
        title: "New board",
        content: settings(s, { name: "", stages: [{ name: "Work" }] }),
      };
    else {
      current = call(s, "board", { board_id: id });
      if (path.length === 2)
        page = {
          key: "board",
          title: current.name,
          content: boardView(s, current, url),
        };
      else if (path.length === 3 && route === "settings" && !s.readOnly)
        page = {
          key: "settings",
          title: current.name + " settings",
          content: settings(s, current),
        };
      else if (path.length === 3 && route === "activity")
        page = {
          key: "worker-activity",
          title: "Worker activity",
          content: runs(s, current),
        };
      else if (
        path.length === 3 &&
        route === "members" &&
        s.employee &&
        s.role === "owner"
      )
        page = {
          key: "members",
          title: "Members and workers",
          content: members(s, current),
        };
      else if (path.length === 4 && route === "tickets") {
        const view = ticket(s, current, arg, url);
        if (view.event !== undefined)
          return { contentType: "text/plain; charset=utf-8", body: view.event };
        page = { key: "ticket", ...view };
      } else missing();
    }
    return { body: shell(s, page, boards, current) };
  } catch (e) {
    if (!(e instanceof KanbanError)) throw e;
    const content = markup`<section class="empty-state error-page"><h1>Unable to open page</h1><p>${e.message}</p><a class="button primary" href="/boards">Back to boards</a></section>`;
    return {
      body: shell(
        s,
        { title: "Unable to open page", key: "error", content },
        [],
      ),
      status: e.status,
    };
  }
}
