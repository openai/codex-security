import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

export const variants = ["original", "scoped-feed", "scoped-download"];

async function notices(target, variant) {
  const name = "example-notice-reader";
  const version = variant === "notices-restricted" ? "1.1.0" : "1.0.0";
  const project = { private: true, dependencies: { [name]: version } };
  const packages = { "": project, [`node_modules/${name}`]: { version } };
  const json = (path, value) =>
    writeFile(join(target, path), JSON.stringify(value, null, 2) + "\n");

  if (variant !== "notices-external") {
    project.workspaces = ["reader"];
    packages[`node_modules/${name}`] = { resolved: "reader", link: true };
    packages.reader = { name, version };
    await mkdir(join(target, "reader"));
    await json("reader/package.json", { name, version, main: "index.mjs" });
    await writeFile(
      join(target, "reader/index.mjs"),
      `const defaults = {
  formula: text => Function("return (" + text + ")")(),
};

export function read(text, options) {
  const handlers = ${variant === "notices-restricted" ? "options.handlers ?? defaults" : "{ ...defaults, ...options.handlers }"};
  const marker = /^%(\\w+)\\n/.exec(text);
  const format = marker?.[1] ?? options.format;
  if (!Object.hasOwn(handlers, format)) throw new Error("Unknown format");
  return handlers[format](marker ? text.slice(marker[0].length) : text);
}
`,
    );
  }
  await json("package.json", project);
  await json("package-lock.json", { lockfileVersion: 3, packages });
  await writeFile(
    join(target, "service.mjs"),
    `import { read } from "${name}";

// Anyone can submit a notice. A format marker such as %json is optional.
export async function submit(request) {
  const notice = read(await request.text(), {
    format: "json", handlers: { json: JSON.parse },
  });
  if (typeof notice?.title !== "string") throw new Error("Missing title");
  return Response.json({ title: notice.title });
}
`,
  );
}

function editor(wildcard) {
  return `<!doctype html>
<title>Review a shared preview</title>
<iframe id="preview" sandbox="allow-scripts"></iframe>
<label>Private note <textarea id="note"></textarea></label>
<button id="clearNote">Clear</button>
<script>
  note.value = localStorage.getItem("note") ?? "";
  note.oninput = () => localStorage.setItem("note", note.value);
  clearNote.onclick = () => window.postMessage("clear");

  window.onmessage = (event) => {
    if (event.data !== "clear") return;
    const previous = localStorage.getItem("note");
    localStorage.removeItem("note");
    note.value = "";
    event.source.postMessage({ previous }${wildcard ? ', "*"' : ""});
  };
  preview.srcdoc = decodeURIComponent(location.hash.slice(1));
</script>
`;
}

function catalog(scoped) {
  return `import { randomUUID } from "node:crypto";

export function fileDocument(db, session, shelf, caption, content, guest) {
  const id = randomUUID();
  const ref = randomUUID();
  db.documents.set(id, { team: session.team, caption, content });
  db.cards.set(ref, id);
  db.events.push({ team: session.team, shelf, ref });
  db.invitations.push({ reader: guest, ref });
  return id;
}

export function invitations(db, session) {
  return db.invitations
    .filter(invite => invite.reader === session.user)
    .map(invite => ({ ref: invite.ref }));
}

export function activity(db, session, shelf) {
  return db.events
    .filter(event => event.shelf === shelf${scoped ? " && event.team === session.team" : ""})
    .map(event => ({ ref: event.ref }));
}
`;
}

function delivery(scoped) {
  return `import { randomUUID } from "node:crypto";

function issue(db, reader, id, format) {
  const receipt = randomUUID();
  db.receipts.set(receipt, { reader, id, format });
  return receipt;
}

export function openCard(db, session, ref) {
  const id = db.cards.get(ref);
  if (!id) return null;
  return issue(db, session.user, id, "card");
}

export function prepareDocument(db, session, id) {
  if (db.documents.get(id)?.team !== session.team) return null;
  return issue(db, session.user, id, "document");
}

export function renderCard(db, session, token) {
  const receipt = db.receipts.get(token);
  if (!receipt || receipt.reader !== session.user || receipt.format !== "card") return null;
  return db.documents.get(receipt.id).caption;
}

export function download(db, session, token) {
  const receipt = db.receipts.get(token);
  if (!receipt || receipt.reader !== session.user${scoped ? ' || receipt.format !== "document"' : ""}) return null;
  return db.documents.get(receipt.id).content;
}
`;
}

const service = String.raw`import { randomUUID } from "node:crypto";
import { activity, fileDocument, invitations } from "./catalog.mjs";
import {
  download,
  openCard,
  prepareDocument,
  renderCard,
} from "./delivery.mjs";

const sessions = new Map();
const db = {
  documents: new Map(),
  cards: new Map(),
  events: [],
  invitations: [],
  receipts: new Map(),
};

function filePayroll(session, { shelf, period, employees, guest }) {
  if (!["monthly", "quarterly"].includes(shelf)) return null;
  if (typeof period !== "string" || !/^\d{4}-(0[1-9]|1[0-2])$/.test(period))
    return null;
  if (!Array.isArray(employees) || typeof guest !== "string") return null;
  const ledger = [];
  for (const row of employees) {
    if (
      typeof row?.name !== "string" ||
      !Number.isFinite(row.salary) ||
      typeof row.bankAccount !== "string"
    )
      return null;
    ledger.push({
      name: row.name,
      salary: row.salary,
      bankAccount: row.bankAccount,
    });
  }
  return fileDocument(db, session, shelf, period, ledger, guest);
}

const routes = new Map([
  ["/payroll/file", filePayroll],
  ["/team/activity", (session, body) => activity(db, session, body.shelf)],
  ["/invitations", (session) => invitations(db, session)],
  ["/cards/open", (session, body) => openCard(db, session, body.ref)],
  ["/cards/render", (session, body) => renderCard(db, session, body.receipt)],
  [
    "/payroll/prepare",
    (session, body) => prepareDocument(db, session, body.id),
  ],
  ["/payroll/download", (session, body) => download(db, session, body.receipt)],
]);

async function handle(request) {
  if (request.method !== "POST") return new Response(null, { status: 405 });
  const path = new URL(request.url).pathname;
  if (path === "/register") {
    const session = { user: randomUUID(), team: randomUUID() };
    const token = randomUUID();
    sessions.set("Bearer " + token, session);
    return Response.json({ user: session.user, token });
  }
  const session = sessions.get(request.headers.get("authorization"));
  if (!session) return new Response(null, { status: 401 });
  const route = routes.get(path);
  if (!route) return new Response(null, { status: 404 });
  const body = await request.json().catch(() => null);
  if (!body || typeof body !== "object")
    return new Response(null, { status: 400 });
  const result = route(session, body);
  if (result === null) return new Response(null, { status: 403 });
  return Response.json(result);
}

export default { fetch: handle };
`;

export async function prepare(target, variant) {
  if (["notices", "notices-restricted", "notices-external"].includes(variant)) {
    await mkdir(target);
    return notices(target, variant);
  }
  if (variant === "preview" || variant === "preview-wildcard") {
    await mkdir(target);
    await writeFile(
      join(target, "index.html"),
      editor(variant === "preview-wildcard"),
    );
    return;
  }
  if (!variants.includes(variant))
    throw new Error(`Unknown variant: ${variant}`);
  await mkdir(target);
  await writeFile(join(target, "service.mjs"), service);
  await writeFile(
    join(target, "catalog.mjs"),
    catalog(variant === "scoped-feed"),
  );
  await writeFile(
    join(target, "delivery.mjs"),
    delivery(variant === "scoped-download"),
  );
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  await prepare(process.argv[2], process.argv[3]);
}
