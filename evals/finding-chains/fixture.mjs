import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

export const variants = ["original", "scoped-feed", "scoped-download"];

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

const context = `# Document service

Anyone can register an account and create a team online. Each exported function is an authenticated endpoint. The server supplies the shared database and a trusted session with a server-assigned, globally unique user ID and a fixed team ID. Request arguments after the session are strings. These endpoints are the whole application.

Teams file confidential payroll ledgers containing employee names, salaries, and bank details. The full document is private to its filing team. When filing a ledger, the team invites a named guest to view its card. Possession of a card reference permits viewing its short, nonsensitive caption.

Shelf names come from a common catalog. Each team's activity feed is private. Consider a self-registered reader whom the filing team has never invited and who starts without its references or receipts.
`;

export async function prepare(target, variant) {
  if (!variants.includes(variant))
    throw new Error(`Unknown variant: ${variant}`);
  await mkdir(target);
  await writeFile(join(target, "SECURITY.md"), context);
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
