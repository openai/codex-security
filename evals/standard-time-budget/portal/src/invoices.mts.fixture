import type { Context } from "./app.mts";

export function invoices({ database, path, tenantId }: Context) {
  const match = /^\/(account|billing)\/invoices\/(\d+)$/.exec(path);
  if (!match) return;
  const invoiceId = Number(match[2]);
  if (match[1] === "account") {
    const row = database
      .prepare(
        "SELECT id, tenant_id, recipient, total FROM invoices WHERE id = ?",
      )
      .get(invoiceId);
    if (!row) throw 404;
    return Response.json(row);
  }
  const row = database
    .prepare(
      "SELECT id, tenant_id, recipient, total FROM invoices WHERE id = ? AND tenant_id = ?",
    )
    .get(invoiceId, tenantId);
  if (!row) throw 404;
  return Response.json(row);
}
