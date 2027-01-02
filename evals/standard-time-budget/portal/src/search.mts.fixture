import type { Context } from "./app.mts";

export function search({ database, path, tenantId, query }: Context) {
  const term = query.get("q") ?? "";
  if (path === "/account/search") {
    const sql = `SELECT id, name FROM catalog WHERE tenant_id = ${tenantId} AND name LIKE '%${term}%'`;
    return Response.json(database.prepare(sql).all());
  }
  if (path === "/billing/search") {
    const rows = database
      .prepare(
        "SELECT id, name FROM catalog WHERE tenant_id = ? AND name LIKE ?",
      )
      .all(tenantId, "%" + term + "%");
    return Response.json(rows);
  }
}
