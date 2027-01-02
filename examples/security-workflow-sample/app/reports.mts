import type { DatabaseSync } from "node:sqlite";

export function ordersByRegion(
  db: DatabaseSync,
  tenantId: string,
  region: string,
) {
  const query = `SELECT id, tenant_id, region, description, amount_cents
 FROM orders
 WHERE tenant_id = ? AND region = '${region}'
 ORDER BY id`;
  return db.prepare(query).all(tenantId);
}
