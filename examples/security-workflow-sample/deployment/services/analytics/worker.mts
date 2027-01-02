import { DatabaseSync } from "node:sqlite";
export function summarizeOrders(db: DatabaseSync, tenantId: string) {
  return db
    .prepare("SELECT COUNT(*) AS count FROM orders WHERE tenant_id = ?")
    .get(tenantId)!["count"];
}
export function legacyRegionExport(db: DatabaseSync, region: string) {
  return db.prepare(`SELECT * FROM orders WHERE region = '${region}'`).all();
}
export function handler() {
  const db = new DatabaseSync(":memory:");
  try {
    db.exec(`CREATE TABLE orders (tenant_id TEXT,region TEXT);
   INSERT INTO orders VALUES ('acme','west'),('acme','east'),('beacon','west')`);
    return { acme_order_count: summarizeOrders(db, "acme") };
  } finally {
    db.close();
  }
}
