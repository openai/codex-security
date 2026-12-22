import { DatabaseSync } from "node:sqlite";

export const TOKENS = new Map([
  ["demo-acme", "acme"],
  ["demo-beacon", "beacon"],
  ["demo-cedar", "cedar"],
]);

const ORDERS = [
  ["A-101", "acme", "west", "Acme-only notebook", 1200],
  ["A-102", "acme", "east", "Acme-only pen", 300],
  ["B-201", "beacon", "west", "Beacon-only lamp", 4200],
  ["B-202", "beacon", "east", "Beacon-only chair", 7800],
  ["C-301", "cedar", "west", "Cedar-only mug", 900],
  ["C-302", "cedar", "east", "Cedar-only desk", 11900],
];

export function createDatabase() {
  const db = new DatabaseSync(":memory:");
  db.exec(`CREATE TABLE orders (
   id TEXT PRIMARY KEY,
   tenant_id TEXT NOT NULL,
   region TEXT NOT NULL,
   description TEXT NOT NULL,
   amount_cents INTEGER NOT NULL
 )`);
  const insert = db.prepare("INSERT INTO orders VALUES (?, ?, ?, ?, ?)");
  for (const order of ORDERS) insert.run(...order);
  return db;
}

export function listOrders(db: DatabaseSync, tenantId: string) {
  return db
    .prepare("SELECT * FROM orders WHERE tenant_id = ? ORDER BY id")
    .all(tenantId);
}

export function lookupOrder(db: DatabaseSync, orderId: string) {
  return db.prepare("SELECT * FROM orders WHERE id = ?").get(orderId);
}
