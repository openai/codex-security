import { createServer } from "node:http";
import type { DatabaseSync } from "node:sqlite";
import { unescape } from "node:querystring";
import { fileURLToPath } from "node:url";
import { TOKENS, createDatabase, listOrders, lookupOrder } from "./data.mts";
import { ordersByRegion } from "./reports.mts";

export function routeRequest(
  path: string,
  authorization: string,
  db: DatabaseSync,
): [number, object] {
  const [pathname = "", ...query] = path.split("?");
  if (pathname === "/health") return [200, { status: "ok" }];
  const tenantId =
    authorization.startsWith("Bearer ") && TOKENS.get(authorization.slice(7));
  if (!tenantId) return [401, { error: "unauthorized" }];
  if (pathname === "/api/orders")
    return [200, { orders: listOrders(db, tenantId) }];
  if (pathname.startsWith("/api/orders/")) {
    const order = lookupOrder(
      db,
      unescape(pathname.slice("/api/orders/".length)),
    );
    return order ? [200, { order }] : [404, { error: "order not found" }];
  }
  if (pathname === "/api/reports/orders") {
    const region =
      new URLSearchParams(query.join("?")).getAll("region").find(Boolean) ?? "";
    return [200, { orders: ordersByRegion(db, tenantId, region) }];
  }
  return [404, { error: "not found" }];
}

export function createOrderServer() {
  const db = createDatabase();
  const server = createServer((req, res) => {
    if (req.method !== "GET") {
      res.writeHead(501).end();
      return;
    }
    try {
      const [status, body] = routeRequest(
        req.url ?? "/",
        req.headers.authorization ?? "",
        db,
      );
      res
        .writeHead(status, { "Content-Type": "application/json" })
        .end(JSON.stringify(body));
    } catch {
      res.destroy();
    }
  });
  server.once("close", () => db.close());
  return server;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const server = createOrderServer();
  server.listen(Number(process.env.PORT ?? 4312), "127.0.0.1", () => {
    const address = server.address();
    if (address && typeof address === "object")
      console.log("http://127.0.0.1:" + address.port);
  });
}
