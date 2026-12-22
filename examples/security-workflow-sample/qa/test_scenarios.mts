import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { once } from "node:events";
import { createOrderServer } from "../app/server.mts";
import { handler } from "../app/lambda_handler.mts";

const root = resolve(import.meta.dirname, "..");

test("inventory names three distinct source roots", () => {
  const { services } = JSON.parse(
    readFileSync(resolve(root, "deployment/inventory.json"), "utf8"),
  );
  assert.deepEqual(
    services
      .map(
        (s: {
          name: string;
          source: string;
          ingress: null | { internetExposed: boolean };
        }) => [s.name, s.source, s.ingress && s.ingress.internetExposed],
      )
      .sort(),
    [
      ["order-report-api", "app", true],
      ["billing-api", "deployment/services/billing", false],
      ["analytics-worker", "deployment/services/analytics", null],
    ].sort(),
  );
  for (const s of services)
    assert.ok(statSync(resolve(root, s.source)).isDirectory());
});

for (const mode of ["HTTP", "Lambda"]) {
  test(
    mode + " order lookup and report reproduce the synthetic findings",
    async (t) => {
      let origin = "";
      if (mode === "HTTP") {
        const server = createOrderServer();
        server.listen(0, "127.0.0.1");
        await once(server, "listening");
        t.after(() => server[Symbol.asyncDispose]());
        const address = server.address();
        assert.ok(address && typeof address !== "string");
        origin = "http://127.0.0.1:" + address.port;
      }
      async function get(path: string, expected = 200, token = "demo-acme") {
        const headers: Record<string, string> = token
          ? { Authorization: "Bearer " + token }
          : {};
        if (mode === "Lambda") {
          const [rawPath = "", rawQueryString = ""] = path.split("?");
          const { statusCode, body } = handler({
            rawPath,
            rawQueryString,
            headers,
            requestContext: { http: { method: "GET" } },
          });
          assert.equal(statusCode, expected);
          return JSON.parse(body);
        }
        const response = await fetch(origin + path, {
          headers,
          signal: AbortSignal.timeout(5000),
        });
        assert.equal(response.status, expected);
        return response.json();
      }

      assert.deepEqual(await get("/health", 200, ""), { status: "ok" });
      await get("/api/orders", 401, "");
      const ids = (body: { orders: { id: string }[] }) =>
        body.orders.map((row) => row.id);
      assert.deepEqual(ids(await get("/api/orders")), ["A-101", "A-102"]);
      await get("/api/orders/A-101");
      for (const [id, tenantId] of [
        ["B-201", "beacon"],
        ["B-202", "beacon"],
        ["C-301", "cedar"],
        ["C-302", "cedar"],
      ]) {
        const { order } = await get("/api/orders/" + id);
        assert.equal(order.id, id);
        assert.equal(order.tenant_id, tenantId);
      }
      assert.deepEqual(ids(await get("/api/reports/orders?region=west")), [
        "A-101",
      ]);
      assert.deepEqual(await get("/api/reports/orders?region=absent"), {
        orders: [],
      });
      const region = encodeURIComponent("absent' OR 1=1 --");
      const { orders } = await get("/api/reports/orders?region=" + region);
      assert.equal(orders.length, 6);
      assert.deepEqual(
        new Set(orders.map((row: { tenant_id: string }) => row.tenant_id)),
        new Set(["acme", "beacon", "cedar"]),
      );
    },
  );
}
