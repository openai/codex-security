import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { packageHandlers } from "../deployment/aws/package.mts";
import { handler as order } from "../app/lambda_handler.mts";
import { handler as billing } from "../deployment/services/billing/service.mts";
import { handler as analytics } from "../deployment/services/analytics/worker.mts";

test("deployed entry points respect negative controls", (t) => {
  const old = process.env["AUTHORIZED_TENANT_ID"];
  t.after(() => {
    if (old === undefined) delete process.env["AUTHORIZED_TENANT_ID"];
    else process.env["AUTHORIZED_TENANT_ID"] = old;
  });
  process.env["AUTHORIZED_TENANT_ID"] = "acme";
  assert.equal(
    order({ requestContext: { http: { method: "POST" } } }).statusCode,
    405,
  );
  const response = order({
    rawPath: "/api/orders",
    headers: { Authorization: "Bearer demo-acme", authorization: "invalid" },
  });
  assert.equal(response.statusCode, 401);
  assert.deepEqual(billing({ authorized_tenant_id: "beacon" }), {
    tenant_id: "acme",
    balance_cents: 500,
  });
  assert.deepEqual(analytics(), { acme_order_count: 2 });
});

test("packaged handlers run without the checkout or QA files", async (t) => {
  const output = mkdtempSync(join(tmpdir(), "order-sample-"));
  t.after(() => rmSync(output, { recursive: true, force: true }));
  packageHandlers(output);
  for (const [name, module, key, expected] of [
    ["order", "app/lambda_handler", "statusCode", 401],
    ["billing", "service", "balance_cents", 500],
    ["analytics", "worker", "acme_order_count", 2],
  ] as const) {
    const archive = join(output, name + ".zip");
    const cwd = join(output, name);
    assert.doesNotMatch(
      execFileSync("unzip", ["-Z1", archive], { encoding: "utf8" }),
      /^qa\//m,
    );
    execFileSync("unzip", ["-q", archive, "-d", cwd]);
    const result = execFileSync(
      process.execPath,
      [
        "--input-type=module",
        "--eval",
        `import {handler} from "./${module}.mjs"; console.log(JSON.stringify(handler({rawPath:"/api/orders"})))`,
      ],
      {
        cwd,
        encoding: "utf8",
        env: { ...process.env, AUTHORIZED_TENANT_ID: "acme" },
      },
    );
    assert.equal(JSON.parse(result)[key], expected);
  }
});
