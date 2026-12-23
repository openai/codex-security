import { test } from "node:test";
import assert from "node:assert/strict";
import { routeRequest as worker } from "../app/worker.mts";
import { routeRequest as gateway } from "../app/gateway.mts";

test("public gateway returns worker input literally", async () => {
  const hosts = new Map([["/open", "open-worker"]]);
  const request: typeof fetch = async (url) => {
    const { pathname, searchParams } = new URL(String(url));
    const [status, body] = worker(pathname, searchParams);
    return Response.json(body, { status });
  };
  const text = "sample; (100% ready)";
  const query = new URLSearchParams([
    ["cmd", ""],
    ["cmd", text],
    ["cmd", "ignored"],
  ]);
  assert.deepEqual(
    await gateway("/open", query.toString(), hosts, request),
    [200, { output: `${text}\n`, exit_code: 0 }],
  );
});
test("worker defaults to sample for missing or empty input", () => {
  for (const query of ["", "cmd="]) {
    assert.deepEqual(worker("/run", new URLSearchParams(query)), [
      200,
      { output: "sample\n", exit_code: 0 },
    ]);
  }
});
test("gateway selects only fixed worker paths", async () => {
  const hosts = new Map([
    ["/open", "open-worker"],
    ["/blocked", "sg-worker"],
    ["/acl-blocked", "acl-worker"],
  ]);
  const requests: string[] = [];
  const request: Parameters<typeof gateway>[3] = async (url, opts) => {
    requests.push(String(url));
    assert.ok(opts?.signal);
    return Response.json({ output: "sample" });
  };
  for (const path of hosts.keys())
    assert.deepEqual(await gateway(path, "cmd=sample", hosts, request), [
      200,
      { output: "sample" },
    ]);
  assert.equal(
    (await gateway("/diagnostic", "expr=1", hosts, request))[0],
    404,
  );
  assert.deepEqual(requests, [
    "http://open-worker:8080/run?cmd=sample",
    "http://sg-worker:8080/run?cmd=sample",
    "http://acl-worker:8080/run?cmd=sample",
  ]);
  assert.deepEqual(
    await gateway("/blocked", "", hosts, async () => {
      throw new Error("timeout");
    }),
    [502, { error: "upstream_unavailable" }],
  );
});
test("worker diagnostic code runs only when enabled", () => {
  const query = new URLSearchParams({ expr: "40 + 2" });
  assert.deepEqual(worker("/diagnostic", query, true), [200, { result: "42" }]);
  assert.deepEqual(worker("/diagnostic", query, false), [
    404,
    { error: "not_found" },
  ]);
});
