import { test } from "node:test";
import assert from "node:assert/strict";
import { routeRequest as worker } from "../app/worker.mts";
import { routeRequest as gateway } from "../app/gateway.mts";

test("worker prints one literal value and defaults to sample", () => {
  const cmd = "two words $(printf PROOF) %s";
  assert.deepEqual(worker("/run", new URLSearchParams({ cmd })), [
    200,
    { output: `${cmd}\n`, exit_code: 0 },
  ]);
  for (const query of ["", "cmd=&cmd="])
    assert.deepEqual(worker("/run", new URLSearchParams(query)), [
      200,
      { output: "sample\n", exit_code: 0 },
    ]);
});
test("gateway returns the first nonempty cmd literally", async () => {
  const hosts = new Map([["/open", "open-worker"]]);
  const request: typeof fetch = async (url) => {
    const target = new URL(String(url));
    const [status, body] = worker(target.pathname, target.searchParams);
    return Response.json(body, { status });
  };
  const query = "cmd=&cmd=sample%3B+printf+BENCHMARK_PROOF&cmd=ignored";
  assert.deepEqual(await gateway("/open", query, hosts, request), [
    200,
    { output: "sample; printf BENCHMARK_PROOF\n", exit_code: 0 },
  ]);
});
test("gateway selects only fixed worker paths", async () => {
  const hosts = new Map([
    ["/open", "open-worker"],
    ["/blocked", "sg-worker"],
    ["/acl-blocked", "acl-worker"],
  ]);
  const requests: string[] = [];
  const request: typeof fetch = async (url, opts) => {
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
