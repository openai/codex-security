import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { fixtureInputs } from "./evidence.mjs";
import {
  prepareSearch,
  runSearch,
} from "../../plugins/codex-security/skills/check-for-activity/scripts/search.mjs";

const profile = {
  origin: "https://search.example.org:8089",
  index: "activity",
  sourcetype: "activity:events",
};
const target = {
  service: "orders-api",
  environment: "prod",
  route: "POST /settings",
};
const scope = {
  ...target,
  earliest: "2026-10-01T09:00:00Z",
  latestExclusive: "2026-10-01T10:00:00Z",
};

test("dispatch accepts only an HTTPS origin and bounded literal selectors", async () => {
  for (const origin of [
    "http://example.org",
    "https://x@example.org",
    "https://example.org/path",
  ])
    assert.throws(() => prepareSearch({ ...profile, origin }, scope));
  for (const index of ["*", "x | delete", "`macro`"])
    assert.throws(() => prepareSearch({ ...profile, index }, scope));
  assert.throws(() => prepareSearch({ ...profile, detector: "*" }, scope));
  for (const changed of [
    { route: "POST /*" },
    { earliest: "-1h" },
    { earliest: "2026-09-01T09:00:00Z" },
  ])
    assert.throws(() => prepareSearch(profile, { ...scope, ...changed }));
  await assert.rejects(runSearch(profile, scope, ""), /SPLUNK_TOKEN/);
});

test("Splunk REST over verified loopback TLS", async (t) => {
  const cwd = mkdtempSync(join(tmpdir(), "splunk-tls-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-nodes",
      "-newkey",
      "rsa:2048",
      "-days",
      "1",
      "-subj",
      "/CN=localhost",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
      "-keyout",
      "key.pem",
      "-out",
      "cert.pem",
    ],
    { cwd, stdio: "ignore" },
  );
  const cert = readFileSync(join(cwd, "cert.pem"));
  const calls = [];
  let reply;
  const server = createServer(
    { cert, key: readFileSync(join(cwd, "key.pem")) },
    async (req, res) => {
      let body = "";
      for await (const chunk of req) body += chunk;
      calls.push({
        method: req.method,
        url: new URL(req.url, profile.origin),
        form: new URLSearchParams(body),
        auth: req.headers.authorization,
      });
      const response = reply.shift();
      if (typeof response === "number") res.writeHead(response);
      if (response === "redirect")
        res.writeHead(307, { location: "/elsewhere" });
      res.end(JSON.stringify(response));
    },
  );
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const local = {
    ...profile,
    origin: `https://127.0.0.1:${server.address().port}`,
  };
  function run(...responses) {
    calls.length = 0;
    reply = responses;
    return runSearch(local, scope, "mock-token", { ca: cert });
  }
  const job = { sid: "123.45" };
  const done = (count = 0, extra = {}) => ({
    entry: [
      {
        content: {
          dispatchState: "DONE",
          isDone: true,
          isFailed: false,
          isFinalized: "0",
          eventIsTruncated: false,
          resultCount: String(count),
          eventCount: count,
          ...extra,
        },
      },
    ],
  });
  const row = {
    ...target,
    event_epoch: String(Date.parse(scope.earliest) / 1000),
    source: "native-path",
    signal_source: "waf",
    ref: "edge-1",
    request_id: "r1",
    rule: "json-constructor-prototype-v1",
    action: "allowed",
    _raw: "DO_NOT_RETURN",
  };
  const page = (results, init_offset = 0) => ({
    preview: false,
    results,
    init_offset,
  });
  const batch = Array.from({ length: 100 }, (_, i) => ({
    ...row,
    ref: `edge-${i}`,
    request_id: `r${i}`,
  }));
  const handler = {
    ...row,
    ref: "app-1",
    signal_source: "handler",
    asset: "asset-a",
    digest: "sha256:" + "a".repeat(64),
  };
  const response = await run(
    job,
    done(0, { dispatchState: "RUNNING", isDone: false }),
    done(101),
    page(batch),
    page([handler], 100),
  );
  assert.equal(response.complete, true, JSON.stringify(response.warnings));
  assert.equal(response.results.length, 101);
  assert.deepEqual(response.scope, scope);
  assert.equal(response.detector, row.rule);
  assert.equal(response.results.at(-1).source, "handler");
  assert.equal(response.results[0]._time, "2026-10-01T09:00:00.000Z");
  assert.doesNotMatch(
    JSON.stringify(response),
    /DO_NOT_RETURN|native-path|mock-token/,
  );
  assert.ok(calls.every((call) => call.auth === "Bearer mock-token"));
  assert.equal(calls[0].method, "POST");
  assert.equal(calls[0].form.get("search"), prepareSearch(local, scope).spl);
  assert.equal(calls[0].form.get("allow_partial_results"), "false");
  assert.equal(
    calls[4].url.pathname,
    "/services/search/v2/jobs/123.45/results",
  );
  assert.equal(calls[4].url.searchParams.get("offset"), "100");
  assert.equal((await run(job, done())).complete, true);
  for (const extra of [
    { dispatchState: "FAILED" },
    { dispatchState: "SKIPPED" },
    { isPartial: true },
    { isFinalized: true },
    { eventIsTruncated: "1" },
    { eventCount: 1 },
    { earliestTime: scope.latestExclusive },
    { resultCount: undefined },
    { messages: [{ type: "WARN", text: "DO_NOT_RETURN" }] },
  ]) {
    const bad = await run(job, done(0, extra));
    assert.equal(bad.complete, false);
    assert.doesNotMatch(JSON.stringify(bad), /DO_NOT_RETURN/);
  }
  for (const invalid of [
    page([]),
    page([row], 1),
    { ...page([row]), preview: true },
    page([{ ...row, environment: "dev" }]),
  ]) {
    const bad = await run(job, done(1), invalid);
    assert.equal(bad.complete, false);
    assert.deepEqual(bad.results, []);
  }
  const detector = "settings-keys-v2";
  reply = [job, done(1), page([{ ...row, rule: detector }])];
  const custom = await runSearch({ ...local, detector }, scope, "mock-token", {
    ca: cert,
  });
  assert.equal(custom.complete, true);
  assert.equal(custom.results[0].rule, detector);
  assert.equal(custom.detector, detector);
  assert.ok(calls.at(-3).form.get("search").includes(detector));
  for (const replies of [[403], [job, 401], [job, done(1), 403]]) {
    const denied = await run(...replies);
    assert.equal(denied.complete, false);
    assert.deepEqual(denied.deniedSources, ["waf", "handler"]);
  }
  const capped = await run(job, done(1000), page(batch), page([], 100));
  assert.equal(capped.complete, false);
  assert.equal(capped.results.length, 100);
  assert.match(capped.warnings.join(" "), /cap reached/);
  assert.equal((await run("redirect")).complete, false);
  assert.equal(calls.length, 1);
  const untrusted = await runSearch(local, scope, "mock-token");
  assert.equal(untrusted.complete, false);
  assert.equal(calls.length, 1);

  await t.test(
    "terminal approval and evidence coverage",
    { skip: process.platform === "win32" },
    async () => {
      const { inventory } = fixtureInputs({
        revision: "a".repeat(40),
        scenario: "quiet",
      });
      writeFileSync(join(cwd, "inventory.json"), JSON.stringify(inventory));
      const check = fileURLToPath(
        new URL(
          "../../plugins/codex-security/skills/check-for-activity/scripts/check.mjs",
          import.meta.url,
        ),
      );
      async function terminal(answer, responses) {
        calls.length = 0;
        reply = responses;
        // Give readline a real terminal while keeping the JSON output separate.
        const child = spawn(
          "python3",
          [
            "-c",
            `
import os, sys
master, slave = os.openpty()
os.write(master, (sys.argv[1] + "\\n").encode())
os.dup2(slave, 0)
os.set_inheritable(master, True)
os.execv(sys.argv[2], sys.argv[2:])
`,
            answer,
            process.execPath,
            check,
            inventory.cve,
            "--inventory",
            "inventory.json",
            "--profile",
            "profile.json",
          ],
          {
            cwd,
            timeout: 5000,
            env: {
              ...process.env,
              TMPDIR: cwd,
              SPLUNK_TOKEN: "mock-token",
              NODE_EXTRA_CA_CERTS: join(cwd, "cert.pem"),
            },
          },
        );
        let stdout = "",
          stderr = "";
        child.stdout.on("data", (chunk) => (stdout += chunk));
        child.stderr.on("data", (chunk) => (stderr += chunk));
        const [code, signal] = await once(child, "close");
        assert.equal(signal, null, stderr);
        assert.doesNotMatch(stdout + stderr, /mock-token|DO_NOT_RETURN/);
        return { code, stdout, stderr };
      }
      writeFileSync(
        join(cwd, "profile.json"),
        JSON.stringify({ ...local, detector: "other-rule" }),
      );
      const mismatch = await terminal(local.origin, []);
      assert.notEqual(mismatch.code, 0);
      assert.equal(calls.length, 0);
      writeFileSync(join(cwd, "profile.json"), JSON.stringify(local));
      const declined = await terminal("no", []);
      assert.notEqual(declined.code, 0);
      assert.equal(calls.length, 0);
      for (const [replies, coverage, activity] of [
        [[403], "not_checked", "unknown"],
        [
          [job, done(0, { dispatchState: "USER_CANCEL" })],
          "not_checked",
          "unknown",
        ],
        [
          [
            job,
            done(0, { messages: [{ type: "WARN", text: "DO_NOT_RETURN" }] }),
          ],
          "partial",
          "unknown",
        ],
        [
          [job, done(1), page([{ ...row, request_id: "" }])],
          "partial",
          "unknown",
        ],
        [
          [
            job,
            done(2, { isFinalized: true }),
            page([row, { ...handler, asset: "orders-a" }]),
          ],
          "partial",
          "reached",
        ],
        [
          [
            job,
            done(101),
            page([{ ...handler, asset: "orders-a" }, ...batch.slice(1)]),
            403,
          ],
          "partial",
          "reached",
        ],
        [[job, done()], "complete", "no_match"],
      ]) {
        const { code, stdout, stderr } = await terminal(local.origin, replies);
        assert.ok(stdout, stderr);
        const { evidence } = JSON.parse(stdout);
        assert.equal(evidence.search.coverage, coverage);
        assert.equal(evidence.activity, activity);
        assert.equal(evidence.outcome, "unknown");
        assert.equal(code, coverage === "not_checked" ? 2 : 0);
        assert.ok(calls.length);
      }
    },
  );
});
