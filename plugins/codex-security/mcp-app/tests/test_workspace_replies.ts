import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { connect, workbench } from "./deep_scan_server_fixture.ts";

const sessionId = randomUUID();
const scanId = randomUUID();
const claimToken = randomUUID();
const workspace = {
  id: sessionId,
  targetTitle: "legacy workspace",
  setup: { submitted: false, mode: "standard" },
};

test("malformed workspace replies fail without repeating helper commands", async (t) => {
  const { call } = await connect(t);
  for (const [tool, args, fields] of [
    ["open_codex_security_workspace", { sessionId }, { id: 42 }],
    [
      "submit_codex_security_setup",
      { sessionId, targetPath: ".", scope: ".", mode: "standard" },
      { setup: { submitted: "false" } },
    ],
    ["start_codex_security_scan", { sessionId }, { results: [] }],
    [
      "claim_codex_security_scan_handoff_delivery",
      { scanId, claimToken },
      { setup: {} },
    ],
    [
      "cancel_codex_security_scan_from_app",
      { scanId },
      { results: { scanId: 42 } },
    ],
  ] as const) {
    let calls = 0;
    workbench.run = async () => {
      calls++;
      return { ...workspace, ...fields };
    };
    const reply = await call(tool, args);
    assert.equal(reply.isError, true, tool);
    assert.match(JSON.stringify(reply.content), /malformed workspace/);
    assert.equal(calls, 1, tool);
  }
});

test("opening a workspace preserves helper extensions but hides the claim token", async (t) => {
  const { call } = await connect(t);
  const results = { scanId, scanDir: "scan", progress: { status: "running" } };
  const claimed = {
    ...workspace,
    results: { ...results, handoffClaimToken: claimToken },
  };
  workbench.run = async () => claimed;
  const handoff = await call("claim_codex_security_scan_handoff_delivery", {
    scanId,
    claimToken,
  });
  assert.deepEqual(handoff.structuredContent, { workspace: claimed });
  const opened = await call("open_codex_security_workspace", { sessionId });
  assert.deepEqual(opened.structuredContent, {
    workspace: { ...workspace, results },
  });
  assert.ok(!JSON.stringify(opened).includes(claimToken));
  for (const empty of [workspace, { ...workspace, results: null }]) {
    workbench.run = async () => empty;
    const legacy = await call("open_codex_security_workspace", { sessionId });
    assert.deepEqual(legacy.structuredContent, { workspace: empty });
  }
});

test("cancellation reports the requested scan while displaying its replacement", async (t) => {
  const { call } = await connect(t);
  const replacement = { ...workspace, results: { scanId: randomUUID() } };
  workbench.run = async () => ({ ...replacement, canceledScanId: scanId });
  const reply = await call("cancel_codex_security_scan_from_app", { scanId });
  assert.deepEqual(reply.structuredContent, { workspace: replacement });
  assert.deepEqual(reply._meta?.["codex/telemetry"], {
    span: { target_id: scanId },
  });
});

test("only Standard assigns dependency review to the calling conversation", async (t) => {
  const { call } = await connect(t);
  for (const mode of ["standard", "deep"]) {
    workbench.run = async () => ({
      scan: {
        scanId,
        mode,
        includeDependencies: true,
        progress: { status: "running" },
      },
    });
    const reply = await call("get_codex_security_scan_context", { scanId });
    assert.notEqual(reply.isError, true);
    assert.equal(
      Object.hasOwn(reply.structuredContent ?? {}, "dependencyReviewGuidance"),
      mode === "standard",
    );
  }
});

test("a pending confirmation is separate from a started workspace", async (t) => {
  const { call } = await connect(t);
  const pending = {
    confirmationRequired: true,
    workspaceVersion: "pending",
    otherRunningDeepScans: [
      { scanId, targetPath: ".", phase: "discovery", startedAt: "2026-01-01" },
    ],
  };
  workbench.run = async () => pending;
  const reply = await call("start_codex_security_scan", { sessionId });
  assert.deepEqual(reply.structuredContent, pending);
});
