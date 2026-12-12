#!/usr/bin/env node
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { appendFile, writeFile } from "node:fs/promises";
import { basename, join } from "node:path";
import { createInterface } from "node:readline";
import { readOnlyProfile } from "./package-environment.mjs";
import { startRpc } from "./package-rpc.mjs";
import { parse } from "./package-toml.cjs";

try {
  await run();
  process.exit(0);
} catch (error) {
  await trace({ phase: "fixture-error", error: error.stack });
  console.error(error);
  process.exit(1);
}

async function trace(event) {
  await appendFile(
    process.env.PACKAGE_DEEP_TRACE,
    `${JSON.stringify({ ...event, python: process.env.PYTHON })}\n`,
  );
}

async function appServer(overrides) {
  const threadId = "package-sdk-owner";
  const path = join(process.env.CODEX_HOME, threadId + ".jsonl");
  const config = parse(
    overrides
      .filter((override) =>
        /^(?:default_permissions=|permissions\.)/u.test(override),
      )
      .join("\n"),
  );
  const replies = {
    initialize: { userAgent: "package-fixture" },
    "config/read": { config, origins: {}, layers: null },
    "permissionProfile/list": {
      data: [
        {
          id: "codex_security_deep_scan_worker",
          description: null,
          allowed: true,
        },
      ],
      nextCursor: null,
    },
    "account/read": { account: null, requiresOpenaiAuth: true },
    "thread/start": {
      thread: { id: threadId, path },
      model: "gpt-5.5",
      reasoningEffort: "high",
    },
    "thread/inject_items": {},
  };
  for await (const line of createInterface({ input: process.stdin })) {
    const { id, method, params } = JSON.parse(line);
    if (id === undefined) continue;
    assert.ok(
      Object.hasOwn(replies, method),
      "Unexpected app-server method " + method,
    );
    if (method === "permissionProfile/list") {
      await trace({ phase: "preflight", cwd: params.cwd });
    }
    if (method === "thread/start") {
      assert.equal(params.threadSource, "security_scan");
      assert.equal(params.ephemeral, false);
    }
    if (method === "thread/inject_items") {
      assert.equal(params.threadId, threadId);
      assert.equal(params.items[0].role, "user");
      const turn = {
        type: "turn_context",
        payload: { permission_profile: readOnlyProfile },
      };
      await writeFile(path, JSON.stringify(turn) + "\n", { mode: 0o600 });
    }
    send({ jsonrpc: "2.0", id, result: replies[method] });
  }
}

async function run() {
  const args = process.argv.slice(2);
  const overrides = [];
  for (let index = 0; index < args.length; index++) {
    if (args[index] === "-c" || args[index] === "--config")
      overrides.push(args[++index]);
  }
  if (args.includes("app-server")) {
    return appServer(overrides);
  }
  for await (const _ of process.stdin) {
    /* Drain the prompt. */
  }
  const config = parse(overrides.join("\n"));
  if (args.includes("--output-schema")) {
    // The comparison leaves the two independently fixable reads separate.
    await trace({ phase: "compare" });
    send({ type: "thread.started", thread_id: "comparison" });
    send({
      type: "item.completed",
      item: {
        id: "reply",
        type: "agent_message",
        text: JSON.stringify({ uncertain: [0, 1], defects: [] }),
      },
    });
    finishTurn();
    return;
  }
  const artifacts = config.mcp_servers.cs_artifacts;
  const env = artifacts.env;
  const root = env.CODEX_SECURITY_ARTIFACT_ROOT;
  assert.ok(root, "The real worker must supply its bound artifact root.");
  assert.equal(config.mcp_servers["codex-security"].enabled, false);
  assert.notEqual(artifacts.enabled, false);
  assert.equal(config.default_permissions, "codex_security_deep_scan_worker");
  assert.deepEqual(
    JSON.parse(
      JSON.stringify(config.permissions.codex_security_deep_scan_worker),
    ),
    {
      extends: ":read-only",
      filesystem: {
        ":root": "read",
        [join(
          process.env.CODEX_SECURITY_STATE_DIR,
          "codex-home",
          "worker-usage",
          env.CODEX_SECURITY_SCAN_ID,
        )]: { ".": "deny" },
      },
      network: { enabled: false },
    },
  );
  assert.equal(env.CODEX_SECURITY_ARTIFACT_LAYOUT, "worker");
  const worker = basename(join(root, ".."));
  const hold = process.env.PACKAGE_DEEP_HOLD;
  const threadId = "package-" + worker;
  send({ type: "thread.started", thread_id: threadId });
  if (worker === "discovery-0002" && hold && existsSync(hold)) {
    await trace({ phase: "held", cwd: args[args.indexOf("--cd") + 1] });
    await writeFile(hold, "held");
    await new Promise(() => setInterval(() => {}, 1_000));
  }
  const file = worker === "discovery-0001" ? "account.py" : "tenant.py";
  const server = await startRpc(artifacts.command, artifacts.args, {
    cwd: root,
    env: { ...process.env, ...env },
  });
  let complete = true;
  try {
    const draft = {
      scanId: env.CODEX_SECURITY_SCAN_ID,
      findings: hold ? [finding(file)] : [],
      reviewState: {
        surfaces: [],
        explicitExclusions: [],
        deferred: [],
      },
    };
    const marker = process.env.PACKAGE_DEEP_EMPTY_ONCE;
    if (marker && !existsSync(marker)) {
      await writeFile(marker, "process completed without a final artifact");
      complete = false;
    } else {
      await server.call("record_codex_security_scan_draft", {
        ...draft,
        complete: false,
      });
      await server.call("record_codex_security_scan_draft", {
        ...draft,
        complete: true,
      });
    }
    await trace({
      phase: "worker",
      cwd: args[args.indexOf("--cd") + 1],
      complete,
      threadId,
      scanId: env.CODEX_SECURITY_SCAN_ID,
      target: {
        targetId: process.env.CODEX_SECURITY_TARGET_ID,
        displayName: process.env.CODEX_SECURITY_TARGET_DISPLAY_NAME,
        kind: process.env.CODEX_SECURITY_TARGET_KIND,
        revision: process.env.CODEX_SECURITY_TARGET_REVISION,
        snapshotDigest: process.env.CODEX_SECURITY_TARGET_SNAPSHOT_DIGEST,
      },
      home: process.env.CODEX_HOME,
      hasApiKey: process.env.CODEX_API_KEY === "synthetic-package-deep-key",
      root,
      args,
    });
    finishTurn();
  } finally {
    await server.close();
  }
}

function send(message) {
  console.log(JSON.stringify(message));
}

function finishTurn() {
  send({
    type: "turn.completed",
    usage: { input_tokens: 1, cached_input_tokens: 0, output_tokens: 1 },
  });
}

function finding(path) {
  return {
    ruleId: "unsafe-read",
    title: "Arbitrary read in " + path,
    summary: "A request selects the file to open.",
    severity: { level: "high" },
    confidence: { level: "high", rationale: "Direct source trace." },
    taxonomy: { category: "path-traversal", cwe: ["CWE-22"] },
    locations: [{ path, startLine: 1, endLine: 1 }],
    codeEvidence: [
      {
        id: "read",
        label: "File read",
        path,
        startLine: 1,
        code: "def read(path): return open(path).read()",
        explanation: "The caller’s path is opened directly.",
      },
    ],
    rootCause:
      "The read function accepts paths outside the intended directory.",
    attackPath: { dataflow: "The request path passes directly into open()." },
    validation: {
      method: "Static review",
      summary:
        "An absolute path selects a file outside the intended directory.",
      evidenceRefs: ["read"],
    },
    remediation: "Limit reads to a safe directory.",
    provenance: { source: "local_plugin" },
  };
}
