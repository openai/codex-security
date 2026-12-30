import Ajv2020 from "ajv/dist/2020.js";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { withDatabase } from "./support/workbench-database.ts";
import test, { type TestContext } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import type { Finding } from "../src/models.ts";
import { gitText } from "../scripts/git.mjs";
import {
  artifactFixture,
  owner,
  type ArtifactClient,
  type ScanClaim,
} from "./artifact-server-fixture.ts";
import { installedPlugin as pluginRoot } from "./support/commands.ts";
import { importSource } from "./import-module.ts";
import {
  apiSurface,
  finding,
  workerDraft,
  candidateValidation as validation,
  candidateAttackPath as attackPath,
} from "./scan-draft-fixture.ts";
import {
  jsonLines,
  readJson,
  readJsonLines,
  snapshotScanDraft,
} from "./support/json.ts";

type WorkspaceResult = {
  workspace: { id: string; results: { scanId: string; scanDir: string } };
};
type CompletedResult = {
  scanId: string;
  manifest: {
    scan: {
      status: string;
      mode: string;
      scope: { includePaths: string[]; excludePaths: string[] };
      artifacts: unknown[];
      target: Record<string, unknown> & { snapshotDigest: string };
    };
  };
  findings: {
    findings: (Record<string, unknown> & {
      extensions: Record<string, unknown>;
      fingerprints: { primary: string };
    })[];
  };
  review: { excludedPaths: string[]; deferredCount?: number };
};
type ScanResult = {
  scan: {
    progress: Record<string, unknown>;
    reportAvailable: boolean;
    continuationThreadId?: string;
    handoffClaimToken?: string;
  };
};

const recordDraft = "record_codex_security_scan_draft";
const getContext = "get_codex_security_scan_context";
const complete = "complete_codex_security_scan";
const getCompleted = "get_codex_security_completed_scan";
const prepareItems = "prepare_codex_security_review_items";
const listItems = "list_codex_security_review_items";
const recordCandidates = "record_codex_security_discovery_candidates";
const listCandidates = "list_codex_security_candidates";
const validate = "record_codex_security_candidate_validations";
const assess = "record_candidate_attack_paths";
const updateProgress = "update_codex_security_scan_progress";
const invalid = /Input validation error/;
const missingClaim = /requires its current continuation claim/;
const fixtureFile = "src/fixture.ts";

function workerEnvironment(repo: string, scanId: string, output: string) {
  return {
    CODEX_SECURITY_ARTIFACT_ROOT: output,
    CODEX_SECURITY_REPO_ROOT: repo,
    CODEX_SECURITY_ARTIFACT_LAYOUT: "worker",
    CODEX_SECURITY_SCAN_ID: scanId,
    CODEX_SECURITY_PLUGIN_ROOT: pluginRoot,
  };
}

async function startAppScan(
  tools: ArtifactClient,
  selection: Record<string, unknown>,
) {
  const { workspace } = await tools.call<WorkspaceResult>(
    "open_codex_security_workspace",
    selection,
    null,
  );
  const sessionId = workspace.id;
  await tools.call(
    "submit_codex_security_setup",
    { ...selection, sessionId },
    null,
  );
  const started = await tools.call<WorkspaceResult>(
    "start_codex_security_scan",
    { sessionId },
    null,
  );
  const { scanId, scanDir } = started.workspace.results;
  const claimToken = randomUUID();
  await tools.call(
    "claim_codex_security_scan_handoff_delivery",
    { scanId, claimToken },
    null,
  );
  await tools.call(
    "attach_codex_security_scan_continuation_thread",
    { scanId, claimToken, threadId: owner },
    null,
  );
  return { scanDir, claim: { scanId, handoffClaimToken: claimToken } };
}

async function writeLargeCheckpoint(
  tools: ArtifactClient,
  scanId: string,
  dir: string,
  layout: "parent" | "worker",
) {
  // The SDK's default 10 MiB line limit applies across fields as well as to a single excerpt.
  const fields = layout === "worker" ? [6, 6] : [11];
  const findings = fields.map((mib, index) => ({
    ...finding(String(index), fixtureFile),
    evidenceExcerpt: String(index).repeat(mib * 1024 * 1024),
  }));
  const result = await tools.call(recordDraft, {
    ...workerDraft(findings),
    scanId,
    complete: false,
  });
  assert.equal(result.status, "draft_written");
  assert.equal(result.findingCount, fields.length);
  const head = await readJson(dir, "checkpoint-head.json");
  const checkpoint = await readJson(dir, "checkpoints", head.checkpoint);
  assert.equal(checkpoint.complete, false);
  const current = await readJson(
    dir,
    layout === "worker" ? "result.json" : "findings.json",
  );
  for (const saved of [current, checkpoint]) {
    assert.equal(saved.scanId, scanId);
    assert.equal(saved.findings.length, fields.length);
    for (const { ruleId, evidenceExcerpt } of findings) {
      const entry = saved.findings.find(
        (row: { ruleId: string }) => row.ruleId === ruleId,
      );
      assert.ok(
        entry?.evidenceExcerpt === evidenceExcerpt,
        ruleId + " evidence changed",
      );
    }
  }
}
function assertNoArtifactDestination(tool: Tool) {
  for (const forbidden of [
    "path",
    "artifactPath",
    "outputPath",
    "root",
    "operation",
  ]) {
    assert.equal(
      Object.hasOwn(tool.inputSchema.properties ?? {}, forbidden),
      false,
      `${tool.name} must not accept a model-selected artifact destination (${forbidden}).`,
    );
  }
}

type FieldSchema = { properties: Record<string, unknown> };
function assertSemanticInputProperties(schema: Tool["inputSchema"]) {
  const { scope, findings, reviewState } = schema.properties as {
    scope: FieldSchema;
    findings: { items: FieldSchema };
    reviewState: FieldSchema;
  };
  const ajv = new Ajv2020({ strict: false, validateFormats: false });
  function checkFields(shape: FieldSchema, valid: object, reserved: string[]) {
    const accepts = ajv.compile(shape);
    assert.ok(
      accepts({ ...valid, custom: "authored" }),
      ajv.errorsText(accepts.errors),
    );
    for (const key of reserved) {
      assert.ok(!Object.hasOwn(shape.properties, key), key + " is advertised");
      assert.ok(
        !accepts({ ...valid, [key]: "host-provided" }),
        key + " is accepted",
      );
    }
  }
  checkFields(scope, {}, ["includePaths", "excludePaths"]);
  checkFields(findings.items, finding("fixture", fixtureFile), [
    "findingId",
    "occurrenceId",
    "fingerprints",
  ]);
  checkFields(reviewState, workerDraft([]).reviewState, [
    "documentType",
    "schemaVersion",
    "scanId",
    "mode",
    "inventoryStrategy",
    "includePaths",
    "excludePaths",
    "receiptRefs",
  ]);
  assert.ok(!Object.hasOwn(reviewState.properties, "completeness"));
}
test("the parent binds artifact tools to a scan and hides worker-only operations", async (t) => {
  const { connect } = await artifactFixture(t);
  const client = await connect();
  const tools = await client.list();
  const names = new Set(tools.map((tool) => tool.name));
  for (const name of [
    "record_codex_security_worker_threat_model",
    "get_codex_security_deep_reducer_inputs",
    "record_codex_security_deep_reduction",
  ])
    assert.ok(!names.has(name), name);
  for (const name of [
    "get_codex_security_finding_issues",
    "record_codex_security_finding_issues",
  ])
    assert.ok(names.has(name), name);
  for (const name of [
    prepareItems,
    listItems,
    recordCandidates,
    listCandidates,
    validate,
    assess,
    recordDraft,
    getCompleted,
  ]) {
    const tool = tools.find((item) => item.name === name);
    assert.ok(tool, name);
    assert.ok(tool.inputSchema.required?.includes("scanId"), name);
    assertNoArtifactDestination(tool);
    if (name === recordDraft) assertSemanticInputProperties(tool.inputSchema);
  }
  const deep = "start_codex_security_deep_scan";
  const context = tools.find((t) => t.name === deep)?.inputSchema.properties
    ?.userContext as { minLength?: number; maxLength?: number };
  assert.equal(context.minLength, undefined);
  assert.equal(context.maxLength, undefined);
  await client.reject(
    deep,
    { targetPath: pluginRoot, userContext: "" },
    /owning Codex thread context/,
    null,
  );
  await client.reject(
    deep,
    { scanId: randomUUID(), userContext: "replacement" },
    /persisted scan is authoritative/,
  );
});
test("Standard context omits lead inputs while the app retains the replay recipe", async (t) => {
  const { root, repo, connect, workbench } = await artifactFixture(t);
  const scanDir = path.join(root, "scan");
  await mkdir(scanDir, { mode: 0o700 });
  const standard = {
    config: {},
    mode: "standard",
    repository: repo,
    target: { kind: "repository", paths: [] },
  };
  const recipe = {
    ...standard,
    leadSources: ["dependencies", path.join(root, "alerts.sarif")],
    leadsSha256: "a".repeat(64),
    dependencySourcesSha256: "b".repeat(64),
    leadWorkers: 2,
    onLeadResolutionFailure: "warn",
  };
  const { scanId } = workbench([
    "register-cli-scan",
    "--repository",
    repo,
    "--scan-dir",
    scanDir,
    "--recipe-json",
    JSON.stringify(recipe),
  ]);
  workbench(["set-scan-thread", "--scan-id", scanId, "--thread-id", owner]);
  const tools = await connect();
  assert.deepEqual((await tools.call(getContext, { scanId })).recipe, standard);
  const updated = await tools.call("update_codex_security_scan_context", {
    scanId,
    userContext: "Review the fixture",
  });
  assert.deepEqual(updated.recipe, standard);
  const app = await tools.call("get_codex_security_scan", { scanId }, null);
  assert.deepEqual(app.recipe, recipe);
});
test("updating the context of a started Deep Scan explains which context it uses", async (t) => {
  const { repo, state, connect, workbench } = await artifactFixture(t);
  const tools = await connect();
  const { claim } = await startAppScan(tools, {
    mode: "deep",
    targetPath: repo,
    scope: ".",
  });
  const update = (userContext: string) =>
    tools.reply("update_codex_security_scan_context", {
      ...claim,
      userContext,
    });
  const original = "Review the login flow";
  assert.equal((await update(original)).value.instructions, undefined);
  const { scanId, handoffClaimToken } = claim;
  const thread = ["--scan-id", scanId, "--thread-id", owner];
  workbench(["begin-deep-scan", ...thread, "--claim-token", handoffClaimToken]);
  for (const { text, value } of [
    await update(original),
    await update("Review uploads"),
    await tools.reply(
      "update_codex_security_scan_context_from_app",
      { scanId, userContext: "" },
      null,
    ),
  ]) {
    assert.equal(value.instructions, text);
    assert.match(text, /keeps its original context.*new Deep Scan/);
  }
  assert.equal(
    workbench(["get-deep-scan", ...thread]).deepScan.userContext,
    original,
  );

  // Runs created before migration 47 have no discovery context snapshot.
  withDatabase(state, (db) => {
    db.prepare(
      "UPDATE deep_scan_runs SET discovery_user_context_json=NULL WHERE scan_id=?",
    ).run(scanId);
  });
  const later = "Review the account settings";
  const { text, value } = await update(later);
  assert.equal(value.instructions, text);
  assert.match(text, /coordinator restarts.*saved context/);
  assert.equal(
    workbench([
      "begin-deep-scan",
      ...thread,
      "--claim-token",
      handoffClaimToken,
    ]).deepScan.userContext,
    later,
  );
});
test("a desktop retry rejoins its large prompt-only checkpoint", async (t) => {
  const { repo, connect } = await artifactFixture(t);
  const tools = await connect();
  const { text } = await tools.reply("get_codex_security_skill_instructions", {
    topic: "standard-scan",
    clientSurface: "desktop",
  });
  const launch = /`(start_codex_security_\w+_scan)`/.exec(text)?.[1];
  assert.ok(launch);
  const selection = {
    targetPath: repo,
    scope: ".",
    mode: "standard",
    userContext: "Review the fixture",
  };
  type Started = WorkspaceResult & { startDisposition: string };
  const first = await tools.reply<Started>(launch, selection);
  assert.equal(first.value.startDisposition, "created");
  assert.match(first.text, /Skip it for Amazon Bedrock or API-key-only scans/);
  const { scanId, scanDir } = first.value.workspace.results;
  await writeLargeCheckpoint(tools, scanId, scanDir, "parent");
  const head = path.join(scanDir, "checkpoint-head.json");
  const before = await readFile(head);
  const next = await tools.reply<Started>(launch, selection);
  assert.doesNotMatch(next.text, /access-advisory/);
  assert.equal(next.value.startDisposition, "joined");
  assert.equal(next.value.workspace.results.scanId, scanId);
  assert.deepEqual(await readFile(head), before);
  const { scans } = await tools.call<{ scans: { scanId: string }[] }>(
    "list_codex_security_scans",
    { status: "running" },
  );
  assert.deepEqual(
    scans.map((s) => s.scanId),
    [scanId],
  );
});
test("a worker accepts a checkpoint over the aggregate input limit and stays connected", async (t) => {
  const { root, repo, connect } = await artifactFixture(t);
  const output = path.join(root, "output");
  const scanId = randomUUID();
  await mkdir(output);
  const client = await connect(workerEnvironment(repo, scanId, output));
  await writeLargeCheckpoint(client, scanId, output, "worker");
  const retry = await client.call(recordDraft, {
    ...workerDraft([]),
    scanId,
    complete: false,
  });
  assert.equal(retry.findingCount, 2);
});
test("a restarted worker resolves retained review tasks", async (t) => {
  const { root, repo, connect } = await artifactFixture(t);
  const output = path.join(root, "output");
  const scanId = randomUUID();
  await mkdir(output);
  const env = workerEnvironment(repo, scanId, output);
  const client = await connect(env);
  const tools = await client.list();
  assert.deepEqual(
    client.capabilities()?.experimental?.["codex/sandbox-state-meta"],
    {},
  );
  assert.deepEqual(
    tools.map((t) => t.name),
    [recordDraft],
  );
  const [tool] = tools;
  assertSemanticInputProperties(tool.inputSchema);
  assert.deepEqual(tool.inputSchema.required, [
    "scanId",
    "findings",
    "reviewState",
  ]);
  assert.equal(tool.inputSchema.additionalProperties, false);
  assertNoArtifactDestination(tool);

  const followUp = {
    id: "uploads",
    label: "Uploads",
    disposition: "needs_follow_up",
    notes: "Check the upload handler.",
  };
  const input = {
    scanId,
    findings: [],
    reviewState: {
      ...workerDraft([]).reviewState,
      surfaces: [{ label: "API", disposition: "no_issue_found" }, followUp],
      explicitExclusions: [
        { pattern: "vendor/**", reason: "Third-party source." },
      ],
      deferred: [
        {
          id: "runtime-check",
          reason: "Runtime confirmation remains unavailable.",
        },
      ],
    },
  };

  const resultPath = path.join(output, "result.json");
  for (const forbiddenInput of [
    { ...input, scope: { includePaths: ["src"] } },
    { ...input, reviewState: { ...input.reviewState, mode: "repository" } },
    {
      ...input,
      findings: [
        { ...finding("fixture", "src/fixture.ts"), findingId: "host-owned" },
      ],
    },
  ]) {
    await client.reject(recordDraft, forbiddenInput, invalid);
  }
  await client.reject(
    recordDraft,
    { ...input, scanId: randomUUID() },
    /scanId does not match/,
  );
  await assert.rejects(readFile(resultPath), { code: "ENOENT" });
  const result = await client.reply(recordDraft, input);
  const saved = await readJson(resultPath);
  const savedSurface = saved.reviewState.surfaces[0];
  assert.equal(typeof savedSurface.id, "string");
  assert.deepEqual(result.value, {
    scanId,
    findingCount: 0,
    surfaceCount: 2,
    deferredCount: 1,
    assignedSurfaces: [{ index: 0, id: savedSurface.id }],
    operation: "replace",
    status: "draft_written",
  });
  assert.deepEqual(JSON.parse(result.text), result.value);
  assert.deepEqual(saved, {
    ...input,
    reviewState: {
      ...input.reviewState,
      surfaces: [
        {
          ...input.reviewState.surfaces[0],
          id: savedSurface.id,
          receiptRefs: [],
        },
        { ...followUp, receiptRefs: [] },
      ],
    },
  });

  await client.close();
  const attempts = path.join(root, "attempts");
  await mkdir(attempts);
  await rename(output, path.join(attempts, "attempt-1"));
  await mkdir(output);
  const resumed = await connect(env);
  const next = await resumed.call<{ retainedDeferred: { id: string }[] }>(
    recordDraft,
    {
      ...input,
      reviewState: { ...input.reviewState, surfaces: [], deferred: [] },
    },
  );
  assert.deepEqual(next, {
    scanId,
    findingCount: 0,
    surfaceCount: 2,
    deferredCount: 1,
    retainedDeferred: input.reviewState.deferred,
    retainedSurfaces: [{ ...followUp, receiptRefs: [] }],
    operation: "replace",
    status: "draft_written",
  });
  assert.deepEqual((await readJson(resultPath)).reviewState, saved.reviewState);

  const closed = await resumed.call(recordDraft, {
    ...input,
    complete: true,
    reviewState: {
      ...input.reviewState,
      surfaces: [{ ...followUp, disposition: "no_issue_found" }],
      deferred: [],
      resolvedDeferred: [
        {
          id: next.retainedDeferred[0].id,
          reason: "Checked the runtime behavior.",
        },
      ],
    },
  });
  assert.equal(closed.deferredCount, 0);
  assert.equal(closed.retainedDeferred, undefined);
  assert.equal(closed.retainedSurfaces, undefined);
  for (const canonicalName of [
    "scan-manifest.json",
    "findings.json",
    "coverage.json",
  ]) {
    await assert.rejects(readFile(path.join(output, canonicalName)), {
      code: "ENOENT",
    });
  }
  const final = await readJson(resultPath);
  assert.deepEqual(final.reviewState.deferred, []);
  assert.equal(
    final.reviewState.surfaces.find((s: { id: string }) => s.id === "uploads")
      .disposition,
    "no_issue_found",
  );
});
test("worker notes identify each author and remain visible only within their board after restart", async (t) => {
  const { root, repo, connect } = await artifactFixture(t);
  const scanId = randomUUID();
  async function worker(id: string, author: string) {
    const board = path.join(root, id);
    const output = path.join(board, "workers", author, "output");
    await mkdir(output, { recursive: true });
    return connect({
      ...workerEnvironment(repo, id, output),
      CODEX_SECURITY_PLUGIN_ROOT: undefined,
      CODEX_SECURITY_DISCOVERY_BOARD_ROOT: board,
      CODEX_SECURITY_DISCOVERY_WORKER: author,
    });
  }
  const first = await worker(scanId, "discovery-0001");
  const second = await worker(scanId, "discovery-0002");
  const post = "post_deep_scan_peer_note";
  const read = "read_deep_scan_peer_notes";
  const lead = { message: "Check the caller at api.ts:16." };
  const [{ threadId }, another] = await Promise.all([
    first.call(post, lead),
    second.call(post, lead),
  ]);
  assert.notEqual(threadId, another.threadId);
  assert.deepEqual(await first.call(post, lead), { id: threadId, threadId });
  const reply = {
    threadId,
    message: "The caller checks the permission at api.ts:12.",
  };
  const { id } = await second.call(post, reply);
  await second.reject(post, { ...reply, author: "discovery-0001" }, invalid);
  await first.close();
  const resumed = await worker(scanId, "discovery-0001");
  const { notes } = await resumed.call<{ notes: { id: string }[] }>(read, {});
  assert.deepEqual(
    notes.map((n) => n.id).sort(),
    [threadId, another.threadId].sort(),
  );
  assert.deepEqual(await resumed.call(read, { threadId }), {
    notes: [
      { ...lead, id: threadId, threadId, author: "discovery-0001" },
      { ...reply, id, author: "discovery-0002" },
    ],
  });
  const other = await worker(randomUUID(), "discovery-0001");
  assert.deepEqual(await other.call(read, {}), { notes: [] });
  await other.reject(post, reply, /ENOENT|not found|does not exist/);
});
test("a diff retains the selected changes and reads sealed artifacts after the checkout moves", async (t) => {
  const { repo: repoRoot, connect } = await artifactFixture(t);
  const tools = await connect();
  const git = (...arguments_: string[]) =>
    gitText(
      [
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.com",
        ...arguments_,
      ],
      { cwd: repoRoot },
    ).trim();
  git("init", "-q");
  await writeFile(
    path.join(repoRoot, "src", "guard.py"),
    "const allowed = true;\n",
  );
  await writeFile(
    path.join(repoRoot, "src", "handler.py"),
    "const value = 1;\n",
  );
  git("add", ".");
  git("commit", "-qm", "base");
  const baseRevision = git("rev-parse", "HEAD");
  await rm(path.join(repoRoot, "src", "guard.py"));
  await writeFile(
    path.join(repoRoot, "src", "handler.py"),
    "const value = 2;\n",
  );
  git("add", ".");
  git("commit", "-qm", "selected changes");
  const headRevision = git("rev-parse", "HEAD");

  const { scanDir, claim } = await startAppScan(tools, {
    targetPath: repoRoot,
    scope: ".",
    mode: "diff",
    diffTarget: { kind: "range", baseRevision, headRevision },
  });
  const scanId = claim.scanId.toUpperCase();
  await tools.call(getContext, { ...claim, scanId });
  for (const [name, page] of [
    [listItems, { cursor: "-1" }],
    [listCandidates, { cursor: "01" }],
    [listItems, { limit: 0 }],
    [listCandidates, { limit: 1001 }],
  ] as const)
    await tools.reject(name, { scanId, ...page }, invalid);
  const inventory = await tools.call(prepareItems, { scanId: claim.scanId });
  assert.equal(inventory.reviewItemsTotal, 2);
  const gone = await tools.call(listItems, { scanId, limit: 1 });
  assert.deepEqual(gone.items, [{ path: "src/guard.py" }]);
  assert.ok(gone.nextCursor);
  const modified = await tools.call(listItems, {
    scanId,
    cursor: gone.nextCursor,
  });
  assert.deepEqual(modified.items, [{ path: "src/handler.py" }]);
  assert.equal(modified.nextCursor, undefined);
  const candidateInput = {
    cwe_ids: [],
    locations: [
      { path: "src/handler.py", start_line: 1, role: "root_control" },
    ],
    summary: "The changed handler may rely on the removed guard.",
    evidence: "The selected change removes a neighboring guard.",
  };
  await tools.call(recordCandidates, {
    scanId,
    candidates: [candidateInput],
  });
  const ledger = path.join(
    scanDir,
    "artifacts/02_discovery/candidate_ledger.jsonl",
  );
  const before = await readFile(ledger, "utf8");
  await tools.reject(
    recordCandidates,
    {
      scanId,
      candidates: [
        { ...candidateInput, summary: "Updated evidence." },
        { ...candidateInput, evidence: "  " },
      ],
    },
    /Input validation error/,
  );
  assert.equal(await readFile(ledger, "utf8"), before);
  const candidates = await tools.call<{
    rows: { candidate_id: string }[];
  }>(listCandidates, { scanId });
  await tools.call(validate, {
    scanId,
    validations: [
      {
        candidateId: candidates.rows[0].candidate_id,
        validation: {
          disposition: "suppressed",
          method: "Static review of the changed handler.",
          confidence: "high",
          confidence_rationale:
            "The changed handler has no security-sensitive operation.",
          rubric: ["The changed assignment does not cross a trust boundary."],
          evidence: ["value = 2"],
          counterevidence_or_proof_gap:
            "No attacker-controlled operation is present.",
          remaining_uncertainty: "",
        },
      },
    ],
  });

  await tools.call(assess, { scanId, attackPaths: [] });
  const draft = workerDraft([]);
  await tools.call(recordDraft, {
    ...draft,
    ...claim,
    reviewState: {
      ...draft.reviewState,
      surfaces: [
        { label: "Changed handler and removed guard", disposition: "rejected" },
      ],
    },
  });
  const note = {
    scanId,
    storage: "persistent",
    path: "artifacts/review-note.md",
  };
  const content = "Saved with the scan.\n";
  const save = "save_codex_security_artifact";
  await tools.reject(save, { ...note, content }, missingClaim, "other");
  await tools.call(save, { ...note, content });
  await tools.call(complete, claim);
  const manifest = path.join(scanDir, "scan-manifest.json");
  const sealed = await readFile(manifest);
  await tools.call(complete, claim);
  assert.deepEqual(await readFile(manifest), sealed);
  await tools.reject(
    complete,
    { scanId },
    /owned by another continuation/,
    "previous-thread",
  );
  await rename(repoRoot, repoRoot + "-moved");
  assert.equal(
    (await tools.call("read_codex_security_artifact", note)).content,
    content,
  );
  const completed = await tools.call<CompletedResult>(getCompleted, claim);
  const { target, mode } = completed.manifest.scan;
  assert.equal(target.baseRevision, baseRevision);
  assert.equal(target.headRevision, headRevision);
  assert.match(
    target.snapshotDigest,
    /^codex-security-snapshot\/v1:sha256:[a-f0-9]{64}$/,
  );
  assert.equal(mode, "branch_diff");
  assert.deepEqual(completed.findings.findings, []);
});

type PhaseCall = [string, Record<string, unknown>];
const standardDenied: PhaseCall[] = [
  [listItems, {}],
  [listCandidates, {}],
  [validate, { validations: [] }],
  [assess, { attackPaths: [] }],
];
test("standard corrections without anchors preserve triage through Stop, completion and restart", async (t) => {
  for (const action of ["cancel_codex_security_scan", complete]) {
    const { repo, state, connect } = await artifactFixture(t);
    const tools = await connect();
    const start = async (thread = owner) => {
      const { scanId, handoffClaimToken } = await tools.call<ScanClaim>(
        "start_codex_security_standard_scan",
        { targetPath: repo },
        thread,
      );
      return { scanId, handoffClaimToken };
    };
    const rows = (swap: boolean, anchored: boolean) =>
      [0, 1].map((i) => ({
        ...finding("output", fixtureFile),
        identity: anchored ? { anchor: "site-" + i } : undefined,
        locations: [{ path: fixtureFile, startLine: i + 1 }],
        provenance: {
          source: "local_plugin",
          candidateId: "c" + (swap ? 1 - i : i),
        },
      }));
    const reviewState = {
      surfaces: [{ label: "Output", disposition: "reported" }],
      deferred: [],
      explicitExclusions: [],
    };
    const first = await start(randomUUID());
    await tools.call(recordDraft, {
      ...first,
      reviewState,
      findings: rows(false, true),
      complete: true,
    });
    await tools.call(complete, first);
    const original = await tools.call<CompletedResult>(getCompleted, first);
    const [a, b] = original.findings.findings;
    await tools.call("set_codex_security_finding_triage", {
      occurrenceId: a!.occurrenceId,
      status: "closed",
      closeReason: "false_positive",
      note: "First site only.",
    });
    const second = await start();
    await tools.call(recordDraft, {
      ...second,
      reviewState,
      findings: rows(true, true),
      complete: false,
    });
    await tools.call(recordDraft, {
      ...second,
      reviewState,
      findings: rows(false, false),
      complete: action === complete,
    });
    await tools.call(
      action,
      action === complete ? second : { scanId: second.scanId },
    );
    await tools.close();
    const reopened = await connect();
    const page = await reopened.call<{ findings: { findingId: string }[] }>(
      "list_codex_security_global_findings",
      { status: "open" },
    );
    assert.deepEqual(
      page.findings.map((row) => row.findingId),
      [b!.findingId],
    );
    const ids = withDatabase(state, (db) =>
      db
        .prepare(
          "SELECT o.finding_id FROM finding_occurrences o JOIN finding_locations l ON l.occurrence_id = o.id WHERE o.scan_id = ? ORDER BY l.start_line",
        )
        .all(second.scanId),
    );
    assert.deepEqual(
      ids.map((row) => row.finding_id),
      [a!.findingId, b!.findingId],
    );
  }
});

test("dismissing a finding titled in another script does not hide the next one", async (t) => {
  const { repo, connect } = await artifactFixture(t);
  const tools = await connect();
  async function scan(titles: string[]) {
    const { scanId, handoffClaimToken } = await tools.call<ScanClaim>(
      "start_codex_security_standard_scan",
      { targetPath: repo },
      randomUUID(),
    );
    const claim = { scanId, handoffClaimToken };
    await tools.call(recordDraft, {
      ...claim,
      reviewState: { surfaces: [], deferred: [], explicitExclusions: [] },
      findings: titles.map((title) => ({
        ...finding("output", fixtureFile),
        identity: undefined,
        title,
      })),
    });
    await tools.call(complete, claim);
    const result = await tools.call<CompletedResult>(getCompleted, claim);
    return result.findings.findings;
  }
  const dismissed = "缺少鉴权：/用户/订单";
  const added = "缺少鉴权：/用户订单";
  const [first] = await scan([dismissed]);
  await tools.call("set_codex_security_finding_triage", {
    occurrenceId: first!.occurrenceId,
    status: "closed",
    closeReason: "false_positive",
    note: "Only administrators can access this route.",
  });
  await scan([added, dismissed]);
  const page = await tools.call<{ findings: { title: string }[] }>(
    "list_codex_security_global_findings",
    { status: "open" },
  );
  assert.deepEqual(
    page.findings.map((row) => row.title),
    [added],
  );
});

test("a final draft can resolve a task from an overlapping progress save", async (t) => {
  const { repo, connect } = await artifactFixture(t);
  const tools = await connect();
  const { scanDir, scanId, handoffClaimToken } = await tools.call<ScanClaim>(
    "start_codex_security_standard_scan",
    { targetPath: repo },
  );
  const draft = { scanId, handoffClaimToken, findings: [] };
  const review = { surfaces: [], explicitExclusions: [] };
  const id = "check-caller";
  const [progress, final] = await Promise.all([
    tools.call(recordDraft, {
      ...draft,
      complete: false,
      reviewState: { ...review, deferred: [{ id, reason: "Review caller." }] },
    }),
    tools.call(recordDraft, {
      ...draft,
      complete: true,
      reviewState: {
        ...review,
        deferred: [],
        resolvedDeferred: [{ id, reason: "Verified caller checks access." }],
      },
    }),
  ]);
  assert.equal(progress.complete, false);
  assert.equal(typeof progress.nextStep, "string");
  assert.equal(final.complete, true);
  assert.equal(final.nextStep, undefined);
  const { scan } = await readJson(scanDir, "scan-manifest.json");
  assert.notEqual(scan.complete, false);
  assert.deepEqual(scan.reviewState.deferred, []);
});

const { withScanCompletionLock } = (await importSource(
  "src/workbench/completion-lock.ts",
)) as typeof import("../src/workbench/completion-lock.ts");

async function observeLock(root: string) {
  // Observe actual contention without changing the SQLite result.
  const observer = path.join(root, "observe-lock.cjs");
  await writeFile(
    observer,
    `
    const db = require("node:sqlite").DatabaseSync.prototype;
    const exec = db.exec;
    db.exec = function(sql) {
      try { return exec.apply(this, arguments); }
      catch (error) {
        if (sql === "BEGIN EXCLUSIVE" && error.errcode === 5)
          require("node:fs").writeFileSync(process.env.WAIT_MARKER, "");
        throw error;
      }
    };
    `,
  );
  return (marker: string) => ({
    NODE_OPTIONS: `--require ${JSON.stringify(observer.replaceAll("\\", "/"))}`,
    WAIT_MARKER: marker,
  });
}

async function waitingForLock<T>(marker: string, call: Promise<T>) {
  while (!existsSync(marker))
    assert.equal(await Promise.race([call, delay(20)]), undefined);
  return { call };
}

test("a second server waits for an earlier Standard draft before resolving its task", async (t) => {
  const { root, state, repo, connect } = await artifactFixture(t);
  const observer = await observeLock(root);
  const marker = (complete: boolean) =>
    path.join(root, complete ? "waiting-final" : "waiting-progress");
  const writer = (complete: boolean) => connect(observer(marker(complete)));
  const [first, second] = await Promise.all([writer(false), writer(true)]);
  const { scanDir, scanId, handoffClaimToken } = await first.call<ScanClaim>(
    "start_codex_security_standard_scan",
    { targetPath: repo },
  );
  await second.reject(
    recordDraft,
    {
      scanId,
      findings: [],
      reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
    },
    missingClaim,
    "other",
  );
  assert.equal(
    existsSync(
      path.join(state, "completion-locks", scanId + ".draft.lock.sqlite"),
    ),
    false,
  );
  const id = "review-caller";
  async function save(complete: boolean) {
    const tools = complete ? second : first;
    const call = tools.call(recordDraft, {
      scanId,
      handoffClaimToken,
      findings: [],
      complete,
      reviewState: {
        surfaces: [],
        explicitExclusions: [],
        deferred: complete ? [] : [{ id, reason: "Review caller." }],
        ...(complete && {
          resolvedDeferred: [{ id, reason: "Reviewed caller." }],
        }),
      },
    });
    return waitingForLock(marker(complete), call);
  }
  // Hold publication until the first writer is staged and the second writer
  // has attempted to acquire the first writer's draft lock.
  const calls = await withScanCompletionLock(state, scanId, async () => [
    (await save(false)).call,
    (await save(true)).call,
  ]);
  const [progress, final] = await Promise.all(calls);
  assert.equal(progress.complete, false);
  assert.equal(final.complete, true);
  const { scan } = await readJson(scanDir, "scan-manifest.json");
  assert.notEqual(scan.complete, false);
  assert.deepEqual(scan.reviewState.deferred, []);
});

async function standardDraft(
  t: TestContext,
  files: Record<string, string> = {},
) {
  const { repo, connect } = await artifactFixture(t);
  const tools = await connect();
  for (const [file, content] of Object.entries(files))
    await writeFile(path.join(repo, file), content);
  const { scanDir, scanId, handoffClaimToken } = await tools.call<ScanClaim>(
    "start_codex_security_standard_scan",
    { targetPath: repo },
  );
  const claim = { scanId, handoffClaimToken };
  return { tools, scanDir, claim, draft: { ...workerDraft([]), ...claim } };
}

test("draft input errors identify malformed fields without echoing or dropping evidence", async (t) => {
  const { tools, scanDir, claim, draft: parent } = await standardDraft(t);
  const draft = { ...parent, complete: true };
  const sibling = {
    ...finding("other", fixtureFile),
    attackPath: null,
    validation: null,
  };
  const row = finding("render", fixtureFile);
  const steps = [
    "The caller sets a private label.",
    "The view renders it as HTML.",
  ];
  const attack = {
    reachability: "Public handler.",
    impact: "Script execution.",
    likelihood: "Requires a viewer.",
  };
  const before = await snapshotScanDraft(scanDir);
  const error = await tools.reject(
    recordDraft,
    {
      ...draft,
      findings: [
        sibling,
        {
          ...row,
          ruleId: row.ruleId.toUpperCase(),
          attackPath: { ...attack, dataflow: steps },
        },
      ],
    },
    invalid,
  );
  assert.match(error, /findings\[1\]\.ruleId/);
  assert.match(
    error,
    /summary.*every step.*findings\[1\]\.attackPath\.dataflow/,
  );
  assert.doesNotMatch(error, /private label|reachability|likelihood/);
  const nested = await tools.reject(
    recordDraft,
    {
      ...draft,
      findings: [
        {
          ...row,
          validation: { limitations: "Unverified" },
          attackPath: {
            dataflow: { summary: steps[0], transformations: steps[1] },
          },
        },
      ],
    },
    /findings\[0\]\.validation\.limitations/,
  );
  assert.match(nested, /transformations/);
  assert.match(nested, /findings\[0\]\.attackPath\.dataflow/);
  assert.doesNotMatch(nested, /private label|renders it as HTML/);
  assert.deepEqual(await snapshotScanDraft(scanDir), before);

  const dataflow = { summary: steps.join(" ") };
  await tools.call(recordDraft, {
    ...draft,
    findings: [sibling, { ...row, attackPath: { ...attack, dataflow } }],
  });
  await tools.call(complete, claim);
  const { findings } = await readJson(scanDir, "findings.json");
  assert.equal(findings.length, 2);
  const saved = findings.find((f: Finding) => f.ruleId === row.ruleId);
  assert.equal(saved.summary, row.summary);
  assert.deepEqual(saved.attackPath, { ...attack, dataflow });
});

test("a grouped preview candidate keeps its distinct trigger through sealing", async (t) => {
  const { tools, scanDir, claim, draft } = await standardDraft(t, {
    [fixtureFile]:
      "preview.srcdoc = decodeURIComponent(location.hash.slice(1));\n" +
      'onmessage = e => { if (e.data === "clear") localStorage.removeItem("note"); };\n',
  });
  const opener = {
    ...finding("clear", fixtureFile),
    title: "External messages can delete notes",
    ruleId: "origin-validation.clear",
    taxonomy: { category: "origin-validation", cwe: ["CWE-346"] },
    remediation: "Check the sender before deleting the note.",
    summary:
      "An opener retaining the window reference can send clear to delete the note.",
    provenance: { source: "local_plugin", candidateId: "opener" },
  };
  const summaryExcerpt =
    "A shared link sets the preview's srcdoc from its fragment. The frame can send clear to its parent to delete the note.";
  const candidateId = "preview";
  await tools.call(recordDraft, {
    ...draft,
    complete: false,
    findings: [opener],
    reviewState: {
      ...draft.reviewState,
      deferred: [{ candidateId, reason: "Check the shared link." }],
    },
  });
  const surface = {
    id: "preview-route",
    candidateId,
    label: "Shared link",
    disposition: "rejected",
    groupedFinding: { candidateId: "opener", summaryExcerpt },
  };
  const grouped = {
    ...draft,
    complete: false,
    reviewState: { ...draft.reviewState, surfaces: [surface] },
  };
  const before = await snapshotScanDraft(scanDir);
  const error = await tools.reject(recordDraft, grouped, /groupedFinding/);
  assert.doesNotMatch(error, /srcdoc/);
  assert.deepEqual(await snapshotScanDraft(scanDir), before);
  const merged = { ...opener, summary: opener.summary + " " + summaryExcerpt };
  await tools.call(recordDraft, { ...grouped, findings: [merged] });
  // A later revision must still account for the previously grouped candidate.
  await tools.reject(
    recordDraft,
    { ...draft, findings: [opener] },
    /groupedFinding/,
  );
  // Rewording the path requires updating the excerpt on the same surface.
  surface.groupedFinding.summaryExcerpt =
    "The shared URL fragment supplies preview HTML that can ask the parent to delete the note.";
  merged.summary = opener.summary + " " + surface.groupedFinding.summaryExcerpt;
  surface.groupedFinding.candidateId = "unknown";
  await tools.reject(
    recordDraft,
    { ...grouped, findings: [merged] },
    /groupedFinding/,
  );
  surface.groupedFinding.candidateId = "opener";
  await tools.call(recordDraft, { ...grouped, findings: [merged] });
  // An additions-only final draft can rely on the checkpoint.
  await tools.call(recordDraft, draft);
  await tools.call(complete, claim);
  const { findings } = await readJson(scanDir, "findings.json");
  assert.deepEqual(
    findings.map((row: Finding) => row.summary),
    [merged.summary],
  );
});

test("the final scope can explain a deferred parser lead without publishing its raw evidence", async (t) => {
  const { tools, scanDir, claim, draft } = await standardDraft(t, {
    "src/fixture.py":
      'import paper_reader\ndef parse(header):\n    return paper_reader.read(header, language="text")\n',
    "requirements.txt": "paper-reader==1.4.0\n",
  });
  const candidateId = "document-marker";
  const reason =
    "src/fixture.py passes raw headers to paper-reader 1.4.0. Inspect the locked source to check whether a header can select a script evaluator.";
  const candidate = { evidence: "synthetic reviewer input" };
  await tools.call(recordDraft, {
    ...draft,
    complete: false,
    reviewState: {
      ...draft.reviewState,
      deferred: [{ candidateId, reason, candidate }],
    },
  });
  const limitation = `Follow up on ${candidateId}. ${reason}`;
  await tools.call(recordDraft, {
    ...draft,
    scope: { limitations: [limitation] },
  });
  await tools.call(complete, claim);
  const result = await tools.call<CompletedResult>(getCompleted, claim);
  assert.equal(result.review.deferredCount, 1);
  assert.deepEqual(result.findings.findings, []);
  assert.partialDeepStrictEqual(result.manifest.scan.scope, {
    limitations: [limitation],
  });
  const report = await readFile(path.join(scanDir, "report.md"), "utf8");
  assert.ok(report.includes(limitation));
  assert.ok(!report.includes(candidate.evidence));
});

test("standard checkpoints assign and retain task identities through phase changes and sealing", async (t) => {
  const { repo, connect } = await artifactFixture(t);
  const tools = await connect();
  await writeFile(
    path.join(repo, fixtureFile),
    "export const execute = (query: string) =>\n  connection.execute(query);\n",
  );
  const { scanDir, scanId, handoffClaimToken } = await tools.call<ScanClaim>(
    "start_codex_security_standard_scan",
    { targetPath: repo },
  );
  const claim = { scanId, handoffClaimToken };
  for (const [name, args] of standardDenied) {
    await tools.reject(
      name,
      { scanId, ...args },
      /only available for Deep or diff scans/,
    );
  }
  for (const name of ["in_scope_files.txt", "candidate_ledger.jsonl"])
    await assert.rejects(
      readFile(path.join(scanDir, "artifacts", "02_discovery", name)),
      { code: "ENOENT" },
    );

  const candidateId = "candidate-0123456789abcdef";
  const semanticFinding = {
    ...finding("query", "src/fixture.ts"),
    ruleId: "sql-injection.query-execution",
    title: "Untrusted SQL",
    summary: "Untrusted input reaches execute().",
    taxonomy: { category: "sql-injection", cwe: ["CWE-89"] },
    remediation: "Use bound parameters.",
    remediationTests: ["Check that query input remains a parameter."],
    preventiveControls: ["Use the shared query helper."],
    provenance: { source: "local_plugin", candidateId },
    extensions: { candidateId },
  };
  const adapter = { reason: "Check adapter.", paths: ["src/fixture.ts"] };
  const pending = { candidateId: "query", reason: "Trace query." };
  const owned = {
    id: "query",
    candidateId: "caller",
    reason: "Check caller.",
  };
  const reviewState = {
    surfaces: [
      {
        id: "surface_sql-execution",
        label: "SQL execution",
        disposition: "reported",
        notes:
          "Reviewed the execution helper and its unparameterized SQL sink.",
      },
    ],
    explicitExclusions: [],
    deferred: [adapter, owned, pending],
    openQuestions: [
      "  Is the query authorized?  ",
      { question: "Who calls it?", source: "fixture" },
    ],
  };

  const draft = { ...claim, findings: [semanticFinding], reviewState };
  const originalDraft = await snapshotScanDraft(scanDir);
  await tools.reject(
    recordDraft,
    {
      ...draft,
      reviewState: {
        ...reviewState,
        deferred: [{ ...owned, candidateId: ".." }],
      },
    },
    /Input validation error/,
  );
  assert.deepEqual(await snapshotScanDraft(scanDir), originalDraft);

  const progress = async () =>
    (await tools.call<ScanResult>(getContext, claim)).scan.progress;
  const empty = { completed: 0, total: 0, unit: null };
  assert.equal((await progress()).phase, "threat_model");
  await tools.call(updateProgress, {
    ...claim,
    phaseItemsTotal: 1,
    phaseItemsCompleted: 1,
    phaseProgressUnit: "threat_surfaces",
  });
  const checkpoint = { ...draft, complete: false };
  const initial = await tools.call<{
    assignedDeferred: { index: number; id: string }[];
  }>(recordDraft, checkpoint);
  const generated = { ...adapter, id: initial.assignedDeferred[0].id };
  assert.equal(typeof generated.id, "string");
  const remaining = [owned, { ...pending, id: "query-2" }];
  const assignments = [
    { index: 0, id: generated.id },
    { index: 2, id: "query-2" },
  ];
  assert.deepEqual(initial.assignedDeferred, assignments);
  const resumed = await tools.call(recordDraft, {
    ...checkpoint,
    reviewState: { ...reviewState, deferred: [generated] },
  });
  assert.equal(resumed.deferredCount, 3);
  assert.deepEqual(resumed.retainedDeferred, remaining);

  assert.partialDeepStrictEqual(await progress(), {
    status: "running",
    phase: "discovery",
    phaseProgress: empty,
  });
  await tools.call(updateProgress, {
    ...claim,
    phase: "validation",
    phaseItemsTotal: 2,
    phaseItemsCompleted: 1,
    phaseProgressUnit: "candidate_findings",
  });
  await tools.call(recordDraft, checkpoint);

  assert.partialDeepStrictEqual(await progress(), {
    phase: "validation",
    phaseProgress: { completed: 1, total: 2, unit: "candidate_findings" },
  });
  const drafted = await tools.call(recordDraft, draft);
  const savedManifest = await readJson(scanDir, "scan-manifest.json");
  assert.equal(savedManifest.scan.id, scanId);
  assert.deepEqual(savedManifest.scan.reviewState.deferred, [
    generated,
    ...remaining,
  ]);
  assert.deepEqual(drafted, {
    scanId,
    complete: true,
    findingCount: 1,
    surfaceCount: 1,
    deferredCount: 3,
    assignedDeferred: assignments,
    operation: "replace",
    status: "draft_written",
  });

  assert.partialDeepStrictEqual(await progress(), {
    status: "running",
    phase: "reporting",
    phaseProgress: empty,
  });
  const { scan } = await tools.call<ScanResult>(complete, claim);
  assert.equal(scan.progress.status, "complete");
  assert.equal(scan.reportAvailable, true);
  const results = await tools.call<CompletedResult>(getCompleted, claim);
  assert.equal(results.scanId, scanId);
  const manifest = results.manifest.scan;
  assert.equal(manifest.status, "completed");
  assert.equal("sealedAt" in manifest, false);
  assert.ok(manifest.artifacts.length);
  assert.equal(manifest.target.kind, "directory_snapshot");
  assert.equal(manifest.mode, "repository");
  assert.deepEqual(manifest.scope.includePaths, ["."]);
  assert.deepEqual(manifest.scope.excludePaths, []);
  assert.deepEqual(results.review, { excludedPaths: [], deferredCount: 3 });
  const findings = results.findings.findings;
  assert.equal(findings.length, 1);
  const [saved] = findings;
  for (const field of [
    "ruleId",
    "remediation",
    "taxonomy",
    "provenance",
    "remediationTests",
    "preventiveControls",
  ] as const) {
    assert.deepEqual(saved[field], semanticFinding[field]);
  }
  assert.equal(saved.extensions.candidateId, candidateId);
  assert.ok(saved.findingId);
  assert.ok(saved.occurrenceId);
  assert.ok(saved.fingerprints.primary);
  const head = await readJson(scanDir, "checkpoint-head.json");
  const retained = (await readJson(scanDir, "checkpoints", head.checkpoint))
    .reviewState;
  assert.equal(retained.surfaces[0].disposition, "reported");
  assert.deepEqual(retained.deferred, [generated, ...remaining]);
  assert.deepEqual(retained.openQuestions, [
    { question: "Is the query authorized?" },
    reviewState.openQuestions[1],
  ]);

  assert.match(
    await readFile(path.join(scanDir, "report.md"), "utf8"),
    /Untrusted SQL/,
  );
});
test("only the live continuation can read and update a deep scan's saved inventory and candidates", async (t) => {
  const { root, repo, connect, state } = await artifactFixture(t);
  const marker = path.join(root, "waiting-ledger");
  const observer = await observeLock(root);
  const tools = await connect(observer(marker));
  const { claim, scanDir } = await startAppScan(tools, {
    targetPath: repo,
    scope: ".",
    mode: "deep",
  });
  const { scanId } = claim;
  const discovery = path.join(scanDir, "artifacts", "02_discovery");
  const inventory = path.join(discovery, "in_scope_files.txt");
  const ledger = path.join(discovery, "candidate_ledger.jsonl");
  const seededCandidate = {
    candidate_id: "candidate-0123456789abcdef",
    cwe_ids: ["CWE-89"],
    locations: [
      {
        path: "src/fixture.ts",
        start_line: 1,
        end_line: 1,
        role: "sink",
      },
    ],
    summary: "The fixture provides a reachable SQL sink.",
    evidence: "The first source line contains the reviewed sink.",
  };

  const candidateId = seededCandidate.candidate_id;
  const second = { ...seededCandidate, candidate_id: "candidate-valid" };
  const originalLedger = jsonLines([seededCandidate, second]);
  const originalInventory = "./src/fixture.ts\n";
  await mkdir(discovery, { recursive: true });
  await writeFile(inventory, originalInventory);
  await writeFile(ledger, originalLedger);
  const suppressed = { ...validation, disposition: "suppressed" };
  const approved = {
    scanId,
    validations: [
      { candidateId, validation },
      { candidateId: second.candidate_id, validation: suppressed },
    ],
  };
  const assessed = { scanId, attackPaths: [{ candidateId, attackPath }] };
  await tools.reject(listItems, { scanId }, missingClaim);
  await tools.reject(validate, approved, missingClaim);
  const delivered = await tools.call<ScanResult>(getContext, claim);
  assert.equal(delivered.scan.continuationThreadId, owner);
  assert.equal(delivered.scan.handoffClaimToken, undefined);
  await tools.call(updateProgress, { ...claim, phase: "preflight" });
  await tools.reject(prepareItems, { scanId }, /only available for diff scans/);
  await tools.reject(
    recordCandidates,
    { scanId, candidates: [] },
    /only available for diff scans/,
  );
  const items = [{ path: "./src/fixture.ts" }];
  assert.deepEqual((await tools.call(listItems, { scanId })).items, items);
  assert.deepEqual(
    (await tools.call(listItems, claim, "delegate")).items,
    items,
  );
  type Page = { rows: { candidate_id: string }[]; nextCursor?: string };
  const first = await tools.call<Page>(listCandidates, { scanId, limit: 1 });
  assert.deepEqual(
    first.rows.map((c) => c.candidate_id),
    [candidateId],
  );
  assert.ok(first.nextCursor);
  const next = await tools.call<Page>(listCandidates, {
    scanId,
    cursor: first.nextCursor,
  });
  assert.deepEqual(
    next.rows.map((c) => c.candidate_id),
    [second.candidate_id],
  );
  assert.equal(next.nextCursor, undefined);
  await tools.reject(listCandidates, { scanId }, missingClaim, null);
  await tools.reject(validate, approved, missingClaim, "other");
  for (const [fields, reason] of [
    [{ confidence: "certain" }, /confidence/],
    [{ disposition: "partially_validated" }, /disposition/],
  ] as const) {
    await tools.reject(
      validate,
      {
        scanId,
        validations: [
          { candidateId, validation },
          {
            candidateId: second.candidate_id,
            validation: { ...validation, ...fields },
          },
        ],
      },
      reason,
    );
    assert.equal(await readFile(ledger, "utf8"), originalLedger);
  }
  assert.deepEqual(await tools.call(validate, approved), {
    kind: "candidate_validations",
    operation: "replace",
    rowsWritten: 2,
  });
  const afterValidation = await readFile(ledger, "utf8");
  for (const fields of [
    { severity: "moderate" },
    { decision: "ignore" },
    { decision: "deferred" },
    { severity_rationale: "  " },
  ]) {
    await tools.reject(
      assess,
      {
        scanId,
        attackPaths: [
          { candidateId, attackPath: { ...attackPath, ...fields } },
        ],
      },
      invalid,
    );
  }
  assert.equal(await readFile(ledger, "utf8"), afterValidation);

  // Queue both servers before releasing the ledger. Either order must retain
  // both changes because a deferred candidate still permits an attack path.
  const otherMarker = path.join(root, "waiting-attack");
  const other = await connect(observer(otherMarker));
  await other.call(getContext, claim);
  const deferred = { ...validation, disposition: "deferred" };
  const revalidate = {
    scanId,
    validations: [
      { candidateId, validation: deferred },
      approved.validations[1],
    ],
  };
  const writes = await withScanCompletionLock(state, scanId, () =>
    Promise.all([
      waitingForLock(marker, tools.call(validate, revalidate)),
      waitingForLock(otherMarker, other.call(assess, assessed)),
    ]),
  );
  const [, attack] = await Promise.all(writes.map(({ call }) => call));
  assert.deepEqual(attack, {
    kind: "candidate_attack_paths",
    operation: "replace",
    rowsWritten: 1,
  });
  const saved = await readFile(ledger, "utf8");
  assert.deepEqual(await readJsonLines(ledger), [
    { ...seededCandidate, validation: deferred, attack_path: attackPath },
    { ...second, validation: suppressed },
  ]);

  // The claim was valid before the writer queued. Change it before admission.
  await rm(marker);
  const pending = await withScanCompletionLock(state, scanId, async () => {
    const queued = await waitingForLock(
      marker,
      tools.reject(validate, approved, /owned by a different continuation/),
    );
    withDatabase(state, (db) => {
      db.prepare("UPDATE scans SET handoff_claim_token = ? WHERE id = ?").run(
        randomUUID(),
        scanId,
      );
    });
    return queued;
  });
  await pending.call;
  for (const [name, args] of [
    [listItems, { scanId }],
    [listCandidates, { scanId }],
    [
      validate,
      {
        scanId,
        validations: [{ candidateId: second.candidate_id, validation }],
      },
    ],
    [
      assess,
      {
        scanId,
        attackPaths: [
          { candidateId, attackPath: { ...attackPath, severity: "low" } },
        ],
      },
    ],
  ] as const)
    await tools.reject(name, args, /owned by a different continuation/);
  assert.equal(await readFile(ledger, "utf8"), saved);
  assert.equal(await readFile(inventory, "utf8"), originalInventory);
});

test("an independent client can resume a reviewed finding feed after revisions and sealing", async (t) => {
  const { repo, connect } = await artifactFixture(t);
  const tools = await connect();
  const { workspace } = await tools.call<WorkspaceResult>(
    "start_codex_security_prompt_only_scan",
    {
      targetPath: repo,
      scope: ".",
      mode: "standard",
    },
  );
  const { scanId } = workspace.results;
  type Update = {
    title: string;
    findingId: string;
    kind: string;
    changedFields?: string[];
  };
  type Page = {
    status: string;
    nextCursor: number;
    hasMore: boolean;
    updates: Update[];
  };
  let cursor = 0;
  async function replay(status: string) {
    const reader = await connect();
    const updates: Update[] = [];
    let more: boolean;
    do {
      const { text, value } = await reader.reply<Page>(
        "list_codex_security_finding_updates",
        { scanId, afterCursor: cursor, limit: 1 },
        null,
      );
      assert.deepEqual(JSON.parse(text!), value);
      assert.equal(value.status, status);
      assert.equal(value.updates.length, 1);
      assert.equal(value.nextCursor, ++cursor);
      more = value.hasMore;
      updates.push(...value.updates);
    } while (more);
    return updates;
  }
  const validation = {
    method: "Static review",
    summary: "Reviewed the source and caller.",
  };
  const kept = { ...finding("kept", fixtureFile), validation };
  const removed = {
    ...finding("removed", fixtureFile),
    validation,
    provenance: { source: "local_plugin", candidateId: "removed" },
  };
  const draft = { ...workerDraft([kept, removed]), scanId, complete: false };
  await tools.call(recordDraft, draft);
  const initial = await replay("running");
  assert.deepEqual(
    initial.map((u) => u.kind),
    ["reviewed", "reviewed"],
  );
  const keptId = initial.find((u) => u.title === kept.title)!.findingId;
  const removedId = initial.find((u) => u.title === removed.title)!.findingId;
  const revision = {
    ...draft,
    findings: [{ ...kept, severity: { level: "medium" } }],
    reviewState: {
      ...draft.reviewState,
      surfaces: [
        {
          label: "Reviewed second observation",
          disposition: "rejected",
          candidateId: "removed",
          notes: "The second observation was rejected after review.",
        },
      ],
    },
  };
  await tools.call(recordDraft, revision);
  await tools.call(recordDraft, revision);
  await tools.call(recordDraft, { ...revision, complete: true });
  await tools.call(complete, { scanId });
  const changes = await replay("complete");
  assert.deepEqual(
    changes.map((u) => [u.kind, u.findingId]),
    [
      ["updated", keptId],
      ["withdrawn", removedId],
      ["finalized", keptId],
    ],
  );
  assert.deepEqual(changes[0].changedFields, ["severity"]);
  const saved = await tools.call<CompletedResult>(getCompleted, { scanId });
  assert.deepEqual(
    saved.findings.findings.map((f) => f.findingId),
    [keptId],
  );
});

for (const present of [true, false]) {
  test(`standard cancellation checks a rejection receipt before dropping the earlier finding (present=${present})`, async (t) => {
    const { repo, connect, workbench, state } = await artifactFixture(t);
    const client = await connect();
    const { scanDir, scanId, handoffClaimToken } = await client.call<ScanClaim>(
      "start_codex_security_standard_scan",
      { targetPath: repo },
    );
    const save = (id: string, surfaces: unknown[] = []) =>
      client.call(recordDraft, {
        scanId,
        handoffClaimToken,
        complete: false,
        findings: [
          {
            ...finding(id, "src/fixture.py"),
            provenance: { source: "local_plugin", candidateId: id },
          },
        ],
        reviewState: { surfaces, deferred: [], explicitExclusions: [] },
      });
    await save("first");
    const ref = "artifacts/review.txt";
    await mkdir(path.join(scanDir, "artifacts"), { recursive: true });
    await writeFile(path.join(scanDir, ref), "Checked the review.\n");
    await save("late", [
      { ...apiSurface("rejected", [ref]), candidateId: "first" },
    ]);
    if (!present) await rm(path.join(scanDir, ref));
    workbench(["cancel-scan", "--scan-id", scanId, "--thread-id", owner]);
    const expected = present ? ["late"] : ["first", "late"];
    const { findings } = await readJson(scanDir, "findings.json");
    const anchors = findings.map(({ identity }: Finding) => identity.anchor);
    assert.deepEqual(anchors.sort(), expected);
    withDatabase(state, (db) => {
      const rows = db
        .prepare(
          "SELECT identity_anchor FROM findings JOIN finding_occurrences o ON findings.id=o.finding_id WHERE o.scan_id=? ORDER BY identity_anchor",
        )
        .all(scanId);
      assert.deepEqual(
        rows.map((row) => row.identity_anchor),
        expected,
      );
      const scan = db
        .prepare(
          "SELECT seal_manifest_digest, completion_warnings_json FROM scans WHERE id=?",
        )
        .get(scanId)!;
      assert.ok(scan.seal_manifest_digest);
      if (!present)
        assert.match(
          String(scan.completion_warnings_json),
          /missing scan artifact/,
        );
    });
  });
}
