import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { artifactFixture, type ScanClaim } from "./artifact-server-fixture.ts";
import { importPluginSource } from "./import-module.ts";
import { finding, workerDraft } from "./scan-draft-fixture.ts";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";

const { scanWriteCommand } = await importPluginSource(
  "src/workbench/scan-draft.ts",
);
const linux = { skip: process.platform !== "linux" };
const writeCommand = "write-scan-draft";

async function fixture(t: TestContext, deep = false) {
  const f = await createWorkbenchFixture(t);
  const start = deep ? "begin-deep-scan" : "start-headless-standard-scan";
  const started = await f.command(start, f.request);
  const { scanId, scanDir } = started.scan ?? started.deepScan;
  const db = f.openDatabase();
  db.prepare(
    `UPDATE scans SET handoff_status='delivered', handoff_claim_token=NULL,
    continuation_thread_id='owner',phase='preflight' WHERE id=?`,
  ).run(scanId);
  const stage = join(scanDir, "drafts");
  await mkdir(stage, { recursive: true });
  const req = {
    scanId,
    modelThreadId: "owner",
    draftPath: join(stage, "abc.json"),
    checkpointPath: join(stage, "def.checkpoint.json"),
  };
  const input = {
    ...workerDraft([finding("test", "src/app.py")]),
    scanId,
    threatModel: { summary: "Privileged café" },
    complete: true,
  };
  const draft = {
    manifest: {
      scan: {
        scope: { summary: "Check paths" },
        target: { kind: "directory_snapshot" },
        threatModel: input.threatModel,
      },
    },
    findings: { findings: input.findings },
    reviewState: input.reviewState,
    ...(deep
      ? { deepScanPublication: { resultPath: null, coordinatorGeneration: 2 } }
      : {}),
  };
  if (deep)
    db.prepare(
      "UPDATE deep_scan_runs SET coordinator_generation=2 WHERE scan_id=?",
    ).run(scanId);
  await writeFile(req.checkpointPath, JSON.stringify(input));
  await writeFile(req.draftPath, JSON.stringify(draft));
  const native = (command: string, payload: unknown) =>
    scanWriteCommand(f.state, command, payload);
  const read = (name: string) => readFile(join(scanDir, name), "utf8");
  return { ...f, native, scanId, scanDir, req, input, draft, db, read };
}

test("an unfinished dependency chain check can be checkpointed and explicitly deferred", async (t) => {
  const { native, req, draft, db, scanId } = await fixture(t);
  db.prepare("UPDATE scans SET include_dependencies=1 WHERE id=?").run(scanId);
  const save = async (complete: boolean, deferred: object[] = []) => {
    await writeFile(
      req.draftPath,
      JSON.stringify({
        ...draft,
        manifest: { scan: { ...draft.manifest.scan, complete } },
        reviewState: { ...draft.reviewState, deferred },
      }),
    );
    return native(writeCommand, { ...req, checkpointPath: undefined });
  };
  await save(false);
  await assert.rejects(save(true), /dependency-chain-review/);
  const task = {
    id: "dependency-chain-review",
    reason: "Parser source unavailable.",
  };
  await assert.rejects(save(true, [task]), /unverifiedStep/);
  await save(true, [
    {
      ...task,
      unverifiedStep: "An upload reaches the vulnerable parser.",
      evidenceNeeded: "Source of the deployed parser.",
    },
  ]);
});

test(
  "bound drafts, checkpoints, model and Standard progress match the CLI",
  linux,
  async (t) => {
    const f = await fixture(t);
    const { scanId, req, read, db } = f;
    const progress = () =>
      db.prepare("SELECT phase FROM scans WHERE id=?").get(scanId)!.phase;
    const result = await f.native(writeCommand, req);
    assert.equal(progress(), "reporting");
    async function outputs() {
      const head = JSON.parse(await read("checkpoint-head.json"));
      const projected = await read("checkpoints/" + head.checkpoint);
      assert.equal(head.checkpoint, hash("sha256", projected) + ".json");
      const text = await read("scan-manifest.json");
      const manifest = JSON.parse(text);
      assert.deepEqual(manifest.scan.review, { excludedPaths: [] });
      return [
        text.replace(manifest.scan.completedAt, "NOW"),
        projected,
        await read("findings.json"),
        await read("threatmodel.md"),
      ];
    }
    const current = await outputs();
    db.prepare("UPDATE scans SET phase='preflight' WHERE id=?").run(scanId);
    assert.deepEqual(await f.command(writeCommand, req), result);
    assert.equal(progress(), "reporting");
    assert.deepEqual(await outputs(), current);
    const stale = { ...req, expectedDraftDigest: "old" };
    await assert.rejects(f.native(writeCommand, stale), /scan_draft_conflict/);
    await assert.rejects(f.command(writeCommand, stale), /scan_draft_conflict/);
    await writeFile(req.checkpointPath, '{"value":9007199254740993}');
    await assert.rejects(f.native(writeCommand, req), /Unsafe integer/);
    assert.deepEqual(await outputs(), current);
  },
);

test("appending leads retains checkpoint metadata and refuses a different selected draft", async (t) => {
  const f = await fixture(t);
  const { req, scanDir, scanId, draft, read } = f;
  const write = async (value: unknown) => {
    await writeFile(req.draftPath, JSON.stringify(value));
    return f.native(writeCommand, {
      scanId,
      draftPath: req.draftPath,
      modelThreadId: req.modelThreadId,
    });
  };
  await write({
    ...draft,
    reviewState: { ...draft.reviewState, inventoryStrategy: "custom" },
  });
  const original = await read("findings.json");
  const append = {
    ...draft,
    findings: {
      findings: [...draft.findings.findings, finding("other", "src/api.py")],
    },
    requireMatchingCheckpoint: true,
  };
  assert.equal((await write(append)).status, "draft_written");
  const head = await read("checkpoint-head.json");
  const selected = JSON.parse(
    await read("checkpoints/" + JSON.parse(head).checkpoint),
  );
  assert.equal(selected.reviewState.inventoryStrategy, "custom");
  // The selected checkpoint has an extra finding even though the canonical
  // files were written more recently.
  await writeFile(join(scanDir, "findings.json"), original);
  assert.deepEqual(await write(append), {
    scanId,
    status: "checkpoint_conflict",
  });
  assert.equal(await read("checkpoint-head.json"), head);
  assert.equal(await read("findings.json"), original);
});

test(
  "Deep receipts replay across interpreters and reject changed results or lease",
  linux,
  async (t) => {
    const f = await fixture(t, true);
    const { req, db, scanId, scanDir, read } = f;
    const receipt = "drafts/abc.accepted.json";
    const native = await f.native(writeCommand, req);
    const issued = JSON.parse(await read(receipt));
    assert.deepEqual(issued.input, { ...f.draft, checkpoint: f.input });
    const stale = { ...req, expectedDraftDigest: "old" };
    assert.deepEqual(await f.command(writeCommand, stale), native);
    await rm(join(scanDir, receipt));
    assert.deepEqual(await f.command(writeCommand, req), native);
    assert.deepEqual(await f.native(writeCommand, stale), native);
    const manifest = await read("scan-manifest.json");
    await writeFile(join(scanDir, "findings.json"), "{}");
    await assert.rejects(
      f.native(writeCommand, req),
      /changed after publication/,
    );
    db.prepare(
      "UPDATE deep_scan_runs SET coordinator_generation=3 WHERE scan_id=?",
    ).run(scanId);
    await assert.rejects(f.native(writeCommand, req), /newer generation/);
    assert.equal(await read("scan-manifest.json"), manifest);
  },
);

test(
  "supplemental writes reject other owners, reserved paths, links and a claimed seal",
  linux,
  async (t) => {
    const f = await fixture(t);
    const { scanDir, scanId, read } = f;
    const command = "save-scan-artifact";
    const req = {
      scanId,
      modelThreadId: "owner",
      artifactPath: "artifacts/note",
    };
    const content = Buffer.from([255, 0, 9]);
    const payload = { ...req, content: content.toString("base64") };
    assert.deepEqual(
      await f.native(command, payload),
      await f.command(command, req, content),
    );
    assert.deepEqual(await readFile(join(scanDir, req.artifactPath)), content);
    await assert.rejects(
      f.native(command, { ...payload, modelThreadId: "foreign" }),
      /owning Codex thread/,
    );
    await assert.rejects(
      f.native(command, {
        ...payload,
        artifactPath: "artifacts/./deep_discovery/file",
      }),
    );
    await symlink("note", join(scanDir, "artifacts/link"));
    await assert.rejects(
      f.native(command, { ...payload, artifactPath: "artifacts/link" }),
      /non-symlink/,
    );
    const seal = JSON.stringify({
      scan: { artifacts: [{ path: "findings.json" }] },
    });
    await writeFile(join(scanDir, "scan-manifest.json"), seal);
    await assert.rejects(f.native(command, payload), /sealed/);
    await assert.rejects(f.native(writeCommand, f.req), /sealed/);
    assert.equal(await read("scan-manifest.json"), seal);
  },
);

test(
  "bundled MCP saves and reads evidence and records scoped drafts with an empty PATH",
  linux,
  async (t) => {
    const { repo, connect } = await artifactFixture(t);
    const client = await connect({ PATH: "" });
    const { scanId, scanDir, handoffClaimToken } = await client.call<ScanClaim>(
      "start_codex_security_standard_scan",
      { targetPath: repo },
    );
    const claim = { scanId, handoffClaimToken };
    const path = "artifacts/receipt",
      content = "Evidence\0 café";
    for (const auth of [{ targetPath: repo }, claim]) {
      const args = { ...auth, path, storage: "persistent" };
      await client.call("save_codex_security_artifact", { ...args, content });
      assert.equal(
        (await client.call("read_codex_security_artifact", args)).content,
        content,
      );
    }
    await client.call("record_codex_security_scan_draft", {
      ...workerDraft([finding("test", "src/fixture.py")]),
      ...claim,
      complete: true,
      threatModel: { summary: "Scan-specific controls" },
    });
    const head = JSON.parse(
      await readFile(join(scanDir, "checkpoint-head.json"), "utf8"),
    );
    const snapshot = JSON.parse(
      await readFile(join(scanDir, "checkpoints", head.checkpoint), "utf8"),
    );
    assert.equal(snapshot.scanId, scanId);
    assert.equal(snapshot.findings.length, 1);
    assert.match(
      await readFile(join(scanDir, "threatmodel.md"), "utf8"),
      /Scan-specific controls/,
    );
  },
);

test(
  "a stopped prepared Deep draft recovers its projected and input checkpoints",
  linux,
  async (t) => {
    const f = await fixture(t, true);
    const { req, db, scanId, read } = f;
    const partial = { ...f.input, complete: false, findings: [] };
    const partialDraft = {
      ...f.draft,
      deepScanPublication: undefined,
      findings: { findings: [] },
      manifest: { scan: { ...f.draft.manifest.scan, complete: false } },
    };
    await writeFile(req.checkpointPath, JSON.stringify(partial));
    await writeFile(req.draftPath, JSON.stringify(partialDraft));
    await f.native(writeCommand, req);
    const previous = JSON.parse(await read("checkpoint-head.json"));
    await writeFile(req.checkpointPath, JSON.stringify(f.input));
    await writeFile(req.draftPath, JSON.stringify(f.draft));
    await f.native(writeCommand, req);
    db.prepare(
      "UPDATE deep_scan_runs SET status='succeeded', terminal_reason='saturated' WHERE scan_id=?",
    ).run(scanId);
    const head = JSON.parse(await read("checkpoint-head.json"));
    assert.notEqual(head.checkpoint, head.inputCheckpoint);
    await f.command("prepare-scan-completion", { scanId });
    const inputPath = join(f.scanDir, "checkpoints", head.inputCheckpoint);
    const input = await readFile(inputPath);
    await writeFile(inputPath, Buffer.concat([input, Buffer.from(" ")]));
    const stopped = await f.command("fail-scan", {
      scanId,
      message: "stopped",
    });
    assert.equal(stopped.scan.sealManifestDigest, null);
    await writeFile(inputPath, input);
    const restored = await f.command("recover-scan-results", { scanId });
    assert.equal(restored.scan.findings.length, 1);
    assert.equal(restored.scan.resultsRecoveryNeeded, false);
    const saved = JSON.parse(await read("scan-manifest.json")).scan
      .preservedSources;
    assert.ok(saved["checkpoints/" + head.inputCheckpoint]);
    assert.ok(saved["checkpoints/" + head.checkpoint]);
    assert.equal(saved["checkpoints/" + previous.checkpoint], undefined);
    assert.equal(saved["checkpoints/" + previous.inputCheckpoint], undefined);
    assert.deepEqual(
      await f.command("preserve-scan-results", { scanId }),
      restored,
    );
  },
);

test(
  "a paused Deep Scan rejects drafts and checkpoints until resumed",
  linux,
  async (t) => {
    const f = await fixture(t, true);
    await f.command("fail-deep-scan", {
      scanId: f.scanId,
      coordinatorGeneration: 2,
      deepStatus: "usage_limit",
      message: "You’ve hit your usage limit.",
    });
    for (const complete of [false, true]) {
      await writeFile(
        f.req.checkpointPath,
        JSON.stringify({ ...f.input, complete }),
      );
      await assert.rejects(
        f.native(writeCommand, f.req),
        /Resume the paused Deep Scan/,
      );
    }
    for (const name of [
      "checkpoint-head.json",
      "scan-manifest.json",
      "findings.json",
    ])
      await assert.rejects(f.read(name), { code: "ENOENT" });
  },
);
