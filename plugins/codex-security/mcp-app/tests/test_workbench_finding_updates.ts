import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { importPluginSource } from "./import-module.ts";
import { finding, reviewSurface } from "./scan-draft-fixture.ts";
import {
  createDeepScan,
  createWorkerFixture,
  insertWorker,
  writePrivateFile,
} from "./workbench-command-fixture.ts";
import { applyMigrations, open } from "./workbench-database-fixture.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

const { dispatchWorkbench } = await importPluginSource(
  "src/workbench/commands.ts",
);
const linux = { skip: process.platform !== "linux" };
const list = "list-finding-updates";
const path = "fixture.py";

async function fixture(t: TestContext, diff?: "refs" | "working_tree") {
  const f = await createRepositoryHistory(t);
  if (diff) await writeFile(join(f.targetPath, path), "new contents");
  if (diff === "refs") f.commit("-qam", "change");
  const { scanId, scanDir, manifest } = await f.registerDraft("live", diff);
  const { scan } = JSON.parse(await readFile(manifest, "utf8"));
  const draftPath = join(scanDir, "drafts", "abc.json");
  const invoke = (name: string, fields = {}) =>
    dispatchWorkbench(name, f.state, { scanId, ...fields });
  const first = finding("first", path);
  const surfaces: object[] = [];
  async function publish(findings: object[], complete = false, fields = {}) {
    await writePrivateFile(
      draftPath,
      JSON.stringify({
        manifest: {
          scan: { target: scan.target, scope: scan.scope, complete },
        },
        findings: { findings },
        reviewState: { surfaces, explicitExclusions: [], deferred: [] },
      }),
    );
    return invoke("write-scan-draft", { draftPath, ...fields });
  }
  return {
    ...f,
    db: f.openDatabase(),
    scanDir,
    scanId,
    scan,
    first,
    surfaces,
    publish,
    invoke,
    feed: (afterCursor = 0, limit = 20) => invoke(list, { afterCursor, limit }),
  };
}

for (const diff of ["refs", "working_tree"] as const) {
  test(
    `${diff} changes keep their sealed ID and legacy replay requires a known local origin`,
    linux,
    async (t) => {
      const { first, publish, feed, invoke, db, scanId, scanDir, command } =
        await fixture(t, diff);
      await publish([first]);
      const [reviewed] = (await command(list, { scanId, afterCursor: 0 }))
        .updates;
      assert.equal(reviewed.kind, "reviewed");
      assert.equal(reviewed.locations[0].file, path);
      const replacement = {
        ...first,
        identity: { anchor: "moved" },
        locations: [{ path: "unchanged.py", startLine: 1 }],
        provenance: { ...first.provenance, previousFindings: [first] },
      };
      await publish([replacement]);
      assert.deepEqual((await feed(1)).updates, []);
      await publish([{ ...first, severity: { level: "medium" } }], true);
      const [changed] = (await feed(1)).updates;
      assert.deepEqual(changed.changedFields, ["severity"]);
      await invoke("complete-scan");
      const {
        updates: [final],
        status,
      } = await feed(2);
      assert.equal(status, "complete");
      assert.equal(final.kind, "finalized");
      const [saved] = JSON.parse(
        await readFile(join(scanDir, "findings.json"), "utf8"),
      ).findings;
      for (const event of [reviewed, changed, final])
        assert.equal(event.findingId, saved.findingId);
      const { recipe } = await invoke("get-scan-recipe");
      assert.equal("_codexSecurityHostedScanId" in recipe, false);
      db.prepare("UPDATE scans SET recipe_json=?").run(JSON.stringify(recipe));
      db.exec(
        "DROP TABLE scan_finding_updates; DELETE FROM schema_migrations WHERE version=87",
      );
      if (diff === "refs") await assert.rejects(feed(), /available for local/);
      else assert.deepEqual((await feed()).updates, [{ ...final, cursor: 1 }]);
    },
  );
}

test(
  "missing diff inventory skips the feed without losing the accepted checkpoint",
  linux,
  async (t) => {
    const { db, publish, first, scanDir, feed } = await fixture(t, "refs");
    db.prepare("UPDATE scans SET source_scopes_json=?").run(
      '{"diffPaths":null}',
    );
    await publish([first]);
    await readFile(join(scanDir, "checkpoint-head.json"));
    assert.deepEqual((await feed()).updates, []);
  },
);

test(
  "hosted scans have no local feed and only hosted Standard preserves the first thread",
  linux,
  async (t) => {
    const { command, targetPath, scanRoot } = await createRepositoryHistory(t);
    for (const kind of ["refs", "repository"]) {
      const scanDir = join(scanRoot, kind);
      await mkdir(scanDir, { recursive: true, mode: 0o700 });
      const { scanId } = await command(
        "register-cli-scan",
        {
          repository: targetPath,
          scanDir,
          registrationJsonStdin: true,
        },
        JSON.stringify({
          hosted: true,
          recipe: {
            repository: targetPath,
            mode: "standard",
            config: {},
            target: { kind, paths: [], base: "HEAD", head: "HEAD" },
          },
        }),
      );
      await assert.rejects(command(list, { scanId }), /available for local/);
      await command("set-scan-thread", { scanId, threadId: "first" });
      const { threadId } = await command("set-scan-thread", {
        scanId,
        threadId: "second",
      });
      assert.equal(threadId, kind === "refs" ? "second" : "first");
    }
  },
);

test(
  "Standard checkpoints retain omissions, distinguish siblings and retire only rejected or superseded observations",
  linux,
  async (t) => {
    const { publish, feed, scan, surfaces, first, invoke } = await fixture(t);
    const provenance = { ...first.provenance, candidateId: "a" };
    const current = { ...first, provenance };
    const sibling = {
      ...current,
      identity: { ...first.identity, instance: "other" },
    };
    const other = {
      ...finding("another", path),
      provenance: { ...provenance, candidateId: "b" },
    };
    const batch = [current, sibling, other];
    scan.scope.validationMode = "custom_pending";
    await publish(batch);
    delete scan.scope.validationMode;
    await assert.rejects(
      publish(batch, false, { expectedDraftDigest: "stale" }),
      /scan_draft_conflict/,
    );
    assert.deepEqual((await feed()).updates, []);
    await publish(batch);
    await publish(batch);
    const page = await feed(0, 2);
    assert.equal(page.hasMore, true);
    assert.equal(page.nextCursor, 2);
    const [initial, retained] = page.updates;
    const [removed] = (await feed(2)).updates;
    await publish([]);
    assert.deepEqual((await feed(3)).updates, []);
    surfaces.push({
      id: "closed",
      label: "ruled out",
      candidateId: "b",
      disposition: "rejected",
      receiptRefs: [],
    });
    await publish([]);
    assert.deepEqual((await feed(3)).updates, [
      { ...removed, cursor: 4, kind: "withdrawn" },
    ]);
    surfaces.pop();
    await publish([other]);
    assert.deepEqual((await feed(4)).updates, [{ ...removed, cursor: 5 }]);
    const interim = {
      ...current,
      identity: { anchor: "interim" },
      provenance: { ...provenance, previousFindings: [current] },
    };
    const replacement = {
      ...current,
      identity: { anchor: "corrected" },
      provenance: {
        ...provenance,
        previousFindings: [{ legacy: true }, interim],
        sourceFindings: [{ finding: sibling }],
      },
    };
    await publish([replacement]);
    const [corrected, withdrawn] = (await feed(5)).updates;
    assert.equal(corrected.kind, "reviewed");
    assert.deepEqual(withdrawn, { ...initial, cursor: 7, kind: "withdrawn" });
    assert.notEqual(corrected.findingId, retained.findingId);
    await publish([{ ...other, remediation: "new remediation" }]);
    assert.deepEqual((await feed(7)).updates[0].changedFields, ["remediation"]);
    await assert.rejects(invoke(list, { limit: 21 }), /cannot exceed 20/);
  },
);

for (const [diff, command] of [
  [undefined, "complete-scan"],
  ["refs", "complete-scan"],
  [undefined, "fail-scan"],
  ["working_tree", "cancel-scan"],
] as const) {
  test(
    `${diff ?? "standard"} ${command} retains a finding when its withdrawal loses a receipt`,
    linux,
    async (t) => {
      const { publish, feed, surfaces, scanDir, invoke } = await fixture(
        t,
        diff,
      );
      const ids = ["lost", "verified"];
      const rows = ids.map((id) => ({
        ...finding(id, path),
        provenance: { source: "local_plugin", candidateId: id },
      }));
      await publish(rows);
      const [first] = (await feed()).updates;
      for (const candidateId of ids) {
        const receipt = `artifacts/${candidateId}.txt`;
        await writePrivateFile(join(scanDir, receipt), "Reviewed the caller.");
        surfaces.push({
          ...reviewSurface(candidateId, candidateId, "rejected", [receipt]),
          candidateId,
        });
      }
      const complete = command === "complete-scan";
      await publish([], complete);
      assert.deepEqual(
        (await feed(2)).updates.map((row: { kind: string }) => row.kind),
        ["withdrawn", "withdrawn"],
      );
      await rm(join(scanDir, "artifacts/lost.txt"));
      await invoke(
        command,
        command === "fail-scan" ? { message: "Cost limit exceeded." } : {},
      );
      const { findings } = JSON.parse(
        await readFile(join(scanDir, "findings.json"), "utf8"),
      );
      assert.equal(findings.length, 1);
      assert.equal(findings[0].findingId, first.findingId);
      const { updates } = await feed(4);
      assert.equal(updates.length, 1);
      assert.equal(updates[0].kind, complete ? "finalized" : "reviewed");
      assert.equal(updates[0].findingId, first.findingId);
    },
  );
}

test(
  "an aborted terminal append replays exactly the missing changes and withdrawals",
  linux,
  async (t) => {
    const { db, invoke, feed, first, publish, surfaces } = await fixture(t);
    const other = finding("removed", path);
    await publish([
      first,
      { ...other, provenance: { ...other.provenance, candidateId: "removed" } },
    ]);
    const [kept, removed] = (await feed()).updates;
    surfaces.push({
      id: "removed",
      candidateId: "removed",
      label: "Reviewed second observation",
      disposition: "rejected",
      notes: "Ruled out after reviewing the caller.",
      receiptRefs: [],
    });
    // Losing an optional checkpoint append leaves the old IDs in the journal.
    db.exec(`CREATE TRIGGER fail_checkpoint BEFORE INSERT ON scan_finding_updates
      BEGIN SELECT RAISE(ABORT,'checkpoint unavailable'); END`);
    await publish([{ ...first, severity: { level: "low" } }], true);
    db.exec("DROP TRIGGER fail_checkpoint");
    // Reject the second insert so the first must also be rolled back.
    db.exec(`CREATE TRIGGER fail_feed BEFORE INSERT ON scan_finding_updates
    WHEN NEW.kind='finalized' BEGIN SELECT RAISE(ABORT,'feed unavailable'); END`);
    await invoke("complete-scan");
    assert.match(
      String(
        db.prepare("SELECT completion_warnings_json FROM scans").get()
          ?.completion_warnings_json,
      ),
      /feed unavailable/,
    );
    assert.equal(
      db.prepare("SELECT count(*) AS n FROM scan_finding_updates").get()?.n,
      2,
    );
    for (const [cursor, kind, id] of [
      [3, "updated", kept.findingId],
      [4, "finalized", kept.findingId],
      [5, "withdrawn", removed.findingId],
    ] as const) {
      const page = await feed(cursor - 1, 1);
      assert.equal(page.status, "complete");
      assert.deepEqual(await feed(cursor - 1, 1), page);
      assert.deepEqual(
        [page.nextCursor, page.updates[0].kind, page.updates[0].findingId],
        [cursor, kind, id],
      );
      assert.equal(page.hasMore, cursor < 5);
    }
    assert.deepEqual((await feed(5)).updates, []);
  },
);

test(
  "legacy index replay verifies pending validation, missing details and unpinned artifacts",
  linux,
  async (t) => {
    const { db, invoke, feed, scanDir, publish, first } = await fixture(t);
    await publish([first], true);
    db.exec("DELETE FROM scan_finding_updates");
    db.exec(
      "CREATE TRIGGER fail_feed BEFORE INSERT ON scan_finding_updates BEGIN SELECT RAISE(ABORT,'unavailable'); END",
    );
    await invoke("complete-scan");
    const result = await feed();
    assert.equal(result.updates[0].kind, "finalized");
    db.exec(
      "UPDATE scans SET completion_warnings_json='[]'; UPDATE finding_occurrences SET details_json='{}'",
    );
    assert.deepEqual(await feed(), result);
    db.exec("UPDATE scans SET seal_manifest_digest=NULL");
    assert.deepEqual(await feed(), result);
    await writeFile(join(scanDir, "findings.json"), "{}");
    assert.deepEqual((await feed()).updates, []);
  },
);

test(
  "custom validation cannot be mistaken for a reviewed checkpoint or sealed result",
  linux,
  async (t) => {
    const { db, invoke, feed, scan, publish, first } = await fixture(t);
    db.exec(
      "UPDATE scans SET recipe_json=json_set(recipe_json,'$.validationMode','custom')",
    );
    await publish([first]);
    assert.deepEqual((await feed()).updates, []);
    scan.scope.validationMode = "custom_pending";
    await publish([first], true);
    await invoke("complete-scan");
    assert.deepEqual((await feed()).updates, []);
    db.exec("UPDATE scans SET seal_manifest_digest=NULL");
    assert.deepEqual((await feed()).updates, []);
  },
);

test(
  "Deep admissions publish only the selected valid cumulative reduction",
  linux,
  async (t) => {
    const { db, state, scanId, scanDir, request } = await createDeepScan(t);
    const run = (name: string, fields = {}) =>
      dispatchWorkbench(name, state, { scanId, ...fields });
    const feed = (afterCursor = 0) => run(list, { afterCursor });
    let generation = 2;
    db.exec("UPDATE deep_scan_runs SET coordinator_generation=2");
    db.exec("UPDATE scans SET scope='fixture.py'");
    const first = finding("first", path);
    const sibling = finding("other", path);
    async function stage(pass: number, findings: object[], complete = true) {
      const worker = await createWorkerFixture(
        { scanDir, scanId },
        "worker-" + pass,
        "discovery",
      );
      insertWorker(db, worker, "succeeded");
      db.prepare(
        "UPDATE deep_scan_workers SET merge_state='buffered' WHERE id=?",
      ).run(worker.id);
      const resultManifestPath = join(scanDir, "dedup-" + pass, "result.json");
      await writePrivateFile(
        resultManifestPath,
        JSON.stringify({ scanId, findings, complete }),
      );
      const workerId = randomUUID();
      return (coordinatorGeneration = generation) =>
        run("record-deep-scan-iteration", {
          workerId,
          resultManifestPath,
          coordinatorGeneration,
          inputWorkerId: [worker.id],
          noNewStreak: 0,
          consecutiveErrors: 0,
        });
    }
    const firstPass = await stage(2, [
      first,
      sibling,
      finding("out", "other/file.py"),
    ]);
    await assert.rejects(firstPass(1), /coordinator/i);
    assert.deepEqual((await feed()).updates, []);
    await firstPass();
    await firstPass();
    const { updates } = await feed();
    assert.deepEqual(
      updates.map((row: { title: string }) => row.title),
      [first.title, sibling.title],
    );
    // A quota pause keeps prior reviews visible. Resuming cannot publish
    // them twice, and the old coordinator cannot add to the feed.
    await run("fail-deep-scan", {
      coordinatorGeneration: generation,
      deepStatus: "usage_limit",
      message: "You’ve hit your usage limit.",
    });
    assert.deepEqual((await feed()).updates, updates);
    await assert.rejects(firstPass(), /Only a running Deep Scan/);
    const { deepScan } = await run("begin-deep-scan", {
      threadId: request.threadId,
      workflowVersion: "deep-scan-mcp/v1",
      coordinatorGeneration: generation,
    });
    generation = deepScan.coordinatorGeneration;
    await assert.rejects(firstPass(2), /newer generation/);
    await firstPass();
    await (
      await stage(1, [])
    )();
    await (
      await stage(3, [], false)
    )();
    await (
      await stage(4, [{ ...first, severity: { level: "bad" } }])
    )();
    assert.deepEqual((await feed(2)).updates, []);
    await (
      await stage(5, [{ ...first, severity: { level: "medium" } }])
    )();
    const [changed, withdrawn] = (await feed(2)).updates;
    assert.deepEqual(changed.changedFields, ["severity"]);
    assert.equal(changed.findingId, updates[0].findingId);
    assert.deepEqual(withdrawn, {
      ...updates[1],
      cursor: 4,
      kind: "withdrawn",
    });
    db.prepare("UPDATE deep_scan_runs SET manifest_path=?").run(
      join(scanDir, "scan-manifest.json"),
    );
    await (
      await stage(6, [])
    )();
    assert.deepEqual((await feed(4)).updates, []);
  },
);

test("migration 87 preserves either preview receipt and rejects a conflicting journal version atomically", (t) => {
  const db = open(t);
  const receipt = (version: number) =>
    db.prepare("SELECT * FROM schema_migrations WHERE version=?").get(version);
  for (const version of [87, 81]) {
    const original = receipt(version);
    if (version === 81)
      db.exec("ALTER TABLE scans DROP COLUMN investigation_policy");
    db.prepare("UPDATE schema_migrations SET version=73 WHERE version=?").run(
      version,
    );
    applyMigrations(db);
    assert.equal(receipt(version)?.name, original?.name);
    if (version === 87) assert.deepEqual(receipt(version), original);
  }
  db.prepare("SELECT investigation_policy FROM scans").all();
  db.exec(
    "DELETE FROM schema_migrations WHERE version=87; DROP TABLE scan_finding_updates",
  );
  db.exec("ALTER TABLE finding_decisions ADD COLUMN decision_sequence INTEGER");
  db.exec(
    "INSERT INTO schema_migrations VALUES (73,'preserve finding decision append chronology','preview-time')",
  );
  applyMigrations(db);
  applyMigrations(db);
  assert.equal(receipt(73)?.applied_at, "preview-time");
  assert.equal(receipt(87)?.name, "Standard scan reviewed finding updates");
  db.exec(
    "UPDATE schema_migrations SET name='unrecognized preview' WHERE version=87",
  );
  const history = () =>
    db.prepare("SELECT * FROM schema_migrations ORDER BY version").all();
  const before = history();
  assert.throws(
    () => applyMigrations(db),
    /Unsupported workbench migration 87.*unrecognized preview/,
  );
  assert.deepEqual(history(), before);
});

test(
  "preview data cannot override finding identity or the pagination cursor",
  linux,
  async (t) => {
    const { db, scanId, first, feed, publish } = await fixture(t);
    await publish([first]);
    const expected = await feed();
    assert.equal(expected.updates.length, 1);
    db.prepare(
      "UPDATE scan_finding_updates SET preview_json=json_set(preview_json, '$.cursor', 909, '$.findingId', 'wrong') WHERE scan_id=?",
    ).run(scanId);
    assert.deepEqual(await feed(), expected);
  },
);
