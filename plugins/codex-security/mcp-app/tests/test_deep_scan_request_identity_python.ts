import assert from "node:assert/strict";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import {
  createWorkbenchFixture,
  writePrivateFile,
} from "./workbench-command-fixture.ts";

const draft = "Review the draft document.";
const final = "Review the final document.";

async function savedRequest(t: TestContext, original: string | null) {
  const {
    request: owner,
    command,
    openDatabase,
  } = await createWorkbenchFixture(t);
  const other = { ...owner, threadId: "other" };
  async function start(
    args: Record<string, string>,
    context: string | null = null,
  ) {
    const { deepScan, startDisposition: disposition } = await command(
      "begin-deep-scan",
      { ...args, userContextStdin: context !== null },
      context ?? undefined,
    );
    const { scanId, scanDir, userContext } = deepScan;
    return { scanId, scanDir, userContext, disposition };
  }
  async function create(args: Record<string, string>, input: string | null) {
    const run = await start(args, input);
    assert.equal(run.disposition, "created");
    assert.equal(run.userContext, input);
    assert.notEqual(run.scanId, args.confirmedConcurrentScanId);
    return run;
  }
  const first = await create(owner, original);
  const { scanId, scanDir } = first;
  const db = openDatabase();
  const next = { ...other, confirmedConcurrentScanId: scanId };
  const byId = { scanId, threadId: owner.threadId };
  return {
    first,
    db,
    edit: (context: string | null) =>
      command(
        "update-scan-context",
        { ...byId, userContextStdin: true },
        context ?? "",
      ),
    get: () => command("get-scan", { scanId }),
    resume: (id = scanId) =>
      start(id === scanId ? byId : { scanId: id, threadId: other.threadId }),
    begin: (context: string | null) => start(owner, context),
    join: () => start(other, original),
    joined: { ...first, disposition: "joined" },
    replace: (input: string | null) => create(next, input),
    snapshot(id = scanId) {
      const sql =
        "SELECT discovery_user_context_json AS context FROM deep_scan_runs WHERE scan_id = ?";
      return db.prepare(sql).get(id)?.context;
    },
    async markSucceeded() {
      const file = "artifacts/deep_discovery/coordinator-manifest.json";
      const manifest = join(scanDir, file);
      await writePrivateFile(manifest, '{"status":"succeeded"}\n');
      db.prepare(
        `UPDATE deep_scan_runs SET status = 'succeeded', phase = 'terminal',
        terminal_reason = 'saturated', manifest_path = ?, completed_at = updated_at
        WHERE scan_id = ?`,
      ).run(manifest, scanId);
    },
  };
}

for (const [change, original, edited] of [
  ["replacing", draft, "Review the café notes."],
  ["clearing", draft, null],
  ["adding", null, final],
] as const) {
  test(`saved request identity survives ${change} context`, async (t) => {
    const f = await savedRequest(t, original);
    await f.edit(edited);
    assert.deepEqual(await f.begin("An unrelated document."), f.joined);
    assert.deepEqual(await f.resume(), f.joined);
    await f.markSucceeded();
    assert.deepEqual(await f.join(), f.joined);
    assert.equal((await f.get()).scan.userContext, edited);
    await f.replace(edited);
  });
}

for (const mode of ["begin", "resume"]) {
  test(`saved request identity after table repair on ${mode}`, async (t) => {
    const f = await savedRequest(t, draft);
    f.db.exec(`DROP TABLE deep_scan_dedup_inputs;
      DROP TABLE deep_scan_merge_claims;
      DROP TABLE deep_scan_attempt_sessions;
      DROP TABLE deep_scan_attempts;
      DROP TABLE deep_scan_workers;
      DROP TABLE deep_scan_runs;`);
    const resume = mode === "resume";
    const run = resume ? await f.resume() : await f.replace(final);
    if (resume) assert.deepEqual(run, f.first);
    const { scanId, userContext } = run;
    const joined = await f.resume(scanId);
    assert.deepEqual(joined, { ...run, disposition: "joined" });
    assert.equal(f.snapshot(scanId), JSON.stringify(userContext));
  });
}

for (const [receipt, context] of [
  ["recorded", null],
  ["missing", draft],
] as const) {
  test(`saved request identity stays unknown with migration 47 ${receipt}`, async (t) => {
    const f = await savedRequest(t, context);
    await f.markSucceeded();
    f.db.exec(
      "ALTER TABLE deep_scan_runs DROP COLUMN discovery_user_context_json",
    );
    if (receipt === "missing")
      f.db.exec("DELETE FROM schema_migrations WHERE version = 47");
    assert.deepEqual(await f.resume(), f.joined);
    const replacement = await f.replace(context);
    assert.equal(f.snapshot(), null);
    assert.equal(f.snapshot(replacement.scanId), JSON.stringify(context));
  });
}
