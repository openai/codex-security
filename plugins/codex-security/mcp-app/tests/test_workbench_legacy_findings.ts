import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { chmod, mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { importPluginSource } from "./import-module.ts";
import { pipedWorkbench as native } from "./support/commands.ts";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";

test("direct progress reads reject older schemas without creating migration receipts", async (t) => {
  const { state } = await createWorkbenchFixture(t);
  await mkdir(state);
  const path = join(state, "workbench.sqlite3");
  const scanId = randomUUID();
  const db = new DatabaseSync(path);
  db.exec("CREATE TABLE scans(id TEXT PRIMARY KEY)");
  db.prepare("INSERT INTO scans VALUES (?)").run(scanId);
  db.close();
  const bytes = await readFile(path);
  assert.throws(
    () => native(state, "get-scan-progress", { scanId }),
    /no such (table|column)/,
  );
  assert.deepEqual(await readFile(path), bytes);
});

test(
  "restores and pins matching sealed findings only after authorizing the reader",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { state, registerDraft, command, openDatabase } =
      await createWorkbenchFixture(t);
    const complete = async (name: string) => {
      const { scanDir, scanId, manifest } = await registerDraft(name);
      const { scan } = await command("complete-scan", { scanId });
      return {
        scanId,
        scanDir,
        manifest,
        occurrenceId: scan.findings[0].occurrenceId,
      };
    };
    const { scanId, scanDir, occurrenceId, manifest } = await complete("first");
    const db = openDatabase();
    const digest = () =>
      db
        .prepare("SELECT seal_manifest_digest FROM scans WHERE id=?")
        .get(scanId)!.seal_manifest_digest;
    const details = () =>
      JSON.parse(
        String(
          db
            .prepare("SELECT details_json FROM finding_occurrences WHERE id=?")
            .get(occurrenceId)!.details_json,
        ),
      );
    const clear = () =>
      db
        .prepare("UPDATE finding_occurrences SET details_json='{}' WHERE id=?")
        .run(occurrenceId);
    const original = details();
    const pin = digest();
    const report = join(scanDir, "report.md");
    const fields = { scanId: scanId.slice(0, 12), offset: 100 };
    const page = () => native(state, "list-findings", fields);
    const get = (extra: object = {}) =>
      native(state, "get-scan", { scanId, ...extra });

    clear();
    const seal = db.prepare(
      "UPDATE scans SET seal_manifest_digest=? WHERE id=?",
    );
    seal.run(null, scanId);
    await writeFile(report, "do not refresh");
    assert.throws(
      () => get({ modelThreadId: "outsider" }),
      /owning Codex thread/,
    );
    assert.throws(
      () =>
        get({
          occurrenceId,
          requestId: randomUUID(),
          actionToken: randomUUID(),
        }),
      /no longer owned/,
    );
    assert.deepEqual(details(), {});
    assert.equal(digest(), null);
    assert.equal(await readFile(report, "utf8"), "do not refresh");
    await t.test(
      "read-only history returns indexed details without pinning or updating findings",
      { skip: process.geteuid?.() === 0 },
      async () => {
        await chmod(scanDir, 0o500);
        try {
          assert.deepEqual(page().findingsPage.findings, []);
          assert.equal(get().scan.findings[0].title, original.title);
          assert.deepEqual(details(), {});
          assert.equal(digest(), null);
          assert.equal(await readFile(report, "utf8"), "do not refresh");
        } finally {
          await chmod(scanDir, 0o700);
        }
      },
    );
    assert.deepEqual(page().findingsPage.findings, []);
    assert.deepEqual(details(), original);
    assert.equal(digest(), pin);
    const refreshed = await readFile(report);
    clear();
    assert.deepEqual(get(), await command("get-scan", { scanId }));
    assert.deepEqual(details(), original);
    assert.deepEqual(await readFile(report), refreshed);

    await t.test(
      "legacy repair retries a busy writer before updating details",
      async (t) => {
        const { backfillLegacyDetails } = await importPluginSource(
          "src/workbench/legacy-findings.ts",
        );
        clear();
        const writer = new DatabaseSync(join(state, "workbench.sqlite3"));
        t.after(() => writer.close());
        writer.exec("BEGIN IMMEDIATE");
        const exec = db.exec.bind(db);
        // Release the competing writer only after SQLite has reported contention.
        t.mock.method(db, "exec", (sql: string) => {
          try {
            exec(sql);
          } catch (error) {
            writer.exec("ROLLBACK");
            throw error;
          }
        });
        assert.equal(await backfillLegacyDetails(db, scanId), true);
        assert.deepEqual(details(), original);
      },
    );

    clear();
    const bytes = await readFile(manifest);
    await writeFile(manifest, Buffer.concat([bytes, Buffer.from(" ")]));
    assert.deepEqual(page().findingsPage.findings, []);
    await writeFile(manifest, bytes);
    const title = db.prepare(
      "UPDATE finding_occurrences SET title=? WHERE id=?",
    );
    title.run("stale", occurrenceId);
    assert.deepEqual(page().findingsPage.findings, []);
    assert.deepEqual(details(), {});
    assert.equal(digest(), pin);
    title.run(original.title, occurrenceId);

    const second = await complete("second");
    const pair = { beforeScanId: scanId, afterScanId: second.scanId };
    native(state, "compare-scans", pair);
    assert.deepEqual(details(), {});
    const load = { ...pair, includeMatchingInputs: "always" as const };
    const compared = native(state, "compare-scans", load);
    assert.deepEqual(details(), original);
    clear();
    assert.deepEqual(compared, await command("compare-scans", load));
    assert.deepEqual(details(), original);
    await t.test(
      "comparison tolerates unrelated progress but rejects changed findings",
      async (t) => {
        const { compareScans } = await importPluginSource(
          "src/workbench/scan-comparison.ts",
        );
        const compare = () =>
          compareScans(join(state, "workbench.sqlite3"), load);
        const active = await registerDraft("active");
        const progress = db.prepare(
          "UPDATE scan_progress SET reportable_findings_count=1 WHERE scan_id=?",
        );
        let write = () => title.run("stale", occurrenceId);
        const exec = DatabaseSync.prototype.exec;
        t.mock.method(
          DatabaseSync.prototype,
          "exec",
          function (this: DatabaseSync, sql: string) {
            if (sql === "BEGIN IMMEDIATE") assert.equal(write().changes, 1);
            exec.call(this, sql);
          },
        );
        clear();
        await writeFile(report, "do not refresh");
        const rejectsChange = async () => {
          await assert.rejects(
            compare(),
            /Could not restore the sealed findings/,
          );
          assert.deepEqual(details(), {});
          assert.equal(await readFile(report, "utf8"), "do not refresh");
        };
        await rejectsChange();
        title.run(original.title, occurrenceId);
        write = () => seal.run(null, scanId);
        await rejectsChange();
        assert.equal(digest(), null);
        seal.run(pin, scanId);
        write = () => progress.run(active.scanId);
        assert.deepEqual(await compare(), compared);
        assert.deepEqual(details(), original);
      },
    );
    const grant = {
      occurrenceId,
      requestId: randomUUID(),
      actionToken: randomUUID(),
    };
    await command("request-finding-remediation", grant);
    const receipt = () =>
      db
        .prepare(
          "SELECT * FROM finding_remediation_attempts WHERE request_id=?",
        )
        .get(grant.requestId);
    const previous = receipt();
    clear();
    assert.throws(
      () => get({ ...grant, actionToken: randomUUID() }),
      /no longer owned/,
    );
    assert.deepEqual(details(), {});
    const worker = get(grant);
    assert.equal(worker.workspace, undefined);
    assert.deepEqual(details(), original);
    assert.deepEqual(receipt(), previous);
    assert.deepEqual(worker, await command("get-scan", { scanId, ...grant }));
  },
);
