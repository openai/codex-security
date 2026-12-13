import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { chmod, mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { bundledMcpUrl } from "./import-module.ts";
import {
  pluginRoot,
  createWorkbenchFixture,
} from "./workbench-command-fixture.ts";

function native(stateDirectory: string, command: string, payload: object) {
  return JSON.parse(
    execFileSync(
      process.execPath,
      [fileURLToPath(bundledMcpUrl("helpers")), command],
      {
        input: JSON.stringify({ stateDirectory, payload }),
        encoding: "utf8",
        stdio: "pipe",
      },
    ),
  );
}

test("progress delegates older schemas without creating migration receipts", async (t) => {
  const { state } = await createWorkbenchFixture(t);
  await mkdir(state);
  const path = join(state, "workbench.sqlite3");
  const scanId = randomUUID();
  const db = new DatabaseSync(path);
  db.exec("CREATE TABLE scans(id TEXT PRIMARY KEY)");
  db.prepare("INSERT INTO scans VALUES (?)").run(scanId);
  db.close();
  const bytes = await readFile(path);
  assert.deepEqual(native(state, "get-scan-progress", { scanId }), {
    requiresPython: true,
  });
  assert.deepEqual(await readFile(path), bytes);
});

test(
  "restores and pins matching sealed findings only after authorizing the reader",
  { skip: process.platform !== "linux" },
  async (t) => {
    const {
      state,
      targetPath: repository,
      scanRoot,
      command,
      openDatabase,
    } = await createWorkbenchFixture(t);
    const example = join(pluginRoot, "examples/completed-scan/findings.json");
    const { findings } = JSON.parse(await readFile(example, "utf8"));
    findings[0].locations[0].path = "fixture.py";
    const complete = async (name: string) => {
      const scanDir = join(scanRoot, name);
      await mkdir(scanDir, { recursive: true, mode: 0o700 });
      const { scanId, contract } = await command(
        "register-cli-scan",
        { repository, scanDir, registrationJsonStdin: true },
        JSON.stringify({
          recipe: {
            repository,
            config: {},
            mode: "standard",
            target: { kind: "paths", paths: ["fixture.py"] },
          },
          surface: "sdk",
        }),
      );
      await writeFile(
        join(scanDir, "findings.json"),
        JSON.stringify({ findings }),
      );
      const manifest = join(scanDir, "scan-manifest.json");
      await writeFile(
        manifest,
        JSON.stringify({
          scan: {
            target: { kind: contract.target.allowedKinds[0] },
            mode: "scoped_path",
            scope: { includePaths: ["fixture.py"], excludePaths: [] },
            reviewState: { surfaces: [], deferred: [] },
          },
        }),
      );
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
    db.prepare("UPDATE scans SET seal_manifest_digest=NULL WHERE id=?").run(
      scanId,
    );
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
      "read-only history delegates without pinning or updating findings",
      { skip: process.geteuid?.() === 0 },
      async () => {
        await chmod(scanDir, 0o500);
        try {
          assert.deepEqual(page(), { requiresPython: true });
          assert.deepEqual(get(), { requiresPython: true });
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

    clear();
    const bytes = await readFile(manifest);
    await writeFile(manifest, Buffer.concat([bytes, Buffer.from(" ")]));
    assert.deepEqual(page(), { requiresPython: true });
    await writeFile(manifest, bytes);
    const title = db.prepare(
      "UPDATE finding_occurrences SET title=? WHERE id=?",
    );
    title.run("stale", occurrenceId);
    assert.deepEqual(page(), { requiresPython: true });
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
