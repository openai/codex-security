import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { finding } from "./scan-draft-fixture.ts";
import { scanCommand } from "./support/commands.ts";
import {
  createRunningWorker,
  writeWorkerCheckpoint,
} from "./workbench-command-fixture.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

const linux = {
  skip: process.platform !== "linux" || !existsSync("/usr/bin/flock"),
};
async function setup(t: TestContext, diff?: "working_tree" | "refs") {
  const fixture = await createRepositoryHistory(t);
  if (diff) await writeFile(join(fixture.targetPath, "fixture.py"), "updated");
  if (diff === "refs") fixture.commit("-qam", "update");
  const scan = await fixture.registerDraft(diff ?? "standard", diff);
  return {
    ...scan,
    db: fixture.openDatabase(),
    invoke: scanCommand(fixture.state, scan.scanId),
    command: fixture.command,
    repository: fixture.targetPath,
  };
}

for (const kind of ["working_tree", "refs"] as const)
  test(
    `stopped ${kind} diffs retain the registered path inventory`,
    linux,
    async (t) => {
      const {
        scanId,
        scanDir,
        manifest,
        findings,
        db,
        repository,
        invoke,
        command,
      } = await setup(t, kind);
      const { source_scopes_json: scopes } = db
        .prepare("SELECT source_scopes_json FROM scans WHERE id=?")
        .get(scanId)!;
      assert.deepEqual(JSON.parse(String(scopes)).diffPaths, ["fixture.py"]);
      db.prepare("UPDATE scans SET source_scopes_json='{}' WHERE id=?").run(
        scanId,
      );
      const stopped = invoke("fail-scan", { message: "stopped" });
      assert.equal(stopped.scan.progress.status, "failed");
      assert.equal(stopped.scan.sealManifestDigest, null);
      assert.ok(stopped.scan.warnings.length);
      db.prepare("UPDATE scans SET source_scopes_json=? WHERE id=?").run(
        scopes,
        scanId,
      );
      await writeFile(join(repository, "new.py"), "late change");
      const draft = JSON.parse(await readFile(manifest, "utf8"));
      draft.scan.reviewState.explicitExclusions = [];
      await writeFile(manifest, JSON.stringify(draft));
      const withSibling = (sibling: unknown) =>
        writeFile(
          join(scanDir, "findings.json"),
          JSON.stringify({ findings: [...findings, sibling] }),
        );
      const outside = finding("late", "new.py");
      for (const sibling of [
        { ...findings[0], locations: outside.locations },
        outside,
      ]) {
        await withSibling(sibling);
        const invalid = invoke("fail-scan", { message: "stopped" });
        assert.equal(invalid.scan.sealManifestDigest, null);
        assert.deepEqual(invalid.scan.findings, []);
        assert.match(
          invalid.scan.warnings.at(-1),
          /outside the registered diff/,
        );
      }
      await withSibling({
        ...finding("incomplete", "fixture.py"),
        title: undefined,
      });
      const result = invoke("fail-scan", { message: "stopped" });
      assert.equal(result.scan?.findings.length, 1);
      assert.equal(result.scan.findings[0].title, findings[0].title);
      assert.match(
        result.scan.warnings.join("\n"),
        /Skipped malformed finding 2: .*title/,
      );
      const body = JSON.parse(await readFile(manifest, "utf8")).scan;
      assert.equal(body.target.kind, "git_diff");
      assert.ok(body.target.snapshotDigest);
      assert.deepEqual(
        result,
        await command("recover-scan-results", { scanId }),
      );
      assert.deepEqual(result, invoke("recover-scan-results"));
    },
  );

test(
  "stopping a typed draft preserves its accepted checkpoint head",
  linux,
  async (t) => {
    const { state, registerTypedDraft, command } =
      await createRepositoryHistory(t);
    const { scanDir, scanId } = await registerTypedDraft("standard", {
      scope: "fixture.py",
      complete: false,
    });
    const invoke = scanCommand(state, scanId);

    const head = join(scanDir, "checkpoint-head.json");
    const original = await readFile(head);
    const result = invoke("fail-scan", { message: "interrupted" });
    assert.ok(result.scan?.sealManifestDigest);
    assert.equal(result.scan.findings.length, 1);
    assert.deepEqual(await readFile(head), original);
    assert.deepEqual(result, await command("recover-scan-results", { scanId }));
    assert.deepEqual(result, invoke("recover-scan-results"));
  },
);

test(
  "canceling during a worker result write retains the last selected checkpoint",
  linux,
  async (t) => {
    const { command, request, deepScan, worker } = await createRunningWorker(
      t,
      "partial",
    );
    const { scanId, scanDir } = deepScan;
    const { artifactDir, resultPath } = worker;
    const row = finding("checkpoint", "fixture.py");
    for (const summary of ["First draft.", "Selected draft."]) {
      const data = JSON.stringify({
        scanId,
        complete: false,
        findings: [row],
        threatModel: {
          summary,
          scope: { includePaths: ["fixture.py"] },
          origin: "generated",
        },
        reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
      });
      await writeWorkerCheckpoint(artifactDir, data);
    }
    await writeFile(resultPath, "{incomplete");
    const { results } = await command("cancel-scan", {
      scanId,
      threadId: request.threadId,
    });
    assert.ok(results.sealManifestDigest, JSON.stringify(results.warnings));
    assert.equal(results.findings.length, 1);
    assert.equal(results.findings[0].title, row.title);
    const { scan } = JSON.parse(
      await readFile(join(scanDir, "scan-manifest.json"), "utf8"),
    );
    assert.equal(scan.threatModel.summary, "Selected draft.");
    assert.ok(
      !Object.keys(scan.preservedSources).some((path) =>
        path.endsWith("/result.json"),
      ),
    );
    assert.equal(await readFile(resultPath, "utf8"), "{incomplete");
  },
);

test(
  "a stopped parent is sealed once and the CLI reader verifies its evidence",
  linux,
  async (t) => {
    const { scanId, scanDir, manifest, invoke, command } = await setup(t);
    const result = invoke("fail-scan", { message: "interrupted" });
    assert.ok(
      result.scan?.sealManifestDigest,
      JSON.stringify(result.scan?.warnings ?? result),
    );
    assert.equal(result.scan.progress.status, "failed");
    assert.equal(result.scan.findings.length, 1);
    assert.equal(result.scan.resultsRecoveryNeeded, false);
    assert.deepEqual(result, await command("recover-scan-results", { scanId }));
    assert.deepEqual(result, invoke("recover-scan-results"));
    assert.throws(
      () => invoke("preserve-scan-results", { threadId: "other" }),
      /owning Codex thread/,
    );
    const sealed = await readFile(manifest);
    const { preservedSources } = JSON.parse(sealed.toString()).scan;
    await writeFile(join(scanDir, Object.keys(preservedSources)[0]!), "{}");
    assert.throws(
      () => invoke("recover-scan-results"),
      /could not be published or verified|changed/,
    );
    assert.deepEqual(await readFile(manifest), sealed);
  },
);

test(
  "refreshing a CLI publication preserves triage and refuses recovery after cancellation",
  linux,
  async (t) => {
    const { db, scanId, invoke, command } = await setup(t);
    const result = await command("cancel-scan", { scanId });
    assert.ok(result.results.sealManifestDigest);
    const id = db
      .prepare("SELECT id FROM finding_occurrences WHERE scan_id=?")
      .get(scanId)!.id;
    db.prepare(
      "INSERT INTO finding_triage(occurrence_id,status,close_reason,note,updated_at) VALUES (?,'closed','false_positive','reviewed',?)",
    ).run(id, result.results.canceledAt);
    db.prepare("UPDATE scans SET completion_warnings_json=? WHERE id=?").run(
      JSON.stringify([
        "Saved scan evidence remains on disk; result publication needs follow-up: interrupted",
      ]),
      scanId,
    );
    assert.throws(
      () => invoke("recover-scan-results"),
      /Canceled scans cannot recover/,
    );
    const refreshed = invoke("preserve-scan-results");
    assert.deepEqual(refreshed.scan.warnings, []);
    assert.equal(
      db
        .prepare("SELECT note FROM finding_triage WHERE occurrence_id=?")
        .get(id)?.note,
      "reviewed",
    );
    assert.deepEqual(
      refreshed,
      await command("preserve-scan-results", { scanId }),
    );
  },
);

test(
  "an indexing error restores outputs while leaving a recoverable parent snapshot",
  linux,
  async (t) => {
    const { db, scanId, scanDir, manifest, invoke, command } = await setup(t);
    const original = await readFile(manifest);
    db.exec(
      "CREATE TRIGGER block_publication BEFORE INSERT ON scan_artifacts BEGIN SELECT RAISE(ABORT,'fixture'); END",
    );
    const result = invoke("fail-scan", { message: "stopped" });
    assert.equal(result.scan.progress.status, "failed");
    assert.equal(result.scan.sealManifestDigest, null);
    assert.equal(result.scan.resultsRecoveryNeeded, true);
    assert.deepEqual(await readFile(manifest), original);
    db.exec("DROP TRIGGER block_publication");
    await writeFile(join(scanDir, "findings.json"), '{"findings":[]}');
    const retry = invoke("recover-scan-results");
    assert.ok(retry.scan?.sealManifestDigest);
    assert.equal(retry.scan.findings.length, 1);
    assert.equal(retry.scan.resultsRecoveryNeeded, false);
    assert.deepEqual(retry, await command("preserve-scan-results", { scanId }));
  },
);

test(
  "canceled publication retries use the frozen parent even after a late draft",
  linux,
  async (t) => {
    const { db, scanId, scanDir, manifest, invoke } = await setup(t);
    const original = await readFile(manifest);
    db.exec(
      "CREATE TRIGGER interrupt_cancel BEFORE INSERT ON scan_artifacts BEGIN SELECT RAISE(ABORT,'interrupted cancellation'); END",
    );
    const result = invoke("cancel-scan");
    assert.equal(result.results.progress.status, "canceled");
    assert.equal(result.results.sealManifestDigest, null);
    assert.ok(
      result.results.warnings.some((w: string) =>
        w.includes("interrupted cancellation"),
      ),
    );
    assert.deepEqual(await readFile(manifest), original);
    db.exec("DROP TRIGGER interrupt_cancel");
    await writeFile(join(scanDir, "findings.json"), '{"findings":[]}');
    const retry = invoke("preserve-scan-results");
    assert.ok(retry.scan.sealManifestDigest);
    assert.equal(retry.scan.progress.status, "canceled");
    assert.equal(retry.scan.findings.length, 1);
    assert.equal(retry.scan.resultsRecoveryNeeded, false);
    assert.equal(
      JSON.parse(await readFile(manifest, "utf8")).scan.status,
      "canceled",
    );
    assert.equal(
      db
        .prepare(
          "SELECT count(*) AS count FROM finding_occurrences WHERE scan_id=?",
        )
        .get(scanId)?.count,
      1,
    );
    assert.equal(
      invoke("preserve-scan-results").scan.sealManifestDigest,
      retry.scan.sealManifestDigest,
    );
  },
);

test(
  "cancellation still succeeds after a scoped scan directory becomes a symlink loop",
  linux,
  async (t) => {
    const { scanId, scanDir, command } = await setup(t);
    const { rename, symlink } = await import("node:fs/promises");
    await rename(scanDir, scanDir + ".moved");
    await symlink(scanDir, scanDir, "dir");
    const result = await command("cancel-scan", { scanId });
    assert.equal(result.canceledScanId, scanId);
    assert.equal(result.results.progress.status, "canceled");
  },
);
