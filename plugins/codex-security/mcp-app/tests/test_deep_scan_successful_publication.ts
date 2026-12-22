import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { mkdir, readFile, unlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { importPluginSource } from "./import-module.ts";
import { finding, apiSurface } from "./scan-draft-fixture.ts";
import {
  createWorkbenchFixture,
  createWorkerFixture,
  writePrivateFile,
  insertWorker,
} from "./workbench-command-fixture.ts";

const { completionCommand } = await importPluginSource(
  "src/workbench/scan-completion.ts",
);
const linux = {
  skip: process.platform !== "linux" || !existsSync("/usr/bin/flock"),
};
const path = "subdir/example.ts";
async function publication(t: TestContext, scope = ".", inline = false) {
  const workbench = await createWorkbenchFixture(t);
  await writePrivateFile(
    join(workbench.targetPath, path),
    "// example\nrun();\n",
  );
  const scoped = scope !== ".";
  const register = async () => {
    const scanDir = join(workbench.scanRoot, "selected");
    await mkdir(scanDir, { recursive: true, mode: 0o700 });
    const repository = workbench.targetPath;
    const recipe = {
      mode: "deep",
      config: {},
      repository,
      target: { kind: "paths", paths: [scope] },
    };
    const { scanId } = await workbench.command("register-cli-scan", {
      scanDir,
      repository,
      recipeJson: JSON.stringify(recipe),
    });
    return workbench.command("begin-deep-scan", {
      scanId,
      threadId: workbench.request.threadId,
      scanRoot: workbench.scanRoot,
      workflowVersion: "deep-scan-mcp/v1",
    });
  };
  const { deepScan } = await (scoped
    ? register()
    : workbench.command("begin-deep-scan", workbench.request));
  const { scanId, scanDir: dir } = deepScan;
  const file = (name: string) => join(dir, name);
  const db = workbench.openDatabase();
  const manifestPath = file("scan-manifest.json");
  db.prepare(
    "UPDATE deep_scan_runs SET status='succeeded',phase='terminal',terminal_reason='saturated',manifest_path=? WHERE scan_id=?",
  ).run(manifestPath, scanId);
  const reviewState = {
    surfaces: [apiSurface("no_issue_found", [])],
    explicitExclusions: [],
    deferred: [],
  };
  const draft = {
    scan: {
      target: { kind: "directory_snapshot" },
      scope: { includePaths: [scope], excludePaths: [] },
      ...(inline
        ? { mode: scoped ? "scoped_path" : "deep_repository", reviewState }
        : {}),
    },
  };
  await writeFile(manifestPath, JSON.stringify(draft));
  const coverage = {
    inventoryStrategy: scoped ? "scoped_path" : "repository",
    ...reviewState,
  };
  if (!inline) await writeFile(file("coverage.json"), JSON.stringify(coverage));
  const save = (...findings: unknown[]) =>
    writeFile(file("findings.json"), JSON.stringify({ findings }));
  await save(finding("primary", path));
  const complete = async (prepare = false) =>
    (
      await completionCommand(
        db,
        workbench.state,
        prepare ? "prepare-scan-completion" : "complete-scan",
        { scanId },
      )
    ).scan;
  const read = (name: string) => readFile(file(name), "utf8");
  const json = async (name: string) => JSON.parse(await read(name));
  const count = () =>
    db
      .prepare(
        "SELECT terminal_reviewed_surface_count AS count FROM deep_scan_runs WHERE scan_id=?",
      )
      .get(scanId)!.count;
  const clear = () =>
    db
      .prepare(
        "UPDATE deep_scan_runs SET terminal_reviewed_surface_count=NULL WHERE scan_id=?",
      )
      .run(scanId);
  const status = () =>
    db.prepare("SELECT status FROM scans WHERE id=?").get(scanId)!.status;
  return {
    db,
    deepScan,
    command: workbench.command,
    scanId,
    dir: dir as string,
    save,
    complete,
    file,
    read,
    json,
    count,
    clear,
    status,
    coverage,
    targetPath: workbench.targetPath,
  };
}

test(
  "Nested remediation guidance appears once in source order and keeps the original writeup",
  linux,
  async (t) => {
    const f = await publication(t);
    const fixes = [
      "Check the destination.",
      "Reject symbolic links.",
      "Create the output exclusively.",
    ];
    const remediationTests = ["Reject a linked destination."],
      preventiveControls = ["Use a directory-relative handle."];
    const previous = {
      ...finding("derived", path),
      remediation: fixes[1],
      remediationTests,
    };
    const derived = {
      ...previous,
      provenance: {
        source: "local_plugin",
        previousFindings: [{ ...previous, preventiveControls }],
        sourceFindings: [
          { id: "review-3:0", finding: { ...previous, remediation: fixes[2] } },
        ],
      },
    };
    const reportPath = "findings/archive/archive.md";
    await writePrivateFile(
      f.file(reportPath),
      "# Representative source writeup",
    );
    await f.save({
      ...finding("primary", path),
      remediation: fixes[0],
      writeup: { reportPath },
      provenance: {
        source: "local_plugin",
        sourceFindings: [{ id: "review-2:0", finding: derived }],
      },
    });
    await f.complete();
    const report = await f.read("report.md");
    assert.ok(report.includes(reportPath));
    assert.equal(await f.read(reportPath), "# Representative source writeup");
    for (const text of [...fixes, ...remediationTests, ...preventiveControls])
      assert.equal(report.split(text).length, 2, text);
    assert.ok(
      report.indexOf(fixes[0]) < report.indexOf(fixes[1]) &&
        report.indexOf(fixes[1]) < report.indexOf(fixes[2]),
    );
  },
);

test(
  "Deep publication preserves measured bundles in order when a worker measurement is missing",
  linux,
  async (t) => {
    const f = await publication(t);
    const parent = f.db
      .prepare("SELECT instruction_digest FROM scans WHERE id=?")
      .get(f.scanId)!.instruction_digest;
    assert.match(String(parent), /^sha256:[a-f0-9]{64}$/);
    const a = "sha256:" + "a".repeat(64);
    const b = "sha256:" + "b".repeat(64);
    for (const [i, digest] of [b, null, a, b].entries()) {
      const worker = await createWorkerFixture(
        f.deepScan,
        "review-" + i,
        "discovery",
      );
      insertWorker(f.db, worker, "succeeded");
      f.db
        .prepare(
          "UPDATE deep_scan_workers SET started_at=?, instruction_digest=? WHERE id=?",
        )
        .run("2026-01-01T00:00:0" + i + "Z", digest, worker.id);
    }
    await f.complete(true);
    const manifest = await f.json("scan-manifest.json");
    assert.deepEqual(manifest.scan.producer.instructionDigests, [parent, b, a]);
    await f.complete();
    assert.deepEqual(await f.json("scan-manifest.json"), manifest);
  },
);

for (const inline of [false, true]) {
  const layout = inline ? "inline review" : "coverage file";
  test(
    `Preparing and completing a Deep Scan preserves the aggregate and migrates its reviewed count with ${layout}`,
    linux,
    async (t) => {
      const f = await publication(t, ".", inline);
      assert.equal(f.count(), null);
      const prepared = await f.complete(true);
      assert.equal(prepared.progress.status, "running");
      assert.equal(prepared.logCompletedAt, null);
      assert.equal(f.count(), 1);
      const sealed = await f.read("scan-manifest.json");
      const findings = await f.read("findings.json");
      assert.equal((await f.complete(true)).progress.status, "running");
      f.clear();
      const completed = await f.complete();
      assert.equal(completed.progress.status, "complete");
      assert.ok(completed.logCompletedAt);
      assert.equal(f.count(), JSON.parse(sealed).scan.coverageRef ? 1 : null);
      f.clear();
      await f.complete();
      assert.equal(f.count(), null);
      assert.equal(await f.read("scan-manifest.json"), sealed);
      assert.equal(await f.read("findings.json"), findings);
    },
  );
  test(
    `a verified retry retires the pre-seal draft with ${layout}`,
    linux,
    async (t) => {
      const f = await publication(t, ".", inline);
      const draft = await f.read("scan-manifest.json");
      // Interrupt the final database transaction after the seal reaches disk.
      f.db
        .exec(`CREATE TRIGGER interrupt_seal BEFORE UPDATE OF finalized_review_json ON scans
        WHEN OLD.finalized_review_json IS NOT NULL
        BEGIN SELECT RAISE(ABORT, 'interrupted seal'); END;`);
      await assert.rejects(f.complete(true), /interrupted seal/);
      f.db.exec("DROP TRIGGER interrupt_seal");
      const seal = await f.read("scan-manifest.json");
      await f.complete(true);
      await writeFile(f.file("scan-manifest.json"), draft);
      await assert.rejects(f.complete(), /draft changed/);
      await writeFile(f.file("scan-manifest.json"), seal);
      assert.equal((await f.complete()).findingCount, 1);
    },
  );
  test(
    `stopping a Deep scan keeps sealed decimal scores with ${layout}`,
    linux,
    async (t) => {
      const f = await publication(t, ".", inline);
      const row = finding("primary", path);
      await writeFile(
        f.file("findings.json"),
        JSON.stringify({
          findings: [
            {
              ...row,
              severity: { level: "high", score: 8, scoringSystem: "CVSS:3.1" },
            },
          ],
        }).replace('"score":8', '"score":8.0'),
      );
      await f.complete(true);
      const original = await f.read("findings.json");
      assert.match(original, /"score": 8\.0/);
      const { scan } = await f.command("fail-scan", {
        scanId: f.scanId,
        message: "stopped",
      });
      assert.equal(scan.findings.length, 1, JSON.stringify(scan.warnings));
      assert.equal(await f.read("findings.json"), original);
    },
  );
  for (const command of ["cancel-scan", "fail-scan"])
    test(
      `${command} retains prepared findings and clears the surface count with ${layout}`,
      linux,
      async (t) => {
        const f = await publication(t, ".", inline);
        await f.complete(true);
        assert.equal(f.count(), 1);
        const original = (await f.json("findings.json")).findings;
        await f.command(command, {
          scanId: f.scanId,
          ...(command === "cancel-scan"
            ? { threadId: "owner" }
            : { message: "interrupted" }),
        });
        assert.equal(f.count(), null);
        const { scanId } = f;
        const { scan } = await f.command("get-scan", { scanId });
        assert.ok(scan.sealManifestDigest, JSON.stringify(scan.warnings));
        assert.equal(scan.findings.length, 1);
        assert.equal(scan.findings[0].findingId, original[0].findingId);
        assert.equal(scan.resultsRecoveryNeeded, false);
        assert.deepEqual((await f.json("findings.json")).findings, original);
        assert.deepEqual(
          (await f.command("preserve-scan-results", { scanId })).scan.findings,
          scan.findings,
        );
      },
    );
}

for (const command of ["fail-scan", "cancel-scan"])
  test(
    `${command} captures a legacy Deep aggregate without a saved review digest`,
    linux,
    async (t) => {
      const f = await publication(t);
      const { scanId } = f;
      await f.complete(true);
      f.db
        .prepare("UPDATE scans SET finalized_review_json=NULL WHERE id=?")
        .run(scanId);
      const original = await f.read("findings.json");
      await f.command(command, {
        scanId,
        ...(command === "cancel-scan"
          ? { threadId: "owner" }
          : { message: "stopped" }),
      });
      const { scan } = await f.command("preserve-scan-results", { scanId });
      assert.equal(scan.findings.length, 1);
      assert.equal(await f.read("findings.json"), original);
      assert.equal(f.count(), null);
    },
  );

test(
  "a legacy Deep seal needs the coordinator's original surface count",
  linux,
  async (t) => {
    const f = await publication(t);
    await f.complete(true);
    f.db
      .prepare("UPDATE scans SET finalized_review_json=NULL WHERE id=?")
      .run(f.scanId);
    f.db
      .prepare(
        "UPDATE deep_scan_runs SET terminal_reviewed_surface_count=0 WHERE scan_id=?",
      )
      .run(f.scanId);
    // Neither retry may overwrite the count used to check the old aggregate.
    await assert.rejects(f.complete(true), /surface count changed/);
    await assert.rejects(f.complete(), /surface count changed/);
    assert.equal(f.count(), 0);
    assert.equal(f.status(), "running");
    const { scan } = await f.command("fail-scan", {
      scanId: f.scanId,
      message: "stopped",
    });
    assert.equal(scan.sealManifestDigest, null);
    assert.deepEqual(scan.findings, []);
  },
);

test(
  "a prepared Deep coverage file and its manifest must match the selected bytes",
  linux,
  async (t) => {
    const f = await publication(t);
    const { scanId } = f;
    await f.complete(true);
    const manifest = f.file("scan-manifest.json");
    const original = await f.read("scan-manifest.json");
    const saved = JSON.parse(original);
    const { canonicalManifestBytes } = await importPluginSource(
      "src/contract-json.ts",
    );
    saved.scan.producer.version = "0.0.8";
    await writeFile(manifest, canonicalManifestBytes(saved));
    await assert.rejects(f.complete(true), /manifest changed/);
    await assert.rejects(f.complete(), /manifest changed/);
    const { scan } = await f.command("fail-scan", {
      scanId,
      message: "stopped",
    });
    assert.deepEqual(scan.findings, []);
    assert.equal(scan.sealManifestDigest, null);
    await writeFile(manifest, original);
    const coverage = await f.read("coverage.json");
    await writeFile(f.file("coverage.json"), coverage + " ");
    await assert.rejects(f.command("recover-scan-results", { scanId }));
    await writeFile(f.file("coverage.json"), coverage);
    const recovered = await f.command("recover-scan-results", { scanId });
    assert.equal(recovered.scan.findings.length, 1);
    assert.deepEqual(
      await f.command("preserve-scan-results", { scanId }),
      recovered,
    );
  },
);

test(
  "stopping a legacy Deep aggregate ignores later worker results",
  linux,
  async (t) => {
    const f = await publication(t);
    const { scanId } = f;
    const worker = await createWorkerFixture(f.deepScan, "review", "discovery");
    insertWorker(f.db, worker, "succeeded");
    await f.complete(true);
    const original = await f.read("findings.json");
    await writeFile(
      worker.resultPath,
      JSON.stringify({
        scanId,
        complete: true,
        findings: [finding("late", "fixture.py")],
        reviewState: { surfaces: [], deferred: [], explicitExclusions: [] },
      }),
    );
    const stopped = await f.command("fail-scan", {
      scanId,
      message: "stopped",
    });
    assert.equal(stopped.scan.findings.length, 1);
    assert.equal(await f.read("findings.json"), original);
    assert.deepEqual(
      await f.command("recover-scan-results", { scanId }),
      stopped,
    );
  },
);

test(
  "canceled Deep preservation retries only the pinned inline checkpoint pair",
  linux,
  async (t) => {
    const f = await publication(t, ".", true);
    const { scanId } = f;
    await f.complete(true);
    const findings = await f.read("findings.json");
    const head = await f.read("checkpoint-head.json");
    await unlink(f.file("findings.json"));
    await f.command("cancel-scan", { scanId, threadId: "owner" });
    const preserve = () => f.command("preserve-scan-results", { scanId });
    await assert.rejects(preserve());
    await writeFile(f.file("findings.json"), findings);

    // A legacy review with no explicit selection must not admit a later head.
    const saved = f.db
      .prepare("SELECT finalized_review_json FROM scans WHERE id=?")
      .get(scanId)!;
    const review = JSON.parse(String(saved.finalized_review_json));
    const setReview = f.db.prepare(
      "UPDATE scans SET finalized_review_json=? WHERE id=?",
    );
    setReview.run(JSON.stringify({ ...review, checkpoint: undefined }), scanId);
    await assert.rejects(preserve(), /could not be published/);
    setReview.run(saved.finalized_review_json, scanId);

    // A valid projection alone is insufficient if its submitted input changed.
    const { checkpoint } = JSON.parse(head);
    await writeFile(
      f.file("checkpoint-head.json"),
      JSON.stringify({ checkpoint, inputCheckpoint: checkpoint }),
    );
    await assert.rejects(preserve(), /could not be published/);
    await writeFile(f.file("checkpoint-head.json"), head);

    const restored = await preserve();
    assert.equal(restored.scan.progress.status, "canceled");
    assert.equal(restored.scan.findings.length, 1);
    assert.equal(
      restored.scan.findings[0].findingId,
      JSON.parse(findings).findings[0].findingId,
    );
    assert.deepEqual(await preserve(), restored);
    assert.equal(await f.read("findings.json"), findings);
  },
);

test(
  "canceled Deep preservation requires the exact prepared external coverage",
  linux,
  async (t) => {
    const f = await publication(t);
    const { scanId } = f;
    await f.complete(true);
    const path = f.file("coverage.json");
    const original = await f.read("coverage.json");
    await writeFile(path, original + " ");
    await f.command("cancel-scan", { scanId, threadId: "owner" });
    const preserve = () => f.command("preserve-scan-results", { scanId });
    await assert.rejects(preserve());
    const manifest = await f.read("scan-manifest.json");
    await writeFile(path, original);
    await writeFile(f.file("scan-manifest.json"), '{"scan":{}}');
    await assert.rejects(preserve(), /could not be published/);
    await writeFile(f.file("scan-manifest.json"), manifest);
    const restored = await preserve();
    assert.equal(restored.scan.findings.length, 1);
    assert.equal(restored.scan.progress.status, "canceled");
    assert.deepEqual(await preserve(), restored);
    await assert.rejects(
      f.command("recover-scan-results", { scanId }),
      /Canceled scans/,
    );
  },
);

test(
  "a prepared Deep scan cannot be replaced by a new unsealed draft",
  linux,
  async (t) => {
    const f = await publication(t);
    const draft = await f.read("scan-manifest.json");
    await f.complete(true);
    await writeFile(f.file("scan-manifest.json"), draft);
    await f.save(finding("other", path));
    await assert.rejects(f.complete(true), /draft changed/);
    const { scan } = await f.command("fail-scan", {
      scanId: f.scanId,
      message: "stopped",
    });
    assert.deepEqual(scan.findings, []);
    assert.equal(scan.sealManifestDigest, null);
  },
);

for (const scope of [".", "subdir"]) {
  test(
    `Deep publication keeps its original ${scope} scope and omits worker-only observations`,
    linux,
    async (t) => {
      const f = await publication(t, scope);
      const sources = new Map<string, string>();
      for (const [label, content] of [
        [
          "review",
          JSON.stringify({
            scanId: f.scanId,
            complete: true,
            findings: [finding("discarded", path)],
            reviewState: {
              surfaces: [],
              openQuestions: [{ question: "Which deployment controls apply?" }],
            },
          }),
        ],
        ["invalid", "{unfinished"],
        ["missing", ""],
      ]) {
        const w = await createWorkerFixture(f.deepScan, label, "discovery");
        if (content) {
          await writeFile(w.resultPath, content);
          sources.set(w.resultPath, content);
        }
        insertWorker(f.db, w, "succeeded");
      }
      const completed = await f.complete();
      assert.equal(completed.findingCount, 1);
      assert.deepEqual(completed.warnings, []);
      const coverage = await f.json("coverage.json");
      assert.deepEqual(coverage.includePaths, [scope]);
      assert.deepEqual(coverage.excludePaths, []);
      assert.equal(
        coverage.mode,
        scope === "." ? "deep_repository" : "scoped_path",
      );
      assert.doesNotMatch(
        await f.read("report.md"),
        /Which deployment controls apply|discarded/,
      );
      for (const [name, content] of sources)
        assert.equal(await readFile(name, "utf8"), content);
    },
  );
  test(
    `Optional writeups in ${scope} can be missing without losing findings or rewriting valid sources`,
    linux,
    async (t) => {
      const f = await publication(t, scope);
      const item = (name: string, location = path) => ({
        ...finding(name, location),
        writeup: { reportPath: `findings/${name}/${name}.md` },
      });
      const valid = item("valid");
      await writePrivateFile(
        f.file(valid.writeup.reportPath),
        "# Original writeup\n",
      );
      await mkdir(f.file("findings/missing-file"));
      await f.save(
        ...(scope === "." ? [] : [item("excluded", "unrelated.ts")]),
        valid,
        item("missing-file"),
        item("missing-directory"),
      );
      const prepared = await f.complete(true);
      const completed = await f.complete();
      assert.equal(completed.findingCount, 3);
      assert.deepEqual(completed.warnings, prepared.warnings);
      assert.equal(completed.warnings.length, 2);
      for (const [index, warning] of completed.warnings.entries())
        assert.ok(
          warning.startsWith(
            `Skipped missing writeup for finding ${index + 2}:`,
          ),
        );
      const report = await f.read("report.md");
      assert.ok(report.includes(valid.writeup.reportPath));
      assert.doesNotMatch(
        report,
        /findings\/(?:missing-file|missing-directory|excluded)\//,
      );
      assert.equal(
        await f.read(valid.writeup.reportPath),
        "# Original writeup\n",
      );
    },
  );
}

for (const invalid of [
  "unsafe path",
  "directory",
  "severity",
  "surfaces",
  "location",
]) {
  test(
    `Scope filtering and optional writeup recovery cannot hide invalid ${invalid}`,
    linux,
    async (t) => {
      const f = await publication(t, "subdir");
      const reportPath =
        invalid === "unsafe path"
          ? "../invalid.md"
          : "findings/invalid/invalid.md";
      if (invalid === "directory")
        await mkdir(f.file(reportPath), { recursive: true });
      if (invalid === "surfaces")
        await writeFile(
          f.file("coverage.json"),
          JSON.stringify({ ...f.coverage, surfaces: "invalid" }),
        );
      const item = finding(
        "invalid",
        invalid === "location"
          ? "../escape.ts"
          : invalid === "severity" || invalid === "surfaces"
            ? path
            : "unrelated.ts",
      );
      await f.save({
        ...item,
        writeup: { reportPath },
        ...(invalid === "severity" ? { severity: { level: "invalid" } } : {}),
      });
      await assert.rejects(
        f.complete(),
        /severity|surfaces|reportPath|regular non-symlink (?:scan )?file|locations|path/i,
      );
      assert.notEqual(f.status(), "complete");
    },
  );
}

test(
  "Deep completion checks the selected findings and preserves warnings across sealing",
  linux,
  async (t) => {
    const f = await publication(t, "subdir");
    await f.save(
      finding("excluded", "other.ts"),
      finding("retained", "subdir/missing.ts"),
    );
    const prepared = await f.complete(true);
    assert.equal(prepared.warnings.length, 1);
    assert.match(
      prepared.warnings[0],
      /findings\[0\].*subdir\/missing\.ts.*not found/,
    );
    const completed = await f.complete();
    assert.equal(completed.findingCount, 1);
    assert.deepEqual(completed.warnings, prepared.warnings);
    assert.deepEqual(
      (await f.json("scan-manifest.json")).scan.warnings,
      prepared.warnings,
    );
  },
);
