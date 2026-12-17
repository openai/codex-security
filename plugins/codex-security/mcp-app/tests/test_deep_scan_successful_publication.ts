import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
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
  for (const command of ["cancel-scan", "fail-scan"])
    test(
      `${command} clears the prepared surface count with ${layout}`,
      linux,
      async (t) => {
        const f = await publication(t, ".", inline);
        await f.complete(true);
        assert.equal(f.count(), 1);
        await f.command(command, {
          scanId: f.scanId,
          ...(command === "cancel-scan"
            ? { threadId: "owner" }
            : { message: "interrupted" }),
        });
        assert.equal(f.count(), null);
      },
    );
}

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
