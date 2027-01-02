import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { existsSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { importPluginSource, importSource } from "./import-module.ts";
import { apiSurface, finding } from "./scan-draft-fixture.ts";
import { scanCommand } from "./support/commands.ts";
import { readJson, writeJson } from "./support/json.ts";
import {
  createDeepScan,
  createRunningWorker,
  writeWorkerCheckpoint,
} from "./workbench-command-fixture.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

const { dispatchWorkbench } = await importPluginSource(
  "src/workbench/commands.ts",
);
const { canonicalManifestBytes } = await importSource("src/contract-json.ts");
const linux = {
  skip: process.platform !== "linux" || !existsSync("/usr/bin/flock"),
};
async function setup(t: TestContext, diff?: "working_tree" | "refs") {
  const fixture = await createRepositoryHistory(t);
  if (diff) await writeFile(join(fixture.targetPath, "fixture.py"), "updated");
  if (diff === "refs") fixture.commit("-qam", "update");
  const scan = await fixture.registerDraft(diff ?? "standard", diff);
  if (diff) {
    const draft = await readJson(scan.manifest);
    draft.scan.reviewState.explicitExclusions = [];
    await writeJson(scan.manifest, draft);
  }
  return {
    ...scan,
    db: fixture.openDatabase(),
    invoke: scanCommand(fixture.state, scan.scanId),
    state: fixture.state,
    command: fixture.command,
    repository: fixture.targetPath,
  };
}

for (const [kind, candidate] of [
  ["working_tree", false],
  ["working_tree", true],
  ["refs", false],
  ["refs", true],
  ["standard", true],
] as const) {
  for (const explicit of [false, true])
    test(
      `stopped ${kind} scans skip malformed ${candidate ? "candidate " : ""}duplicates on ${explicit ? "explicit recovery" : "failure"}`,
      linux,
      async (t) => {
        const { scanId, scanDir, findings, db, invoke, state } = await setup(
          t,
          kind === "standard" ? undefined : kind,
        );
        const [valid] = findings;
        if (candidate) valid.provenance.candidateId = "validated-1";
        const malformed = {
          ...valid,
          severity: "high",
          summary: "Invalid duplicate",
        };
        const path = join(scanDir, "findings.json");
        const rows = explicit ? [malformed, valid] : [valid, malformed];
        if (explicit) {
          await writeJson(path, { scanId: "other", findings: rows });
          const stopped = invoke("fail-scan", { message: "stopped" });
          assert.equal(stopped.scan.sealManifestDigest, null);
          assert.match(stopped.scan.warnings.join("\n"), /different scan/);
        }
        await writeJson(path, { scanId, findings: rows });
        if (explicit && kind !== "working_tree") {
          db.exec(
            "CREATE TRIGGER block_publication BEFORE INSERT ON scan_artifacts BEGIN SELECT RAISE(ABORT,'fixture'); END",
          );
          assert.throws(() => invoke("recover-scan-results"), /fixture/);
          db.exec("DROP TRIGGER block_publication");
          await writeFile(path, '{"findings":[]}');
        }
        const result = explicit
          ? invoke("recover-scan-results")
          : invoke("fail-scan", { message: "stopped" });
        assert.ok(
          result.scan.sealManifestDigest,
          JSON.stringify(result.scan.warnings),
        );
        assert.equal(result.scan.resultsRecoveryNeeded, false);
        const sealed = await readJson(scanDir, "scan-manifest.json");
        assert.equal(sealed.scan.review.deferredCount, 2);
        assert.equal(result.scan.findings.length, 1);
        assert.equal(result.scan.findings[0].summary, valid.summary);
        assert.match(
          result.scan.warnings.join("\n"),
          /Skipped malformed finding \d: .*severity/,
        );
        const [saved] = (await readJson(path)).findings;
        assert.equal(saved.summary, valid.summary);
        assert.deepEqual(saved.severity, valid.severity);
        assert.deepEqual(saved.provenance, valid.provenance);

        for (const action of ["recover-scan-results", "preserve-scan-results"])
          assert.deepEqual(
            await dispatchWorkbench(action, state, { scanId }),
            result,
          );
      },
    );
}

test(
  "stopped Standard scans default omitted review arrays but reject invalid values",
  linux,
  async (t) => {
    const { scanId, scanDir, manifest, findings, invoke } = await setup(t);
    findings[0].provenance.candidateId = "validated-1";
    await writeJson(join(scanDir, "findings.json"), { scanId, findings });
    const draft = await readJson(manifest);
    draft.scan.reviewState = { explicitExclusions: null };
    await writeJson(manifest, draft);
    const stopped = invoke("fail-scan", { message: "stopped" });
    assert.equal(stopped.scan.sealManifestDigest, null);
    assert.match(stopped.scan.warnings.join("\n"), /explicitExclusions/);
    draft.scan.reviewState = {};
    await writeJson(manifest, draft);
    const { scan } = invoke("recover-scan-results");
    assert.ok(scan.sealManifestDigest);
    assert.equal(scan.findings.length, 1);
    assert.equal(scan.progress.status, "failed");
  },
);

for (const kind of ["working_tree", "refs"] as const) {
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
      const withSibling = (sibling: unknown) =>
        writeJson(join(scanDir, "findings.json"), {
          findings: [...findings, sibling],
        });
      const outside = finding("late", "new.py");
      for (const sibling of [
        { ...findings[0], locations: outside.locations },
        {
          ...findings[0],
          provenance: { ...findings[0].provenance, candidateId: "validated-1" },
          locations: outside.locations,
          taxonomy: { category: "xss" },
          writeup: "malformed",
        },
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
      const body = (await readJson(manifest)).scan;
      assert.equal(body.target.kind, "git_diff");
      assert.ok(body.target.snapshotDigest);
      assert.deepEqual(
        result,
        await command("recover-scan-results", { scanId }),
      );
    },
  );
}

test(
  "live and frozen stopped diff recovery defer discarded candidates and normalize valid siblings",
  linux,
  async (t) => {
    const { captureSavedResults } = await importPluginSource(
      "src/workbench/retained-coverage.ts",
    );
    const { scanId, scanDir, manifest, findings } = await setup(t, "refs");
    const draft = await readJson(manifest);
    draft.scan.target.targetId = "fixture";
    draft.scan.reviewState.surfaces = [apiSurface("reported", [])];
    await writeJson(manifest, draft);
    const candidate = {
      ...findings[0],
      provenance: { ...findings[0].provenance, candidateId: "validated-1" },
      identity: undefined,
      taxonomy: { category: "xss" },
      writeup: "malformed",
    };
    await writeJson(join(scanDir, "findings.json"), {
      findings: [
        candidate,
        { ...candidate, severity: "high" },
        { ...candidate, summary: "" },
        candidate,
      ],
    });
    const recover = (warnings: string[], frozen = {}) =>
      captureSavedResults(
        scanDir,
        scanId,
        {
          status: "failed",
          scope: draft.scan.scope,
          target: draft.scan.target,
          coverageMode: "branch_diff",
        },
        [],
        warnings,
        { scanMode: "diff", findingScope: new Set(["fixture.py"]), ...frozen },
      );
    const warnings: string[] = [];
    const live = await recover(warnings);
    const [{ scan }, saved, review] = live.documents;
    assert.equal(saved.findings.length, 1);
    assert.match(warnings.join("\n"), /finding 4: duplicate logical finding/);
    assert.deepEqual(saved.findings[0].taxonomy.cwe, []);
    assert.equal(saved.findings[0].writeup, undefined);
    assert.equal(saved.findings[0].identity.anchor, "validated-1");
    assert.equal(review.surfaces[0].disposition, "needs_follow_up");
    assert.deepEqual(
      review.deferred.map((row: { id: string }) => row.id),
      ["discarded-finding-1", "discarded-finding-2"],
    );
    assert.match(review.deferred[0].reason, /severity/);
    assert.match(review.deferred[1].reason, /summary/);
    await live.publishCheckpoint();
    const replayWarnings: string[] = [];
    const replay = await recover(replayWarnings, {
      frozenSourceDigests: scan.preservedSources,
      checkpointHeads: scan.preservedCheckpointHeads,
    });
    assert.deepEqual(replay.documents, live.documents);
    assert.deepEqual(replayWarnings, warnings);
  },
);

test(
  "stopped diffs collapse identical rows without identity and retain distinct siblings",
  linux,
  async (t) => {
    const { scanDir, invoke } = await setup(t, "working_tree");
    const row = { ...finding("legacy", "fixture.py"), identity: undefined };
    const sibling = {
      ...row,
      locations: [{ path: "fixture.py", startLine: 3 }],
    };
    const path = join(scanDir, "findings.json");
    await writeJson(path, { findings: [row, row, sibling] });
    const { scan } = invoke("fail-scan", { message: "stopped" });
    assert.ok(scan.sealManifestDigest, JSON.stringify(scan.warnings));
    assert.equal(scan.findings.length, 2);
    assert.equal(scan.progress.candidates.reportable, 2);
    assert.match(
      scan.warnings.join("\n"),
      /finding 2: duplicate logical finding/,
    );
    const [first, second] = (await readJson(path)).findings;
    assert.deepEqual(first.locations, row.locations);
    assert.deepEqual(second.locations, sibling.locations);
    assert.notEqual(first.findingId, second.findingId);
  },
);

for (const mode of ["working_tree", undefined] as const)
  test(
    `stopped ${mode ? "diff" : "Standard"} scans retain the stronger valid duplicate with its history`,
    linux,
    async (t) => {
      const { scanDir, findings, invoke } = await setup(t, mode);
      const [original] = findings;
      const stronger = {
        ...original,
        summary: "Higher impact",
        severity: { ...original.severity, level: "critical" },
      };
      const path = join(scanDir, "findings.json");
      const rows = [original, stronger];
      if (!mode) rows.push({ ...original, identity: { anchor: [] } });
      await writeJson(path, { findings: rows });
      const { scan } = invoke("fail-scan", { message: "stopped" });
      assert.ok(scan.sealManifestDigest, JSON.stringify(scan.warnings));
      assert.equal(scan.findings.length, 1);
      const [saved] = (await readJson(path)).findings;
      assert.equal(saved.summary, stronger.summary);
      assert.equal(saved.provenance.previousFindings.length, 1);
      assert.equal(
        saved.provenance.previousFindings[0].summary,
        original.summary,
      );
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
        findings: [{ ...row, severity: { level: "informational" } }],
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
    assert.equal(results.progress.candidates.reportable, 0);
    const { scan } = await readJson(scanDir, "scan-manifest.json");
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
  "a stopped Standard scan leaves findings from another scan unsealed",
  linux,
  async (t) => {
    const { scanId, scanDir, findings, invoke } = await setup(t);
    const path = join(scanDir, "findings.json");
    const foreign = JSON.stringify({
      scanId: "c650ae05-90be-4275-959e-af952eaeddb2",
      findings,
    });
    await writeFile(path, foreign);

    const { scan } = invoke("fail-scan", { message: "stopped" });
    assert.equal(scan.sealManifestDigest, null);
    assert.match(scan.warnings.join("\n"), /different scan/);
    assert.deepEqual(invoke("get-scan").scan.findings, []);
    assert.equal(await readFile(path, "utf8"), foreign);

    await writeFile(path, JSON.stringify({ scanId, findings }));
    const recovered = invoke("recover-scan-results").scan;
    assert.ok(recovered.sealManifestDigest);
    assert.equal(recovered.findings[0].title, findings[0].title);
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
  "stopping after preparation preserves the validated completion checkpoint",
  linux,
  async (t) => {
    const { manifest, invoke, findings, db } = await setup(t);
    const draft = await readJson(manifest);
    const leadReview = { status: "completed", dependencies: { matched: 1 } };
    draft.scan.extensions = { leadReview };
    await writeJson(manifest, draft);
    invoke("prepare-scan-completion");
    const before = (await readJson(manifest)).scan;
    assert.equal(before.status, "completed");
    assert.deepEqual(before.extensions.leadReview, leadReview);
    const stopped = invoke("fail-scan", { message: "stopped" });
    assert.ok(
      stopped.scan.sealManifestDigest,
      JSON.stringify(stopped.scan.warnings),
    );
    assert.equal(stopped.scan.progress.status, "failed");
    assert.equal(stopped.scan.resultsRecoveryNeeded, false);
    assert.deepEqual(
      stopped.scan.findings.map((row: { title: string }) => row.title),
      [findings[0].title],
    );
    const after = (await readJson(manifest)).scan;
    assert.equal(after.status, "failed");
    assert.deepEqual(after.extensions?.leadReview, leadReview);
    assert.deepEqual(after.preservedSources, before.preservedSources);
    assert.deepEqual(
      after.preservedCheckpointHeads,
      before.preservedCheckpointHeads,
    );
    assert.deepEqual(invoke("recover-scan-results"), stopped);
    assert.deepEqual(invoke("preserve-scan-results"), stopped);
    db.exec("UPDATE scans SET seal_manifest_digest=NULL");
    // A stopped manifest has no recorded digest until the transaction commits.
    const edited = await readJson(manifest);
    edited.scan.extensions.leadReview.dependencies.matched = 9;
    await writeFile(manifest, canonicalManifestBytes(edited));
    invoke("recover-scan-results");
    assert.deepEqual(
      (await readJson(manifest)).scan.extensions?.leadReview,
      leadReview,
    );
  },
);

async function inlineDeep(t: TestContext, details = {}) {
  const { state, scanDir, scanId, db } = await createDeepScan(t);
  const invoke = scanCommand(state, scanId);
  const manifest = join(scanDir, "scan-manifest.json");
  db.prepare(
    "UPDATE deep_scan_runs SET status='succeeded', terminal_reason='saturated', manifest_path=? WHERE scan_id=?",
  ).run(manifest, scanId);
  await writeJson(manifest, {
    scan: {
      mode: "deep_repository",
      scope: { includePaths: ["."], excludePaths: [] },
      reviewState: {
        surfaces: [],
        explicitExclusions: [],
        deferred: [{ id: "open", reason: "Review remains open." }],
      },
    },
  });
  await writeJson(join(scanDir, "findings.json"), {
    findings: [{ ...finding("deep", "fixture.py"), ...details }],
  });
  return { db, scanId, invoke, manifest, scanDir };
}

async function typedScan(t: TestContext, details: object, diff: boolean) {
  const { state, targetPath, commit, openDatabase, registerTypedDraft } =
    await createRepositoryHistory(t);
  await writeFile(join(targetPath, "fixture.py"), "updated");
  commit("-qam", "update");
  const { scanDir, scanId, save } = await registerTypedDraft("typed", {
    scope: diff ? "." : "fixture.py",
    complete: false,
    diff,
  });
  await save(true, details);
  return { db: openDatabase(), scanDir, invoke: scanCommand(state, scanId) };
}

async function replaceSealedFindings(
  manifest: string,
  path: string,
  findings: object,
) {
  const forged = canonicalManifestBytes(findings);
  const replacement = await readJson(manifest);
  replacement.scan.artifacts.find(
    (row: { path: string }) => row.path === "findings.json",
  ).sha256 = hash("sha256", forged);
  await writeFile(path, forged);
  await writeFile(manifest, canonicalManifestBytes(replacement));
}

for (const mode of ["standard", "diff", "deep"] as const)
  test(
    `stopping after preparation keeps a ${mode} finding with details that are normalized`,
    linux,
    async (t) => {
      const details = {
        attackPath: { summary: "Reaches the sink.", assumptions: [] },
        validation: { summary: "Reproduced.", evidence: "Log", status: null },
      };
      const { db, scanDir, invoke } =
        mode === "deep"
          ? await inlineDeep(t, details)
          : await typedScan(t, details, mode === "diff");
      const path = join(scanDir, "findings.json");
      const manifest = join(scanDir, "scan-manifest.json");
      const draft = await readFile(manifest);
      invoke("prepare-scan-completion");
      const sealed = await readFile(path);
      // Preparation can write the report and crash before recording its review.
      if (mode !== "deep")
        db.exec("UPDATE scans SET finalized_review_json=NULL");
      const stopped = invoke("fail-scan", { message: "stopped" });
      assert.equal(stopped.scan.resultsRecoveryNeeded, false);
      const [saved] = stopped.scan.findings;
      assert.deepEqual(saved.attackPath, { summary: "Reaches the sink." });
      assert.deepEqual(saved.validation, {
        summary: "Reproduced.",
        evidence: ["Log"],
      });
      assert.deepEqual(await readFile(path), sealed);
      assert.deepEqual(invoke("recover-scan-results"), stopped);
      assert.deepEqual(invoke("preserve-scan-results"), stopped);

      // The stop can write its files and crash before its last transaction.
      db.exec("UPDATE scans SET seal_manifest_digest=NULL");
      db.exec("DELETE FROM finding_occurrences");
      if (mode === "standard") {
        // Even equivalent details must not replace the selected bytes.
        const original = await readFile(manifest);
        await writeFile(manifest, draft);
        assert.throws(
          () => invoke("recover-scan-results"),
          /Sealed findings changed/,
        );
        await writeFile(manifest, original);
        const edited = JSON.parse(sealed.toString());
        edited.findings[0].validation.evidence = ["Log"];
        await replaceSealedFindings(manifest, path, edited);
        assert.throws(
          () => invoke("recover-scan-results"),
          /Sealed findings changed/,
        );
        await writeFile(path, sealed);
        await writeFile(manifest, original);
      }
      const retried = invoke("recover-scan-results");
      assert.deepEqual(retried.scan.findings, stopped.scan.findings);
      assert.deepEqual(await readFile(path), sealed);
    },
  );

test(
  "a failed Deep review write leaves the selected finding recoverable",
  linux,
  async (t) => {
    const { db, invoke, manifest } = await inlineDeep(t);
    db.exec(`CREATE TRIGGER interrupt_review BEFORE UPDATE OF finalized_review_json ON scans
      WHEN NEW.finalized_review_json IS NOT NULL
      BEGIN SELECT RAISE(ABORT, 'interrupted write'); END;`);
    assert.throws(() => invoke("prepare-scan-completion"), /interrupted write/);
    db.exec("DROP TRIGGER interrupt_review");
    assert.equal((await readJson(manifest)).scan.artifacts, undefined);
    invoke("fail-scan", { message: "stopped" });
    const restored = invoke("recover-scan-results");
    assert.equal(restored.scan.findings.length, 1);
    assert.equal(restored.scan.resultsRecoveryNeeded, false);
    assert.deepEqual(invoke("preserve-scan-results"), restored);
  },
);

test(
  "an interrupted Deep aggregate needs its recorded digest before parent capture",
  linux,
  async (t) => {
    const { db, scanId, invoke, manifest, scanDir } = await inlineDeep(t);
    invoke("prepare-scan-completion");
    const before = await readFile(manifest);
    assert.equal(
      JSON.parse(before.toString()).scan.preservedSources,
      undefined,
    );
    const saved = db
      .prepare("SELECT finalized_review_json FROM scans WHERE id=?")
      .get(scanId)!;
    assert.ok(saved.finalized_review_json);
    assert.equal(
      JSON.parse(String(saved.finalized_review_json)).checkpoint,
      (await readJson(scanDir, "checkpoint-head.json")).checkpoint,
    );
    const setReview = db.prepare(
      "UPDATE scans SET finalized_review_json=? WHERE id=?",
    );
    setReview.run(null, scanId);
    const stopped = invoke("fail-scan", { message: "stopped" });
    assert.equal(stopped.scan.sealManifestDigest, null);
    assert.deepEqual(stopped.scan.findings, []);
    assert.deepEqual(await readFile(manifest), before);
    setReview.run(
      JSON.stringify({
        ...JSON.parse(String(saved.finalized_review_json)),
        checkpoint: "0".repeat(64) + ".json",
      }),
      scanId,
    );
    assert.throws(
      () => invoke("preserve-scan-results"),
      /could not be published/,
    );
    assert.deepEqual(await readFile(manifest), before);
    setReview.run(saved.finalized_review_json, scanId);
    const restored = invoke("preserve-scan-results");
    assert.equal(restored.scan.findings.length, 1);
    assert.equal(restored.scan.resultsRecoveryNeeded, false);
    const after = (await readJson(manifest)).scan;
    assert.equal(after.status, "failed");
    assert.equal(after.review.deferredCount, 2);
    assert.ok(after.preservedSources);
    assert.deepEqual(invoke("preserve-scan-results"), restored);
  },
);

test(
  "a prepared seal must verify before its sources can be replayed",
  linux,
  async (t) => {
    const { manifest, scanDir, invoke } = await setup(t);
    invoke("prepare-scan-completion");
    const original = await readFile(manifest);
    const path = join(scanDir, "findings.json");
    const bytes = await readFile(path);
    await writeFile(path, '{"findings":[]}');
    const stopped = invoke("fail-scan", { message: "stopped" });
    assert.equal(stopped.scan.sealManifestDigest, null);
    assert.equal(stopped.scan.resultsRecoveryNeeded, true);
    assert.deepEqual(stopped.scan.findings, []);
    assert.deepEqual(await readFile(manifest), original);
    await writeFile(path, bytes);
    const result = invoke("recover-scan-results");
    assert.equal(result.scan.findings.length, 1);
    assert.equal(result.scan.resultsRecoveryNeeded, false);
  },
);

test(
  "an interrupted stopped publication indexes only the frozen selection",
  linux,
  async (t) => {
    const { db, scanId, scanDir, manifest, invoke } = await setup(t);
    const stopped = invoke("fail-scan", { message: "stopped" });
    const original = await readFile(manifest);
    const { retained_source_digests_json: sources } = db
      .prepare("SELECT retained_source_digests_json FROM scans WHERE id=?")
      .get(scanId)!;
    // Simulate a crash after publishing the seal but before indexing it.
    db.prepare("DELETE FROM finding_occurrences WHERE scan_id=?").run(scanId);
    db.prepare("DELETE FROM scan_artifacts WHERE scan_id=?").run(scanId);
    const reset = db.prepare(
      "UPDATE scans SET seal_manifest_digest=NULL,retained_source_digests_json=? WHERE id=?",
    );
    reset.run("{}", scanId);
    assert.throws(
      () => invoke("recover-scan-results"),
      /changed|could not be published/,
    );
    assert.deepEqual(invoke("get-scan").scan.findings, []);
    reset.run(sources, scanId);

    // A self-consistent replacement seal must not supersede the frozen row.
    const path = join(scanDir, "findings.json");
    const bytes = await readFile(path);
    // A stopped draft has no prepared report to normalize against.
    for (const field of ["assumptions", "summary"]) {
      const edited = JSON.parse(bytes.toString());
      if (field === "assumptions")
        edited.findings[0].attackPath.assumptions = [];
      else edited.findings[0].summary = "Replaced after publication.";
      await replaceSealedFindings(manifest, path, edited);
      assert.throws(
        () => invoke("preserve-scan-results"),
        /changed|could not be published/,
      );
    }
    assert.deepEqual(invoke("get-scan").scan.findings, []);
    await writeFile(path, bytes);
    await writeFile(manifest, original);
    const result = invoke("preserve-scan-results");
    assert.equal(
      result.scan.sealManifestDigest,
      stopped.scan.sealManifestDigest,
    );
    assert.equal(result.scan.findings.length, 1);
    assert.equal(result.scan.resultsRecoveryNeeded, false);
    assert.deepEqual(await readFile(manifest), original);
  },
);

for (const status of ["failed", "canceled"]) {
  test(
    `an interrupted ${status} publication restores outputs and retries the frozen parent`,
    linux,
    async (t) => {
      const { db, scanId, scanDir, manifest, findings, invoke, command } =
        await setup(t);
      const draft = await readJson(manifest);
      const leadReview = {
        status: "incomplete",
        reason: "Review interrupted.",
      };
      draft.scan.extensions = { leadReview };
      await writeJson(manifest, draft);
      const original = await readFile(manifest);
      const indexed = db.prepare(
        "SELECT title FROM finding_occurrences WHERE scan_id=?",
      );
      db.exec(
        "CREATE TRIGGER block_publication BEFORE INSERT ON scan_artifacts BEGIN SELECT RAISE(ABORT,'interrupted publication'); END",
      );
      const failed = status === "failed";
      const stopped = failed
        ? invoke("fail-scan", { message: "stopped" }).scan
        : invoke("cancel-scan").results;
      assert.equal(stopped.progress.status, status);
      assert.equal(stopped.sealManifestDigest, null);
      assert.match(stopped.warnings.join("\n"), /interrupted publication/);
      if (failed) assert.equal(stopped.resultsRecoveryNeeded, true);
      assert.deepEqual(indexed.all(scanId), []);
      assert.deepEqual(await readFile(manifest), original);
      db.exec("DROP TRIGGER block_publication");
      await writeFile(join(scanDir, "findings.json"), '{"findings":[]}');
      const retry = invoke(
        failed ? "recover-scan-results" : "preserve-scan-results",
      );
      assert.ok(retry.scan.sealManifestDigest);
      assert.equal(retry.scan.progress.status, status);
      assert.equal(retry.scan.resultsRecoveryNeeded, false);
      assert.equal(retry.scan.findings.length, 1);
      const saved = (await readJson(manifest)).scan;
      assert.equal(saved.status, status);
      assert.deepEqual(saved.extensions?.leadReview, leadReview);
      assert.deepEqual(
        indexed.all(scanId).map((row) => row.title),
        [findings[0].title],
      );
      assert.deepEqual(
        retry,
        await command("preserve-scan-results", { scanId }),
      );
    },
  );
}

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
