import assert from "node:assert/strict";
import { renameSync } from "node:fs";
import { hash, randomUUID } from "node:crypto";
import {
  cp,
  link,
  mkdir,
  readFile,
  readdir,
  stat,
  unlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { importPluginSource, importSource } from "./import-module.ts";
import { apiSurface, finding } from "./scan-draft-fixture.ts";
import { readJson, snapshotScanDraft, writeJson } from "./support/json.ts";
import {
  createDeepScan,
  createWorkbenchFixture,
  writePrivateFile,
} from "./workbench-command-fixture.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";
const { completionCommand } = (await importPluginSource(
  "src/workbench/scan-completion.ts",
)) as typeof import("../src/workbench/scan-completion");
const linux = { skip: process.platform !== "linux" };

test(
  "owner verification replaces draft candidates only at first seal",
  linux,
  async (t) => {
    const { registerDraft, command, git, commit, targetPath } =
      await createRepositoryHistory(t);
    await writeFile(join(targetPath, "CODEOWNERS"), "* @first @backup\n");
    git("add", "CODEOWNERS");
    commit("-qm", "Declare owners");
    const { scanId, scanDir, findings } = await registerDraft("owners");
    const path = join(scanDir, "findings.json");
    const draft = findings[0];
    draft.locations = [{ path: "./fixture.py", startLine: 1 }];
    draft.extensions = {
      ownerSuggestion: {
        revision: "draft",
        suggestions: [{ owner: { handle: "unverified" } }],
      },
    };
    await writeJson(path, { findings });
    await command("complete-scan", { scanId, ownerSuggestions: true });
    const bytes = await readFile(path);
    const sealed = JSON.parse(bytes.toString()).findings[0].extensions
      .ownerSuggestion;
    assert.equal(sealed.revision, git("rev-parse", "HEAD").trim());
    assert.deepEqual(
      sealed.suggestions.map(
        ({ owner }: { owner: { handle?: string; email?: string } }) =>
          owner.handle ?? owner.email,
      ),
      ["first", "backup", "fixture@example.invalid"],
    );
    commit("--allow-empty", "-qm", "Advance HEAD");
    await command("complete-scan", { scanId, ownerSuggestions: true });
    assert.deepEqual(await readFile(path), bytes);
  },
);

test(
  "completion without owner suggestions discards forged results but keeps other extensions",
  linux,
  async (t) => {
    const { registerDraft, command } = await createRepositoryHistory(t);
    const { scanId, scanDir, findings } = await registerDraft("no-owners");
    const path = join(scanDir, "findings.json");
    findings[0].extensions = {
      ownerSuggestion: {
        revision: "draft",
        suggestions: [{ owner: { handle: "forged" } }],
        note: "unverified",
      },
      other: true,
    };
    await writeJson(path, { findings });
    await command("complete-scan", { scanId });
    const sealed = await readJson(path);
    assert.deepEqual(sealed.findings[0].extensions, {
      ownerSuggestion: { note: "unverified" },
      other: true,
    });
  },
);

test(
  "a prepared scan cannot gain unverified owners before indexing",
  linux,
  async (t) => {
    const { registerDraft, command, git } = await createRepositoryHistory(t);
    const { scanId, scanDir, manifest } = await registerDraft("prepared");
    await command("prepare-scan-completion", { scanId });
    const { canonicalManifestBytes } = await importSource(
      "src/contract-json.ts",
    );
    const path = join(scanDir, "findings.json");
    const edited = await readJson(path);
    edited.findings[0].extensions = {
      ownerSuggestion: {
        revision: git("rev-parse", "HEAD").trim(),
        suggestions: [{ owner: { handle: "forged" } }],
      },
    };
    const bytes = canonicalManifestBytes(edited);
    const replacement = await readJson(manifest);
    replacement.scan.artifacts.find(
      (row: { path: string }) => row.path === "findings.json",
    ).sha256 = hash("sha256", bytes);
    await writeFile(path, bytes);
    await writeFile(manifest, canonicalManifestBytes(replacement));
    await assert.rejects(
      command("complete-scan", { scanId }),
      /owner suggestions/i,
    );
  },
);

for (const candidate of [false, true])
  test(`an empty legacy coverage file keeps the registered inventory and ${candidate ? "candidate" : "finding"}`, async (t) => {
    const { registerDraft, openDatabase, state } =
      await createWorkbenchFixture(t);
    const { manifest, scanDir, scanId } = await registerDraft("legacy-empty");
    const draft = await readJson(manifest);
    delete draft.scan.reviewState;
    draft.scan.coverageRef = "coverage.json";
    await writeJson(manifest, draft);
    const db = openDatabase();
    const coverage = join(scanDir, "coverage.json");
    const finish = () =>
      completionCommand(db, state, "complete-scan", { scanId });
    await writeJson(coverage, { inventoryStrategy: null });
    await assert.rejects(finish(), /inventoryStrategy/);
    if (candidate) {
      const path = join(scanDir, "findings.json");
      const document = await readJson(path);
      document.findings[0].provenance.candidateId = "route";
      await writeJson(path, document);
    }
    await writeJson(coverage, {});
    for (const fields of [
      {
        reviewState: {
          deferred: [{ id: "later", reason: "Review is pending." }],
        },
      },
      { review: { deferredCount: 1, excludedPaths: ["internal.py"] } },
      { coverageRef: "other.json" },
    ]) {
      const mixed = { ...draft, scan: { ...draft.scan, ...fields } };
      await writeJson(manifest, mixed);
      await assert.rejects(finish(), /coverage/i);
      assert.deepEqual(await readJson(manifest), mixed);
    }
    await writeJson(manifest, draft);
    await finish();
    const saved = (await readJson(manifest)).scan;
    assert.equal(saved.mode, "scoped_path");
    assert.deepEqual(saved.scope.includePaths, ["fixture.py"]);
    const { findings } = await readJson(join(scanDir, "findings.json"));
    assert.equal(findings.length, 1);
    if (candidate) assert.equal(findings[0].provenance.candidateId, "route");
  });

test("resuming a dependency scan requires a chain verdict before sealing and preserves it on retry", async (t) => {
  const { registerDraft, openDatabase, state } =
    await createWorkbenchFixture(t);
  const { manifest, scanDir, scanId } =
    await registerDraft("dependency-review");
  const db = openDatabase();
  db.prepare("UPDATE scans SET include_dependencies=1 WHERE id=?").run(scanId);
  const finish = () =>
    completionCommand(db, state, "complete-scan", { scanId });
  await assert.rejects(finish(), /dependency-chain-review/);

  const draft = await readJson(manifest);
  const notes = "The queue rejects unsigned jobs.";
  draft.scan.reviewState.surfaces.push({
    id: "dependency-chain-review",
    label: "Dependency chaining",
    disposition: "rejected",
    notes,
    receiptRefs: [],
  });
  const tasks = [
    {
      id: "route",
      surfaceIds: ["dependency-chain-review"],
      candidateId: "upload-chain",
      paths: ["src/routes.ts"],
      reason: "The route policy is external.",
      unverifiedStep: "A guest can upload an archive.",
      evidenceNeeded: "Production access rules.",
    },
    {
      id: "dependency-chain-review",
      reason: "The importer loads a native extension.",
      unverifiedStep: "The importer passes filenames to the shell.",
      evidenceNeeded: "Deployed extension source.",
    },
  ];
  draft.scan.reviewState.explicitExclusions = [];
  draft.scan.reviewState.deferred = tasks;
  const index = join(scanDir, "dependency-review/index.json");
  await writePrivateFile(
    index,
    JSON.stringify({
      index: [{ key: "PyPI:codec" }],
      warnings: ["npm: Could not load OSV advisories (HTTP 503)."],
    }),
  );
  await writeJson(manifest, draft);
  await finish();
  const sealed = await readFile(manifest);
  const reportPath = join(scanDir, "report.md");
  await unlink(index);
  await unlink(reportPath);
  await finish();
  assert.deepEqual(await readFile(manifest), sealed);
  const { extensions, warnings } = (await readJson(manifest)).scan;
  assert.equal(extensions.dependencyChainReview.disposition, "needs_follow_up");
  const report = await readFile(reportPath, "utf8");
  const gap = warnings.find((s: string) =>
    s.includes("dependency-review/index.json"),
  );
  assert.ok(gap);
  for (const detail of [
    gap,
    "rejected",
    notes,
    "upload-chain",
    "src/routes.ts",
    ...tasks.flatMap((task) => [
      task.reason,
      task.unverifiedStep,
      task.evidenceNeeded,
    ]),
  ])
    assert.ok(report.includes(detail), detail);
});

for (const [replacement, name] of [
  [
    "directory",
    "failure handling cannot seal a replacement directory with the same draft",
  ],
  ["draft", "completion leaves newer parent findings untouched"],
  [
    "published",
    "a late findings replacement rolls back the completion transition and index",
  ],
  [
    "receipt",
    "an identical receipt replacement rolls back completion and indexing",
  ],
] as const) {
  test(name, linux, async (t) => {
    const directory = replacement === "directory";
    const receipt = replacement === "receipt" ? "artifacts/evidence.txt" : null;
    const published = replacement === "published" || !!receipt;
    const { registerDraft, openDatabase, state } =
      await createWorkbenchFixture(t);
    const { scanDir, scanId, manifest } = await registerDraft("replacement");
    const path = directory
      ? scanDir
      : join(scanDir, receipt ?? "findings.json");
    if (receipt) {
      await writePrivateFile(path, "original evidence");
      const draft = await readJson(manifest);
      draft.scan.reviewState.explicitExclusions = [];
      draft.scan.reviewState.surfaces = [
        apiSurface("no_issue_found", [receipt]),
      ];
      await writeJson(manifest, draft);
    }
    const original = await readFile(manifest);
    const newer = receipt ? await readFile(path, "utf8") : '{"findings":[]}';
    if (directory) await cp(scanDir, scanDir + ".next", { recursive: true });
    else await writeFile(path + ".next", newer);
    const db = openDatabase();
    db.function("replace_draft", () => {
      renameSync(path, path + ".old");
      renameSync(path + ".next", path);
      return null;
    });
    db.exec(`CREATE TEMP TRIGGER swap AFTER UPDATE OF completion_warnings_json ON scans
      WHEN NEW.status='${published ? "complete" : "running"}' BEGIN SELECT replace_draft(); END`);
    await assert.rejects(
      async () => completionCommand(db, state, "complete-scan", { scanId }),
      /changed/i,
    );
    assert.equal(
      db.prepare("SELECT status FROM scans WHERE id=?").get(scanId)?.status,
      "running",
    );
    if (!published) assert.deepEqual(await readFile(manifest), original);
    if (!directory) assert.equal(await readFile(path, "utf8"), newer);
    assert.equal(
      db.prepare("SELECT 1 FROM finding_occurrences").get(),
      undefined,
    );
  });
}

test(
  "a manifest replaced after validation is not a formatting retry",
  linux,
  async (t) => {
    const { registerDraft, openDatabase, state } =
      await createWorkbenchFixture(t);
    const { scanId, scanDir, manifest } = await registerDraft("replacement");
    const db = openDatabase();
    const prepare = () =>
      completionCommand(db, state, "prepare-scan-completion", { scanId });
    await prepare();
    const sealed = await readFile(manifest);
    const draft = sealed.subarray(0, -1);
    await writeFile(manifest, draft);
    await writeFile(manifest + ".next", "{}");
    const report = join(scanDir, "report.md");
    await unlink(report);
    // Swap the file as the validated bytes are compared to the canonical form.
    const equals = Buffer.prototype.equals;
    let replaced = false;
    t.mock.method(
      Buffer.prototype,
      "equals",
      function (this: Buffer, other: Uint8Array) {
        if (
          !replaced &&
          equals.call(this, draft) &&
          equals.call(sealed, other)
        ) {
          renameSync(manifest + ".next", manifest);
          replaced = true;
        }
        return equals.call(this, other);
      },
    );
    await assert.rejects(prepare(), /changed/i);
    assert.equal(replaced, true);
    await assert.rejects(stat(report), { code: "ENOENT" });
  },
);

for (const reportable of [0, 1]) {
  const name = `scoped completion indexes all findings once and reports ${reportable}`;
  test(name, linux, async (t) => {
    const {
      targetPath: repository,
      state,
      registerDraft,
      command,
      openDatabase,
    } = await createRepositoryHistory(t);
    const { scanId, scanDir, contract, findings, manifest } =
      await registerDraft("standard");
    const db = openDatabase();
    const native = async (
      command: "complete-scan" | "prepare-scan-completion",
      extra = {},
    ) => completionCommand(db, state, command, { scanId, ...extra });
    const info = structuredClone(findings[0]);
    info.identity.anchor = "informational";
    info.severity.level = "informational";
    findings.splice(reportable, 1, info);
    await writeJson(join(scanDir, "findings.json"), { findings });
    await writeFile(
      join(scanDir, "scoped-source-input.receipt.json"),
      JSON.stringify({ scanId, repository, count: 3 }),
    );
    await assert.rejects(
      native("complete-scan", { claimToken: randomUUID() }),
      /another continuation/,
    );
    assert.ok(!(await readdir(scanDir)).includes("checkpoints"));
    // Older registrations predate persisted source scopes. A matching
    // canonical draft should still prepare without altering the original scope.
    db.prepare("UPDATE scans SET source_scopes_json=NULL WHERE id=?").run(
      scanId,
    );
    // A recurrence can require legacy timestamp parsing even when the
    // running scan has no indexed occurrences of its own yet.
    const { deriveFindingIdentity } = await importSource(
      "src/contract-values.ts",
    );
    const previous = deriveFindingIdentity(
      "previous",
      contract.target.targetId,
      findings[0].ruleId,
      findings[0].identity,
    );
    db.exec(`INSERT INTO workspaces(id,created_at,updated_at) VALUES ('history','then','then');
      INSERT INTO scans (id,workspace_id,target_path,target_revision,scope,mode,scan_dir,status,phase,started_at,created_at,updated_at)
        VALUES ('previous','history','/saved','r','.','standard','previous','complete','reporting','2026-01-01T00:00:00+0000','then','then');`);
    db.prepare(
      `INSERT INTO findings(id,fingerprint,rule_id,identity_anchor,created_at,updated_at)
      VALUES(?,?,?,?,'then','then')`,
    ).run(
      previous.findingId,
      previous.fingerprints.primary,
      findings[0].ruleId,
      findings[0].identity.anchor,
    );
    db.prepare(
      `INSERT INTO finding_occurrences(id,finding_id,scan_id,title,summary,severity,confidence,remediation,created_at)
      VALUES(?,?,'previous','title','summary','high','high','fix','then')`,
    ).run(previous.occurrenceId, previous.findingId);
    await writeFile(join(repository, "fixture.py"), "console.log('changed');");
    const prepared = await native("prepare-scan-completion");
    assert.ok("scan" in prepared);
    assert.equal(prepared.scan.progress.status, "running");
    assert.match(
      prepared.targetWarnings.join(" "),
      /Working-tree contents changed/,
    );
    const sealed = await readFile(manifest);
    const report = join(scanDir, "report.md");
    await unlink(report);
    await writeFile(manifest, sealed.toString().trimEnd());
    await assert.rejects(native("complete-scan"), /canonical manifest/);
    await assert.rejects(stat(report), { code: "ENOENT" });
    await writeFile(manifest, sealed);
    const { preservedSources } = JSON.parse(sealed.toString()).scan;
    assert.equal(Object.keys(preservedSources).length, 3);
    for (const [name, digest] of Object.entries(preservedSources))
      assert.equal(hash("sha256", await readFile(join(scanDir, name))), digest);
    const completed = await native("complete-scan", {
      threadId: "owner",
      turnId: "last-turn",
    });
    assert.ok("scan" in completed);
    assert.equal(completed.scan.progress.status, "complete");
    assert.equal(completed.scan.findings.length, 1 + reportable);
    assert.partialDeepStrictEqual(completed.scan.progress, {
      candidates: { reportable },
    });
    const rendered = await readFile(report, "utf8");
    assert.ok(rendered.includes(`| Reportable findings | ${reportable} |`));
    assert.equal(
      db
        .prepare("SELECT completed_scope_file_count FROM scans WHERE id=?")
        .get(scanId)?.completed_scope_file_count,
      3,
    );
    assert.deepEqual(await native("complete-scan"), completed);
    const sarif = join(scanDir, "exports", "results.sarif");
    const projection = await readFile(sarif);
    await unlink(sarif);
    await link(manifest, sarif);
    assert.deepEqual(await native("complete-scan"), completed);
    assert.deepEqual(await readFile(sarif), projection);
    assert.deepEqual(await readFile(manifest), sealed);
    assert.deepEqual(completed, await command("complete-scan", { scanId }));
    // Legacy prices have no timestamp even when their token reading is newer.
    const cost = {
      inputTokens: 8,
      outputTokens: 2,
      cachedInputTokens: 0,
      cacheWriteInputTokens: 0,
    };
    const price = (estimatedUsd: number, observedAt: string) =>
      JSON.stringify({
        cost: { ...cost, estimatedUsd, model: "fixture" },
        usage: {
          ...cost,
          source: "codex_runtime",
          coverage: "complete",
          observedAt,
          totalTokens: 10,
          reasoningOutputTokens: 0,
          threadCount: 1,
        },
      });
    const stored = price(2, "2026-01-02T00:00:00Z");
    const costJson = price(1, "2026-01-01T00:00:00Z");
    const reset = () =>
      db.prepare("UPDATE scans SET cost_json=? WHERE id=?").run(stored, scanId);
    reset();
    const reference = await command("complete-scan", { scanId, costJson });
    reset();
    const repriced = await native("complete-scan", { costJson });
    assert.equal(reference.scan.cost.estimatedUsd, 1);
    assert.deepEqual(repriced, reference);
    await writeFile(manifest, Buffer.concat([sealed, Buffer.from(" ")]));
    await assert.rejects(native("complete-scan"), /changed after completion/);
  });
}

async function budgetFixture(t: TestContext) {
  const fixture = await createDeepScan(t);
  const { targetPath: repository, db, scanId, scanDir } = fixture;
  db.prepare("UPDATE scans SET recipe_json=? WHERE id=?").run(
    JSON.stringify({
      repository,
      target: { kind: "repository", paths: [] },
      mode: "deep",
      maxCostUsd: 0.00001,
    }),
    scanId,
  );
  const discovery = join(scanDir, "artifacts", "02_discovery");
  db.prepare(
    "UPDATE deep_scan_runs SET status='succeeded', terminal_reason='saturated',manifest_path=? WHERE scan_id=?",
  ).run(join(discovery, "discovery.json"), scanId);
  await mkdir(discovery, { recursive: true });
  await writeFile(join(discovery, "in_scope_files.txt"), "./fixture.py\n");
  const ledger = join(discovery, "candidate_ledger.jsonl");
  const cost = {
    model: "test",
    inputTokens: 1,
    cacheWriteInputTokens: 0,
    cachedInputTokens: 0,
    outputTokens: 1,
    estimatedUsd: 2.12345678,
  };
  const costJson = JSON.stringify(cost);
  const finish = (message?: string) =>
    completionCommand(db, fixture.state, "complete-budget-exhausted-scan", {
      scanId,
      costJson,
      message,
    });
  return { ...fixture, cost, costJson, ledger, finish };
}

// Change an output just after staging the checkpoint, before the publisher
// can replace the draft. Leave the original inputs in place for recovery.
async function interruptBudgetPublication(
  fixture: Awaited<ReturnType<typeof budgetFixture>>,
  message?: string,
) {
  const { db, scanDir, finish } = fixture;
  const original = await snapshotScanDraft(scanDir);
  const head = join(scanDir, "checkpoint-head.json");
  await writeFile(head + ".next", "{}");
  db.function("install_head", () => {
    renameSync(head + ".next", head);
    return null;
  });
  db.exec(
    "CREATE TEMP TRIGGER interrupt_budget AFTER UPDATE OF finalized_review_json ON scans WHEN NEW.status='running' BEGIN SELECT install_head(); END",
  );
  await assert.rejects(finish(message), /changed/i);
  db.exec("DROP TRIGGER interrupt_budget");
  assert.deepEqual(await snapshotScanDraft(scanDir), original);
  await assert.rejects(finish(message), /checkpoint-head.json changed/);
  await unlink(head);
}

for (const [retry, stage] of [
  ["fail-scan", "unsealed"],
  ["complete-scan", "unsealed"],
  ["fail-scan", "sealed"],
  ["complete-scan", "sealed"],
] as const) {
  test(
    `${retry} recovers ${stage} partial findings and the original budget failure`,
    linux,
    async (t) => {
      const fixture = await budgetFixture(t);
      const { command, db, scanId, scanDir, costJson, ledger } = fixture;
      const saved = finding("saved", "fixture.py");
      const message = "The scan exceeded its spending limit.";
      const manifest = join(scanDir, "scan-manifest.json");
      const findings = join(scanDir, "findings.json");
      await writeFile(ledger, "");
      await writeJson(manifest, {
        scan: {
          target: { kind: "directory_snapshot" },
          complete: false,
          reviewState: { surfaces: [], deferred: [] },
        },
      });
      await writeJson(findings, { findings: [saved] });

      if (stage === "unsealed") {
        await interruptBudgetPublication(fixture, message);
      } else {
        // Leave the sealed files on disk but roll back the index and terminal status.
        db.exec(`CREATE TRIGGER interrupt_commit BEFORE UPDATE OF status ON scans
          WHEN NEW.status = 'failed' BEGIN SELECT RAISE(ABORT, 'interrupted commit'); END`);
        await assert.rejects(
          command("complete-budget-exhausted-scan", {
            scanId,
            costJson,
            message,
          }),
          /interrupted commit/,
        );
        db.exec("DROP TRIGGER interrupt_commit");
        assert.equal(
          (await readJson(scanDir, "scan-manifest.json")).scan.status,
          "failed",
        );
      }
      const outputs = () =>
        Promise.all([readFile(manifest), readFile(findings)]);
      const seal = stage === "sealed" ? await outputs() : undefined;
      const row = db.prepare(
        "SELECT status, failure_message FROM scans WHERE id=?",
      );
      assert.equal(row.get(scanId)!.status, "running");
      await assert.rejects(
        command("cancel-scan", { scanId }),
        /already stopped at its cost limit/,
      );

      const later = {
        scanId,
        costJson: JSON.stringify({ ...fixture.cost, estimatedUsd: 0.1 }),
      };
      const failure = { ...later, message: "A later failure" };
      await assert.rejects(
        command("fail-scan", { ...failure, claimToken: randomUUID() }),
        /owned by another continuation/,
      );
      const { scan } = await command(
        retry,
        retry === "fail-scan" ? failure : later,
      );
      assert.equal(scan.progress.status, "failed");
      assert.equal(scan.cost.estimatedUsd, fixture.cost.estimatedUsd);
      assert.equal(scan.findings.length, 1);
      assert.equal(scan.findings[0].title, saved.title);
      assert.equal(scan.failureMessage, message);
      const published = await outputs();
      if (seal) assert.deepEqual(published, seal);
      assert.equal(JSON.parse(published[0].toString()).scan.status, "failed");
      assert.partialDeepStrictEqual(
        JSON.parse(published[1].toString()).findings,
        [saved],
      );
      assert.deepEqual((await command("fail-scan", failure)).scan, scan);
      assert.deepEqual(
        (await command("complete-budget-exhausted-scan", { scanId, costJson }))
          .scan,
        scan,
      );
      assert.equal(row.get(scanId)!.failure_message, message);
      assert.deepEqual(await outputs(), published);
    },
  );
}

test(
  "budget exhaustion binds terminal discovery and refuses out-of-scope ledger locations",
  linux,
  async (t) => {
    const fixture = await budgetFixture(t);
    const { command, scanId, scanDir, db, ledger, finish } = fixture;
    const record = (path: string) =>
      JSON.stringify({
        candidate_id: "test",
        locations: [{ path }],
        summary: "Missing validation",
        evidence: "A statement.",
      });
    await writeFile(ledger, record("other.py"));
    await assert.rejects(finish(), /in-scope inventory/);
    assert.ok(!(await readdir(scanDir)).includes("scan-manifest.json"));
    await writeFile(ledger, record("fixture.py"));
    const { budgetDraft } = await importSource(
      "src/workbench/completion-budget.ts",
    );
    const scan = db.prepare("SELECT * FROM scans WHERE id=?").get(scanId);
    const run = db
      .prepare("SELECT * FROM deep_scan_runs WHERE scan_id=?")
      .get(scanId);
    const warning = (estimatedUsd: number, message?: string) =>
      budgetDraft(scan, run, { estimatedUsd }, message, undefined).warning;
    assert.throws(() => warning(0.00001), /not exceeded/);
    assert.equal(warning(1, "custom"), "custom");
    for (const price of [
      1.015625,
      1.046875,
      999999.5,
      0.00009999999,
      0.000012345678,
      Number.MAX_VALUE,
    ])
      assert.ok(warning(price).includes(`estimated $${price};`));
    // No draft existed when discovery reached its budget limit.
    let file: string;
    db.function("install_file", () => {
      renameSync(file + ".next", file);
      return null;
    });
    db.exec(
      "CREATE TEMP TRIGGER late_draft AFTER UPDATE OF completion_warnings_json ON scans WHEN NEW.status='running' BEGIN SELECT install_file(); END",
    );
    for (const name of [
      "coverage.json",
      "checkpoint-head.json",
      "findings.json",
    ]) {
      file = join(scanDir, name);
      await writeFile(file + ".next", "{}");
      await assert.rejects(finish(), /changed/i, name);
      assert.equal(await readFile(file, "utf8"), "{}");
      assert.equal(
        db.prepare("SELECT status FROM scans").get()!.status,
        "running",
      );
      await unlink(file);
    }
    db.exec("DROP TRIGGER late_draft");
    await interruptBudgetPublication(fixture);
    assert.ok(!(await readdir(scanDir)).includes("findings.json"));
    const completed = await command("fail-scan", {
      scanId,
      message: "later failure",
    });
    assert.ok("scan" in completed);
    assert.equal(completed.scan.progress.status, "failed");
    assert.equal(completed.scan.cost.estimatedUsd, 2.12345678);
    assert.match(
      await readFile(join(scanDir, "scan-manifest.json"), "utf8"),
      /estimated \$2\.12345678;/,
    );
    const row = db
      .prepare("SELECT finalized_review_json FROM scans WHERE id=?")
      .get(scanId)!;
    assert.equal(
      JSON.parse(String(row.finalized_review_json)).deferred[0].candidateId,
      "test",
    );
    assert.deepEqual(completed.scan, (await finish()).scan);
  },
);

test(
  "first accepted typed draft retains its head and source observation times",
  linux,
  async (t) => {
    const {
      targetPath: repository,
      command,
      state,
      openDatabase,
      registerTypedDraft,
    } = await createWorkbenchFixture(t);
    const { scanDir, scanId } = await registerTypedDraft("typed", {
      scope: ".",
      complete: true,
    });
    const db = openDatabase();
    const files = await readdir(join(scanDir, "checkpoints"));
    const head = await readFile(join(scanDir, "checkpoint-head.json"));
    const extra = join(scanDir, "checkpoints", "0".repeat(64) + ".json");
    await writeFile(extra, "{}");
    const complete = async () =>
      completionCommand(db, state, "complete-scan", { scanId });
    await assert.rejects(complete(), /checkpoint/);
    assert.ok(!(await readdir(scanDir)).includes("checkpoint-heads"));
    await unlink(extra);
    const denied = process.getuid?.() !== 0;
    if (denied)
      await writeFile(join(repository, "unreadable.txt"), "changed", {
        mode: 0,
      });
    const completed = await complete();
    assert.ok("scan" in completed);
    if (denied)
      assert.deepEqual(completed.targetWarnings, [
        "Could not verify the scan target after scanning: Could not read local file: unreadable.txt; results were saved for the original revision or snapshot.",
      ]);
    assert.deepEqual(
      await readFile(join(scanDir, "checkpoint-head.json")),
      head,
    );
    const { scan } = await readJson(scanDir, "scan-manifest.json");
    const [name] = await readdir(join(scanDir, "source-order"));
    const { parentContext, sources } = await readJson(
      scanDir,
      "source-order",
      name,
    );
    assert.equal(scan.preservedCheckpointHeads["."], parentContext.head);
    const reference = await readJson(scanDir, parentContext.head);
    assert.equal(reference.checkpoint, JSON.parse(head.toString()).checkpoint);
    for (const file of files) {
      const path = "checkpoints/" + file;
      assert.equal(
        sources[path].observedAtNs,
        String((await stat(join(scanDir, path), { bigint: true })).mtimeNs),
      );
      assert.equal(scan.preservedSources[path], sources[path].digest);
    }
    assert.deepEqual(completed, await command("complete-scan", { scanId }));
  },
);
