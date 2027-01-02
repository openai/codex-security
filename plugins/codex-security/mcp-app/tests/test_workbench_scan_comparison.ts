import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { appendFile, writeFile } from "node:fs/promises";
import { basename, join } from "node:path";
import { test } from "node:test";
import { reviewSurface } from "./scan-draft-fixture.ts";
import { replaceEnvironment, saveEnvironment } from "./support/environment.ts";
import { importPluginSource, importSource } from "./import-module.ts";
import { readJson, writeJson } from "./support/json.ts";
import { repositoryOrigin } from "../src/repository-origin.ts";
import { pluginRoot } from "./workbench-command-fixture.ts";
import {
  createLinkedHistory,
  createRemediationHistory,
} from "./workbench-repository-fixture.ts";

type Comparison = typeof import("../src/workbench/scan-comparison");
const { compareScans, saveScanComparison, listUnmatchedScanPairs }: Comparison =
  await importPluginSource("src/workbench/scan-comparison.ts");

test(
  "sealed comparisons and guarded saves use linked checkout history",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { start, targetPath, linked, command, openDatabase, state, git } =
      await createLinkedHistory(t);
    const path = join(state, "workbench.sqlite3");
    const first = await start(targetPath, "2026-06-01T00:00:00Z");
    const second = await start(linked, "2026-06-02T00:00:00Z");
    const third = await start(targetPath, "2026-06-03T00:00:00Z");
    const db = openDatabase();
    const example = join(pluginRoot, "examples/completed-scan");
    async function seal(scanId: string, ids: string[]) {
      const row = db.prepare("SELECT * FROM scans WHERE id = ?").get(scanId)!;
      const manifest = await readJson(example, "scan-manifest.json");
      const findings = JSON.stringify({
        ...(await readJson(example, "findings.json")),
        scanId,
        findings: [],
      });
      Object.assign(manifest.scan, {
        id: scanId,
        target: {
          kind: "git_revision",
          displayName: basename(String(row.target_path)),
          targetId: row.target_id,
          revision: row.target_revision,
        },
      });
      // Requested paths are literal. Published review exclusions are globs.
      manifest.scan.scope.excludePaths = ["fixture*.py"];
      manifest.scan.review.excludedPaths = ["vendor/[包a-z].py"];
      manifest.scan.artifacts[0].sha256 = hash("sha256", findings);
      const bytes = JSON.stringify(manifest);
      const dir = String(row.scan_dir);
      await writeFile(join(dir, "findings.json"), findings);
      await writeFile(join(dir, "scan-manifest.json"), bytes);
      db.prepare("UPDATE scans SET seal_manifest_digest=? WHERE id=?").run(
        "sha256:" + hash("sha256", bytes),
        scanId,
      );
      for (const [index, id] of ids.entries()) {
        const line = index + 1;
        const anchor = index === 1 ? "same" : id;
        const details = {
          ruleId: "rule",
          identity: { anchor, ...(index === 2 ? { instance: id } : {}) },
          locations: [
            { path: "context.py", startLine: 1 },
            {
              path: id === "a" ? "./fixture.py" : "fixture.py",
              role: "root_control",
              startLine: line,
            },
          ],
        };
        db.prepare(
          `INSERT INTO findings(id,fingerprint,rule_id,identity_anchor,created_at,updated_at)
        VALUES (?,?,'rule',?,?,?)`,
        ).run(id, id, anchor, row.completed_at, row.completed_at);
        db.prepare(
          `INSERT INTO finding_occurrences
        (id,finding_id,scan_id,title,summary,severity,confidence,remediation,details_json,created_at)
        VALUES (?,?,?,?,'summary','high','high','fix',?,?)`,
        ).run(
          id,
          id,
          scanId,
          "Finding " + id,
          JSON.stringify(details),
          row.completed_at,
        );
        db.prepare(
          `INSERT INTO finding_locations (occurrence_id,relative_path,start_line,end_line,sort_order)
        VALUES (?,'fixture.py',?,?,0)`,
        ).run(id, line, line);
      }
    }
    await seal(first, ["a", "b", "c"]);
    await seal(second, ["d", "e", "f"]);
    await seal(third, ["g"]);
    db.prepare("UPDATE scans SET mode='standard' WHERE id=?").run(first);
    db.exec(`UPDATE scans SET target_snapshot_digest='snapshot';
      INSERT INTO finding_triage(occurrence_id,status,close_reason,updated_at)
      VALUES ('a','closed','already_fixed','2026-06-02T00:00:00Z')`);
    db.exec(
      "UPDATE finding_locations SET relative_path='vendor/包.py' WHERE occurrence_id='c'",
    );
    const pair = { beforeScanId: first, afterScanId: second };
    const reverse = { beforeScanId: second, afterScanId: first };
    t.after(saveEnvironment(["CODEX_SECURITY_MATCHING_PLAN_FORMAT"]));
    const plan = (options: { afterScanId?: string; force?: boolean } = {}) =>
      command("list-unmatched-scan-pairs", { repository: linked, ...options });
    type Request = Parameters<typeof compareScans>[1];
    const read = (fields: Request) => compareScans(path, fields);
    const compareCli = (fields: Request) => command("compare-scans", fields);
    await assert.rejects(
      compareCli({ ...pair, requireMatches: true }),
      /No saved matches/,
    );
    process.env.CODEX_SECURITY_MATCHING_PLAN_FORMAT = "compact";
    const compact = await plan({ afterScanId: second });
    assert.deepEqual(
      Object.keys(compact.findingsByScanId).sort(),
      [first, second].sort(),
    );
    assert.equal(compact.batches.length, 1);
    const [selected] = compact.batches;
    const [predecessor] = selected.beforeScans;
    assert.equal(selected.afterScanId, second);
    assert.equal(selected.saveIfMissing, true);
    assert.equal(selected.supportsBatchSave, true);
    assert.deepEqual(predecessor.crossModeOccurrenceIds, ["a", "d"]);
    assert.equal(selected.afterFindings, undefined);
    assert.equal(predecessor.findings, undefined);
    const ids = (id: string) =>
      compact.findingsByScanId[id].map(
        (finding: { occurrenceId: string }) => finding.occurrenceId,
      );
    assert.deepEqual(ids(predecessor.scanId), ["a", "b", "c"]);
    assert.deepEqual(ids(second), ["d", "e", "f"]);
    delete process.env.CODEX_SECURITY_MATCHING_PLAN_FORMAT;
    const initial = await compareCli({
      ...pair,
      includeMatchingInputs: "if-missing",
    });
    assert.equal(initial.matchingCached, false);
    assert.equal(initial.saveIfMissing, true);
    assert.equal(initial.summary.resolved, 0);
    assert.equal(initial.summary.not_observed, 2);
    assert.equal(initial.summary.unknown, 1);
    assert.deepEqual(initial.matchingInputs.crossModeOccurrenceIds, ["a", "d"]);
    const original = db
      .prepare(
        "SELECT mode, diff_target_kind, source_scopes_json FROM scans WHERE id=?",
      )
      .get(second)!;
    const setInventory = db.prepare(
      "UPDATE scans SET mode=?, diff_target_kind=?, source_scopes_json=? WHERE id=?",
    );
    for (const kind of ["working_tree", "range"]) {
      for (const covered of [false, true]) {
        const diffPaths = [covered ? "fixture.py" : "docs.md", "vendor/包.py"];
        setInventory.run("diff", kind, JSON.stringify({ diffPaths }), second);
        const { summary } = await read(pair);
        assert.equal(summary.resolved, 0);
        assert.equal(summary.not_observed, covered ? 2 : 0);
        assert.equal(summary.unknown, covered ? 1 : 3);
      }
    }
    setInventory.run(
      original.mode,
      original.diff_target_kind,
      original.source_scopes_json,
      second,
    );
    const setLocation = db.prepare(
      "UPDATE finding_locations SET relative_path=? WHERE occurrence_id='a'",
    );
    for (const spelling of ["vendor/x.py", "./vendor/x.py", "vendor//x.py"]) {
      setLocation.run(spelling);
      const { summary } = await read(pair);
      assert.equal(summary.resolved, 0);
      assert.equal(summary.unknown, 2);
    }
    setLocation.run("fixture.py");
    const matches = {
      matches: [
        {
          beforeOccurrenceIds: ["a", "b"],
          afterOccurrenceIds: ["d", "e"],
          confidence: "high",
          reason: "same \u007f根🔒",
          extra: { "10": "ten", "2": "two" },
        },
      ],
      uncertain: [
        { beforeOccurrenceId: "c", afterOccurrenceId: "f", reason: "inspect" },
      ],
      related: [
        {
          beforeOccurrenceId: "a",
          afterOccurrenceId: "f",
          reason: "different fixes",
        },
      ],
    };
    const fields = { ...pair, matchesJson: JSON.stringify(matches) };
    const bytes = ({ beforeScanId, afterScanId } = pair) =>
      db
        .prepare(
          "SELECT result_json FROM scan_comparisons WHERE before_scan_id=? AND after_scan_id=?",
        )
        .get(beforeScanId, afterScanId)?.result_json;
    type Save = Parameters<typeof saveScanComparison>[1];
    const save = (request: Save) => saveScanComparison(path, request);
    const saveCli = (request: Save) => command("save-scan-comparison", request);
    const result = await save({ ...fields, saveIfMissing: true });
    const saved = bytes();
    assert.ok("summary" in result);
    assert.equal(result.summary.reopened, 1);
    assert.equal(
      db.prepare("SELECT count(*) AS n FROM scan_comparison_matches").get()!.n,
      4,
    );
    assert.equal(saved, fields.matchesJson);
    assert.deepEqual(result, await saveCli(fields));
    assert.equal(bytes(), saved);
    await assert.rejects(
      save({
        ...pair,
        matchesJson: fields.matchesJson.replace(/}$/, ',"ma\\u0074ches":[]}'),
      }),
      /valid JSON/,
    );
    assert.equal(bytes(), saved);
    const overwrite = db.prepare(
      "UPDATE scan_comparisons SET result_json=? WHERE before_scan_id=? AND after_scan_id=?",
    );
    const stale = {
      ...matches,
      matches: [{ ...matches.matches[0], beforeOccurrenceIds: ["d"] }],
    };
    overwrite.run(JSON.stringify(stale), first, second);
    await assert.rejects(read(pair), /must identify distinct scan findings/);
    overwrite.run(saved!, first, second);
    for (const [changed, error] of [
      [
        { ...matches, uncertain: matches.related },
        /Uncertain.*distinct findings/,
      ],
      [
        { ...matches, related: matches.uncertain },
        /Related.*distinct findings/,
      ],
      [
        {
          ...matches,
          matches: [{ ...matches.matches[0], reason: "\u001c\u0085" }],
        },
        /high confidence and a reason/,
      ],
    ] as const) {
      const invalid = { ...pair, matchesJson: JSON.stringify(changed) };
      await assert.rejects(save(invalid), error);
      assert.equal(bytes(), saved);
    }
    const extended = fields.matchesJson.replace(
      '"extra":',
      '"score":1.0,"huge":9007199254740993,"weights":[-0.0,0.00001,1e16],"extra":',
    );
    await save({ ...fields, matchesJson: extended });
    assert.equal(bytes(), extended);
    await save(fields);
    assert.equal(bytes(), saved);
    const cached = await compareCli({
      ...pair,
      requireMatches: true,
      includeMatchingInputs: "if-missing",
    });
    assert.equal(cached.matchingCached, true);
    assert.equal(cached.matchingInputs, undefined);
    assert.equal(cached.summary.reopened, 1);
    const groups = [["a", "b", "d", "e"]];
    const history = await compareCli({
      beforeScanId: second,
      afterScanId: third,
      includeMatchingInputs: "always",
    });
    assert.deepEqual(history.matchingInputs.knownFindingGroups, groups);
    const next = await plan({ afterScanId: third });
    assert.equal(next.batches[0].afterFindings[0].occurrenceId, "g");
    assert.deepEqual(next.batches[0].knownFindingGroups, groups);
    // Both seals must be healthy for their order to affect matching.
    const [later, earlier] = [first, second].sort();
    const setStart = db.prepare("UPDATE scans SET started_at=? WHERE id=?");
    setStart.run("2026-06-01T00:00:00.000000002Z", later);
    setStart.run("2026-06-01T00:00:00.000000001Z", earlier);
    const forced = await listUnmatchedScanPairs(path, {
      repository: linked,
      force: true,
    });
    assert.equal(forced.batches[0].afterScanId, later);
    assert.equal(forced.batches[0].beforeScans[0].scanId, earlier);
    assert.equal(forced.batches[0].saveIfMissing, false);

    assert.equal(forced.batches[1].knownFindingGroups, undefined);
    await assert.rejects(
      save({ ...fields, saveIfMissing: true }),
      /already saved/,
    );
    await assert.rejects(
      read({ ...reverse, requireMatches: true }),
      /wrong order/,
    );
    // Guards also cover comparisons written with different whitespace.
    const historical = JSON.stringify(matches, null, 2);
    db.prepare(
      "UPDATE scan_comparisons SET result_json=? WHERE before_scan_id=? AND after_scan_id=?",
    ).run(historical, first, second);
    const reversePlan = await compareCli({
      ...reverse,
      includeMatchingInputs: "always",
    });
    assert.ok(reversePlan.matchingInputs);
    const { expectedReverseHash } = reversePlan;
    assert.equal(expectedReverseHash, hash("sha256", historical));
    const empty = { matches: [], uncertain: [] };
    const reversed = { ...reverse, matchesJson: JSON.stringify(empty) };
    await assert.rejects(
      saveCli({
        ...reversed,
        expectedReverseHash: "stale",
      }),
      /comparison changed/,
    );
    assert.equal(bytes(), historical);
    await save({ ...reversed, expectedReverseHash });
    assert.equal(bytes(), undefined);
    assert.equal(
      db.prepare("SELECT count(*) AS n FROM scan_comparison_matches").get()!.n,
      0,
    );
    const batch = (secondPayload: unknown) => ({
      beforeScanId: first,
      afterScanId: third,
      matchesJson: JSON.stringify({
        comparisons: { [first]: empty, [second]: secondPayload },
      }),
    });
    const invalid = batch(matches);
    await assert.rejects(saveCli(invalid), /distinct scan findings/);
    assert.equal(
      db
        .prepare("SELECT 1 FROM scan_comparisons WHERE after_scan_id=?")
        .get(third),
      undefined,
    );
    await save({
      beforeScanId: second,
      afterScanId: third,
      matchesJson: JSON.stringify(empty),
    });
    const guarded = { ...batch(empty), saveIfMissing: true };
    await assert.rejects(saveCli(guarded), /already saved/);
    assert.equal(
      db
        .prepare(
          "SELECT count(*) AS n FROM scan_comparisons WHERE after_scan_id=?",
        )
        .get(third)!.n,
      1,
    );
    assert.deepEqual(await saveCli(batch(empty)), {
      saved: 2,
    });
    const cachedPlan = await listUnmatchedScanPairs(path, {
      repository: linked,
    });
    assert.equal(cachedPlan.skippedPairs, 3);
    assert.deepEqual(cachedPlan.batches, []);

    const dir = db
      .prepare("SELECT scan_dir FROM scans WHERE id=?")
      .get(second)!.scan_dir;
    await appendFile(join(String(dir), "scan-manifest.json"), "\n");
    await assert.rejects(read(pair), /manifest changed after completion/);
    await assert.rejects(save(fields), /manifest changed after completion/);
    assert.equal(bytes(), undefined);

    // A malformed seal in a linked worktree cannot block the healthy pair.
    await writeFile(join(String(dir), "scan-manifest.json"), "{");
    await assert.rejects(read(pair), /invalid JSON/);
    await assert.rejects(save(fields), /invalid JSON/);
    const pending = await plan({ force: true });
    assert.equal(pending.unavailableScans, 1);
    assert.equal(pending.batches.length, 1);
    assert.equal(pending.batches[0].afterScanId, third);
    assert.equal(pending.batches[0].beforeScans.length, 1);
    assert.equal(pending.batches[0].beforeScans[0].scanId, first);

    const brokenPlugin: Comparison = await importSource(
      "src/workbench/scan-comparison.ts",
      {
        define: {
          "import.meta.url": JSON.stringify(join(state, "mcp/helpers.mjs")),
        },
      },
    );
    await assert.rejects(
      brokenPlugin.listUnmatchedScanPairs(path, { repository: linked }),
      { name: "SealedContractSchemaError" },
    );

    db.prepare("UPDATE scans SET seal_manifest_digest=NULL WHERE id=?").run(
      third,
    );
    await assert.rejects(
      read({ ...pair, afterScanId: third }),
      /Only sealed scans/,
    );
    const unsealed = await listUnmatchedScanPairs(path, {
      repository: linked,
      force: true,
    });
    assert.equal(unsealed.unavailableScans, 2);
    assert.deepEqual(unsealed.batches, []);

    // Clones with equivalent remotes can be compared explicitly. Automatic
    // plans must continue to use the local checkout generation.
    git(
      "remote",
      "add",
      "origin",
      "https://fixture:secret@git.bücher.example/owner/project.git",
    );
    const clone = targetPath + "-clone";
    git("clone", "--quiet", targetPath, clone);
    const fourth = await start(clone, "2026-06-04T00:00:00Z");
    await seal(fourth, ["clone-finding"]);
    db.prepare(
      "UPDATE scans SET target_snapshot_digest='snapshot' WHERE id=?",
    ).run(fourth);
    const explicit = { beforeScanId: first, afterScanId: fourth };
    const record = { ...explicit, matchesJson: JSON.stringify(empty) };
    const setOrigin = (checkout: string, url: string) =>
      git("-C", checkout, "remote", "set-url", "origin", url);
    setOrigin(clone, "git@git.bücher.example:owner/project");
    await assert.rejects(read(explicit), /same repository target/);
    await assert.rejects(save(record), /same repository target/);
    assert.equal(bytes(explicit), undefined);
    setOrigin(clone, "git@GIT.BÜCHER.EXAMPLE:owner/project.git");
    const comparison = await compareCli({
      ...explicit,
      includeMatchingInputs: "always",
    });
    assert.equal(comparison.summary.new, 1);
    assert.equal(comparison.matchingInputs.crossModeOccurrenceIds, undefined);
    setOrigin(targetPath, "https://[2001:db8::1]/owner/project.git");
    for (const remote of [
      "ssh://git@[2001:0db8::1]:22/owner/project.git",
      "git@[2001:db8::1]:owner/project.git",
    ]) {
      setOrigin(clone, remote);
      assert.deepEqual((await read(explicit)).summary, comparison.summary);
    }
    const savedResult = await save(record);
    assert.ok("summary" in savedResult);
    assert.deepEqual(savedResult.summary, comparison.summary);
    const automatic = await listUnmatchedScanPairs(path, { repository: clone });
    assert.equal(automatic.scanCount, 1);
    assert.deepEqual(automatic.batches, []);
    db.prepare("UPDATE scans SET target_inode=target_inode+1 WHERE id=?").run(
      fourth,
    );
    await assert.rejects(read(explicit), /same repository target/);
    await assert.rejects(save(record), /same repository target/);
    assert.equal(bytes(explicit), record.matchesJson);
  },
);

test("review exclusions match character classes, path separators, and literal brackets", async () => {
  const { glob }: typeof import("../src/workbench/comparison-result") =
    await importSource("src/workbench/comparison-result.ts");
  for (const [name, pattern, expected] of [
    ["src/c/lib/main.ts", "src/[a-d]/*.ts", true],
    ["src/c/lib/main.ts", "src/[!a-d]/*.ts", false],
    ["a/🇺", "a[/][!a-z]", true],
    ["prefix]/suffix", "*[]a]/suffix", true],
    ["a[", "a[", true],
    ["_", "[z-a]", false],
    ["?", "[?]", true],
    ["literal", "[[]*", false],
    ["a/b", "a?b", true],
  ] as const)
    assert.equal(glob(name, pattern), expected, pattern);
});

test("SSH URLs decode repository paths once and SCP paths stay literal", () => {
  const project = repositoryOrigin("git@example.test:team/repo");
  const literal = repositoryOrigin("git@example.test:team%2Frepo");
  assert.ok(project && literal);
  assert.notEqual(project, literal);
  assert.equal(repositoryOrigin("ssh://example.test/team%2Frepo"), project);
  assert.equal(repositoryOrigin("ssh://example.test/team%252Frepo"), literal);
  assert.equal(repositoryOrigin("https://example.test/team/re%70o"), project);
  assert.notEqual(
    repositoryOrigin("https://example.test/team%2Frepo"),
    project,
  );
  assert.notEqual(
    repositoryOrigin("https://example.test/team%2Frepo"),
    literal,
  );
  assert.equal(
    repositoryOrigin("ssh://other.test%2F@example.test/team/repo"),
    undefined,
  );
});

test("only known providers treat .git as a repository alias", () => {
  for (const host of [
    "GITHUB.COM",
    "tenant.ghe.com",
    "gitlab.com.",
    "bitbucket.org",
  ]) {
    const project = repositoryOrigin(`https://${host}/team/repo`);
    assert.ok(project);
    assert.equal(repositoryOrigin(`git@${host}:team/repo.git`), project);
    assert.notEqual(
      repositoryOrigin(`https://${host}:8443/team/repo.git`),
      project,
    );
  }
  for (const host of ["example.test", "github.com.example.test"]) {
    const project = repositoryOrigin(`https://${host}/team/repo.git`);
    assert.ok(project);
    assert.notEqual(repositoryOrigin(`https://${host}/team/repo`), project);
    assert.equal(
      repositoryOrigin(`ssh://git@${host}/team/repo%2Egit`),
      project,
    );
  }
});

test("HTTPS origin matching keeps escaped dot segments distinct", () => {
  const origin = (path: string) =>
    repositoryOrigin("https://github.com/" + path);
  for (const segment of ["%2e%2e", "%2E.", ".%2e"]) {
    assert.notEqual(origin(`team/${segment}/repo`), origin("team/../repo"));
    assert.notEqual(origin(`team/${segment}/repo`), origin("repo"));
  }
  assert.notEqual(origin("team/%2e/repo"), origin("team/./repo"));
  assert.notEqual(origin("team/%2e/repo"), origin("team/repo"));
  assert.ok(origin(".git"));
  assert.notEqual(origin("team/%2e.git"), origin("team/."));
  assert.notEqual(origin("team/%2e%2E.git"), origin("team/.."));
  assert.equal(origin("team/repo%2Ename"), origin("team/repo.name"));
});

test("remote matching folds only host names and ignores credentials and default ports", () => {
  const project = repositoryOrigin("git@example.invalid:Org/project");
  assert.ok(project);
  for (const remote of [
    "https://user:secret@EXAMPLE.invalid:443/Org/project",
    "ssh://git@example.invalid:22/Org/project/",
    "ssh://user@realm@example.invalid/Org/project",
    "user@realm@example.invalid:Org/project",
  ])
    assert.equal(repositoryOrigin(remote), project);
  for (const remote of [
    "https://example.invalid/org/project",
    "ssh://example.invalid:2022/Org/project",
  ])
    assert.notEqual(repositoryOrigin(remote), project);
  const interior = "/".repeat(80000);
  assert.equal(
    repositoryOrigin(`https://example.invalid///Org${interior}project.git///`),
    JSON.stringify(["example.invalid", `Org${interior}project.git`]),
  );
  assert.equal(
    repositoryOrigin("[::1]:Org/project"),
    repositoryOrigin("ssh://[::1]/Org/project"),
  );
  const unicode = repositoryOrigin("git@git.bücher.example:Org/project");
  assert.ok(unicode);
  const escaped = repositoryOrigin(
    "ssh://git@git.b%C3%BCcher.example/Org/project",
  );
  assert.ok(escaped);
  assert.notEqual(escaped, unicode);
  assert.equal(
    repositoryOrigin("https://git.b%C3%BCcher.example/Org/project"),
    escaped,
  );
  assert.equal(
    repositoryOrigin("ssh://git@[::1]:22/Org/project"),
    repositoryOrigin("https://[::1]/Org/project"),
  );
  for (const remote of [
    "https://user:secret@GIT.BÜCHER.EXAMPLE:443/Org/project",
    "ssh://git@git.bücher.example:22/Org/project/",
  ])
    assert.equal(repositoryOrigin(remote), unicode);
  for (const remote of [
    "https://git.xn--bcher-kva.example/Org/project",
    "ssh://git.bücher.example:443/Org/project",
    "https://git.bücher.example/Org/other/../project",
  ])
    assert.notEqual(repositoryOrigin(remote), unicode);
  for (const remote of [
    "local/path",
    "https://example.invalid/",
    "http://example.invalid/Org/project",
    "https://example.invalid/Org/project?private",
    "git@example.invalid:Org/project#head",
    "ssh://example.invalid:65536/Org/project",
    "https://other.invalid\\@example.invalid/Org/project",
    "https://user＠foo@example.invalid/Org/project",
    "ssh://example.invalid:/Org/project",
  ])
    assert.equal(repositoryOrigin(remote), undefined);
});

test(
  "only a verified fix on the sealed revision with all locations reviewed resolves a finding",
  { skip: process.platform !== "linux" },
  async (t) => {
    const occurrenceId = "earlier";
    const {
      cliDb: db,
      command,
      scanId: beforeScanId,
      state,
      targetPath,
      commit,
      git,
      registerDraft,
    } = await createRemediationHistory(t, occurrenceId, "cause");
    t.after(replaceEnvironment({ CODEX_HOME: join(state, "../codex-home") }));
    const { completionCommand } = await importPluginSource(
      "src/workbench/scan-completion.ts",
    );
    const site =
      db.prepare(`INSERT INTO finding_locations (occurrence_id,relative_path,start_line,end_line,sort_order)
      VALUES (?, ?, 1, 1, ?)`);
    site.run(occurrenceId, "fixture.py", 0);
    await writeFile(join(targetPath, "fixture.py"), "fixed\n");
    commit("-qam", "fix");
    const revision = git("rev-parse", "HEAD").trim();
    const closure = {
      occurrenceId,
      status: "closed",
      closeReason: "already_fixed",
    };
    const verify = (fixedRevision: string) =>
      command("set-finding-triage", {
        ...closure,
        fixedRevision,
        note: "Regression passed.",
      });
    async function finish(
      name: string,
      deferred?: string[],
      diff?: "refs" | "working_tree",
      followUp = false,
    ) {
      const { scanDir, scanId, manifest } = await registerDraft(name, diff);
      await writeJson(join(scanDir, "findings.json"), { findings: [] });
      const draft = await readJson(manifest);
      draft.scan.reviewState.explicitExclusions = [];
      if (followUp)
        draft.scan.reviewState.surfaces = [
          reviewSurface("boundary", "Boundary", "needs_follow_up"),
        ];
      if (deferred)
        draft.scan.reviewState.deferred = [
          {
            id: "pending",
            reason: "Review pending",
            paths: deferred,
            ...(followUp && { surfaceIds: ["boundary"] }),
          },
        ];
      await writeJson(manifest, draft);
      await completionCommand(db, state, "complete-scan", { scanId });
      return scanId;
    }
    const afterScanId = await finish("after");
    const path = join(state, "workbench.sqlite3");
    const compare = async (after = afterScanId) =>
      (await compareScans(path, { beforeScanId, afterScanId: after }))
        .findings[0].status;
    await command("set-finding-triage", closure);
    assert.equal(await compare(), "not_observed");
    await verify(git("rev-parse", "HEAD~1").trim());
    assert.equal(await compare(), "not_observed");
    const response = await verify(revision.toUpperCase());
    assert.equal(response.scan.findings[0].triage.fixedRevision, revision);
    assert.equal(await compare(), "resolved");
    await command("set-finding-triage", closure);
    assert.equal(await compare(), "resolved");
    assert.equal(
      db.prepare("SELECT COUNT(*) AS n FROM finding_decisions").get()!.n,
      3,
    );
    assert.equal(
      await compare(await finish("deferred", ["fixture.py"])),
      "not_observed",
    );
    assert.equal(await compare(await finish("unscoped", [])), "not_observed");
    assert.equal(
      await compare(await finish("pending", undefined, undefined, true)),
      "not_observed",
    );
    assert.equal(
      await compare(await finish("unrelated", ["other.py"], undefined, true)),
      "resolved",
    );
    const setKind = db.prepare("UPDATE scans SET launch_kind=? WHERE id=?");
    for (const kind of ["mock", "import"]) {
      setKind.run(kind, afterScanId);
      assert.equal(await compare(), "not_observed", kind);
    }
    setKind.run("scan", afterScanId);
    db.prepare(
      "UPDATE scans SET recipe_json=json_set(recipe_json,'$.leadSources',json_array('sarif')) WHERE id=?",
    ).run(afterScanId);
    assert.equal(await compare(), "not_observed");
    db.prepare(
      "UPDATE scans SET recipe_json=json_remove(recipe_json,'$.leadSources') WHERE id=?",
    ).run(afterScanId);
    const range = await finish("range", undefined, "refs");
    assert.equal(await compare(range), "resolved");
    site.run(occurrenceId, "unreviewed.py", 1);
    assert.equal(await compare(range), "unknown");
    db.exec("DELETE FROM finding_locations WHERE sort_order=1");
    const review = db
      .prepare("SELECT finalized_review_json FROM scans WHERE id=?")
      .get(afterScanId)!;
    const setReview = db.prepare(
      "UPDATE scans SET finalized_review_json=? WHERE id=?",
    );
    setReview.run(null, afterScanId);
    assert.equal(await compare(), "not_observed");
    setReview.run(
      JSON.stringify({ manifestDigest: "other", deferred: [] }),
      afterScanId,
    );
    assert.equal(await compare(), "not_observed");
    setReview.run(review.finalized_review_json, afterScanId);
    site.run(occurrenceId, "outside.py", 1);
    assert.equal(await compare(), "unknown");
    db.exec("DELETE FROM finding_locations WHERE sort_order=1");
    await command("set-finding-triage", { occurrenceId, status: "open" });
    assert.equal(await compare(), "not_observed");
    assert.equal(
      db.prepare("SELECT fixed_revision FROM finding_triage").get()!
        .fixed_revision,
      null,
    );
    assert.equal(
      db
        .prepare(
          "SELECT COUNT(*) AS n FROM finding_decisions WHERE fixed_revision=?",
        )
        .get(revision)!.n,
      1,
    );
    await verify(revision);
    commit("--allow-empty", "-qm", "descendant");
    const descendant = await finish("descendant");
    assert.equal(await compare(descendant), "not_observed");
    await verify(git("rev-parse", "HEAD").trim());
    assert.equal(await compare(descendant), "resolved");
    await writeFile(join(targetPath, "fixture.py"), "local edits\n");
    assert.equal(await compare(await finish("dirty")), "not_observed");
    assert.equal(
      await compare(await finish("working", undefined, "working_tree")),
      "not_observed",
    );
    git("rm", "-f", "fixture.py");
    commit("-qm", "remove affected file");
    await verify(git("rev-parse", "HEAD").trim());
    assert.equal(
      await compare(await finish("deletion", undefined, "refs")),
      "not_observed",
    );
  },
);
