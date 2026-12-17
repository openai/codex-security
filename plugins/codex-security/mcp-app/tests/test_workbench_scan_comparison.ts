import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { appendFile, writeFile } from "node:fs/promises";
import { basename, join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { readJson } from "./support/json.ts";
import { pluginRoot } from "./workbench-command-fixture.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

const { compareScans, saveScanComparison, listUnmatchedScanPairs } =
  await importSource("src/workbench/scan-comparison.ts");

test(
  "sealed scan comparisons, guarded saves and plans agree with Python across linked checkouts",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { start, targetPath, linked, command, openDatabase, state } =
      await createRepositoryHistory(t);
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
      manifest.scan.review.excludedPaths = ["vendor/?.py"];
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
    const previousFormat = process.env.CODEX_SECURITY_MATCHING_PLAN_FORMAT;
    t.after(() => {
      if (previousFormat === undefined)
        delete process.env.CODEX_SECURITY_MATCHING_PLAN_FORMAT;
      else process.env.CODEX_SECURITY_MATCHING_PLAN_FORMAT = previousFormat;
    });
    const plan = async (
      options: { afterScanId?: string; force?: boolean } = {},
      compact = false,
    ) => {
      const fields = { repository: linked, ...options };
      process.env.CODEX_SECURITY_MATCHING_PLAN_FORMAT = compact
        ? "compact"
        : "";
      assert.deepEqual(
        await listUnmatchedScanPairs(path, { ...fields, compact }, pluginRoot),
        await command("list-unmatched-scan-pairs", fields),
      );
    };
    const compare = async (
      fields: typeof pair & {
        includeMatchingInputs?: "always" | "if-missing";
        requireMatches?: boolean;
      },
    ) => {
      const result = await compareScans(path, fields, pluginRoot);
      assert.deepEqual(result, await command("compare-scans", fields));
      return result;
    };
    const rejectCompare = async (
      fields: typeof pair & { requireMatches?: boolean },
      error: RegExp,
    ) => {
      await assert.rejects(compareScans(path, fields, pluginRoot), error);
      await assert.rejects(command("compare-scans", fields), error);
    };
    await rejectCompare({ ...pair, requireMatches: true }, /No saved matches/);
    await plan();
    await plan({ afterScanId: second }, true);
    const initial = await compare({
      ...pair,
      includeMatchingInputs: "if-missing",
    });
    assert.equal(initial.saveIfMissing, true);
    assert.equal(initial.summary.resolved, 1);
    assert.equal(initial.summary.not_observed, 1);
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
        const { summary } = await compareScans(path, pair, pluginRoot);
        assert.equal(summary.resolved, covered ? 1 : 0);
        assert.equal(summary.not_observed, covered ? 1 : 0);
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
      const { summary } = await compareScans(path, pair, pluginRoot);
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
    const bytes = () =>
      db
        .prepare(
          "SELECT result_json FROM scan_comparisons WHERE before_scan_id=? AND after_scan_id=?",
        )
        .get(first, second)?.result_json;
    const save = (
      request: typeof fields & {
        saveIfMissing?: boolean;
        expectedReverseHash?: string;
      },
    ) => saveScanComparison(path, request, pluginRoot);
    const result = await save({ ...fields, saveIfMissing: true });
    const saved = bytes();
    assert.equal(result.summary.reopened, 1);
    assert.equal(
      db.prepare("SELECT count(*) AS n FROM scan_comparison_matches").get()!.n,
      4,
    );
    assert.deepEqual(result, await command("save-scan-comparison", fields));
    const historical = String(bytes());
    assert.notEqual(historical, saved);
    assert.equal(
      (await compare({ ...reverse, includeMatchingInputs: "always" }))
        .expectedReverseHash,
      hash("sha256", historical),
    );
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
      await assert.rejects(command("save-scan-comparison", invalid), error);
    }
    const extended = fields.matchesJson.replace(
      '"extra":',
      '"score":1.0,"huge":9007199254740993,"weights":[-0.0,0.00001,1e16],"extra":',
    );
    await save({ ...fields, matchesJson: extended });
    assert.equal(bytes(), extended);
    await save(fields);
    assert.equal(bytes(), saved);
    await compare({
      ...pair,
      requireMatches: true,
      includeMatchingInputs: "if-missing",
    });
    await compare({
      beforeScanId: second,
      afterScanId: third,
      includeMatchingInputs: "always",
    });
    await plan({ afterScanId: third });
    await plan({ force: true });
    await assert.rejects(
      save({ ...fields, saveIfMissing: true }),
      /already saved/,
    );
    await rejectCompare({ ...reverse, requireMatches: true }, /wrong order/);
    const { expectedReverseHash } = await compare({
      ...reverse,
      includeMatchingInputs: "always",
    });
    assert.equal(expectedReverseHash, hash("sha256", String(saved)));
    const empty = { matches: [], uncertain: [] };
    const reversed = { ...reverse, matchesJson: JSON.stringify(empty) };
    await assert.rejects(
      save({ ...reversed, expectedReverseHash: "stale" }),
      /comparison changed/,
    );
    assert.equal(bytes(), saved);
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
    await assert.rejects(save(invalid), /distinct scan findings/);
    assert.equal(
      db
        .prepare("SELECT 1 FROM scan_comparisons WHERE after_scan_id=?")
        .get(third),
      undefined,
    );
    await assert.rejects(
      command("save-scan-comparison", invalid),
      /distinct scan findings/,
    );
    await save({
      beforeScanId: second,
      afterScanId: third,
      matchesJson: JSON.stringify(empty),
    });
    const guarded = { ...batch(empty), saveIfMissing: true };
    await assert.rejects(save(guarded), /already saved/);
    assert.equal(
      db
        .prepare(
          "SELECT count(*) AS n FROM scan_comparisons WHERE after_scan_id=?",
        )
        .get(third)!.n,
      1,
    );
    await assert.rejects(
      command("save-scan-comparison", guarded),
      /already saved/,
    );
    assert.deepEqual(
      await save(batch(empty)),
      await command("save-scan-comparison", batch(empty)),
    );
    await plan();
    const dir = db
      .prepare("SELECT scan_dir FROM scans WHERE id=?")
      .get(second)!.scan_dir;
    await appendFile(join(String(dir), "scan-manifest.json"), "\n");
    await rejectCompare(pair, /manifest changed after completion/);
    await assert.rejects(save(fields), /manifest changed after completion/);
    assert.equal(bytes(), undefined);
    db.prepare("UPDATE scans SET seal_manifest_digest=NULL WHERE id=?").run(
      third,
    );
    await rejectCompare({ ...pair, afterScanId: third }, /Only sealed scans/);
    await plan({ force: true });

    // Matching order changed in readers that preserve submicroseconds.
    const [a, b] = [first, second].sort();
    const setStart = db.prepare("UPDATE scans SET started_at=? WHERE id=?");
    setStart.run("2026-06-01T00:00:00.000000002Z", a);
    setStart.run("2026-06-01T00:00:00.000000001Z", b);
    assert.deepEqual(
      await listUnmatchedScanPairs(path, { repository: linked }, pluginRoot),
      { requiresPython: true },
    );
  },
);
