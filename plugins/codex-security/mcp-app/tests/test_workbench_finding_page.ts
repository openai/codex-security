import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { rename, symlink } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import {
  createDeepScan,
  writePrivateFile,
} from "./workbench-command-fixture.ts";

test(
  "per-scan finding pages agree across filtering, paging and review state",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { command, compareRead, scanId, scanDir, db, targetPath } =
      await createDeepScan(t);
    const reportPath = "findings/demo/demo.md";
    const patch =
      "diff --git a/fixture.py b/fixture.py\n--- a/fixture.py\n+++ b/fixture.py\n-old\n+new\n";
    await writePrivateFile(join(scanDir, reportPath), "Synthetic finding");
    await writePrivateFile(join(scanDir, "changes.patch"), patch);
    const time = "2099-01-01T00:00:00Z";
    db.prepare(
      "UPDATE scans SET status='complete',completed_at=? WHERE id=?",
    ).run(time, scanId);
    for (const [id, severity] of [
      ["a", "low"],
      ["c", "high"],
      ["b", "high"],
    ]) {
      db.prepare(
        `INSERT INTO findings (id,fingerprint,rule_id,identity_anchor,created_at,updated_at)
      VALUES (?,?,'rule','anchor',?,?)`,
      ).run(id, id, time, time);
      const details =
        id === "b"
          ? JSON.stringify({
              writeup: { reportPath },
              rootCause: { summary: "Root cause" },
            })
          : '{"codeEvidence":[{"id":"source","code":"call()","startLine":9007199254740993}]}';
      db.prepare(
        `INSERT INTO finding_occurrences
      (id,finding_id,scan_id,title,summary,severity,confidence,remediation,details_json,created_at)
      VALUES (?,?,?,?,'summary',?,'medium','fix',?,?)`,
      ).run(
        id,
        id,
        scanId,
        id === "a" ? "Before\0Straße" : "other",
        severity,
        details,
        time,
      );
    }
    db.exec(`INSERT INTO finding_locations (occurrence_id,relative_path,start_line,end_line,role,sort_order)
      VALUES ('a','fixture.py',1,1,'sink',0),('b','docs/Straße.md',2,3,'sink',0),
             ('b','fixture.py',1,1,'root_control',1);`);
    db.prepare(
      `INSERT INTO finding_triage (occurrence_id,status,close_reason,note,updated_at)
      VALUES ('b','closed','false_positive',?,?)`,
    ).run("Before\0After", time);
    db.prepare(
      `INSERT INTO finding_remediation_attempts
      (request_id,occurrence_id,state,version,base_revision,patch_path,patch_digest,created_at,updated_at)
      VALUES ('attempt','b','generated',1,'unversioned','changes.patch',?,?,?)`,
    ).run("sha256:" + hash("sha256", patch), time, time);

    type Filters = Record<string, string | number>;
    async function compare(filters: Filters, ids: string[]) {
      const fields = { scanId: scanId.slice(0, 12).toUpperCase(), ...filters };
      const result = (await compareRead("list-findings", fields)) as {
        findingsPage: { findings: { occurrenceId: string }[] };
      };
      assert.deepEqual(
        result.findingsPage.findings.map((row) => row.occurrenceId),
        ids,
      );
    }
    await compare({}, ["b", "c", "a"]);
    await compare({ query: " STRASSE ", sort: "severity_asc", limit: 1 }, [
      "a",
    ]);
    await compare(
      { query: "strasse", sort: "severity_asc", limit: 1, offset: 1 },
      ["b"],
    );
    await compare({ severity: "high", status: "open" }, ["c"]);
    await compare({ occurrenceHash: hash("sha256", "b"), status: "closed" }, [
      "b",
    ]);
    await compare({ offset: 10 }, []);
    db.exec("CREATE TABLE scan_admissions(scan_id TEXT)");
    const index = () => command("list-global-findings", {});
    assert.equal((await index()).findings.length, 3);
    db.prepare("INSERT INTO scan_admissions VALUES (?)").run(scanId);
    await assert.rejects(index(), /scan admission history.*scans show/);
    // The recovery command still reads each occurrence and its own decision.
    await compare({}, ["b", "c", "a"]);
    db.exec(
      "DROP TABLE scan_admissions; UPDATE finding_occurrences SET details_json='{}' WHERE id='a'",
    );
    // Missing details on an unrelated row cannot block a filtered page.
    await compare({ severity: "high" }, ["b", "c"]);
    await compare({ severity: "low" }, ["a"]);

    await t.test("moved output hides only file previews", async (t) => {
      await rename(scanDir, scanDir + "-moved");
      t.after(() => rename(scanDir + "-moved", scanDir));
      const { findingsPage } = await command("list-findings", {
        scanId,
        status: "closed",
      });
      const [finding] = findingsPage.findings;
      assert.equal(finding.occurrenceId, "b");
      assert.deepEqual(finding.artifactPaths, []);
      assert.equal(finding.remediationState.state, "generated");
      assert.equal(finding.remediationState.patch, null);
      assert.equal(finding.remediationState.patchStats, null);
    });

    await t.test(
      "a noncanonical legacy path hides only live source",
      async (t) => {
        const setPath = db.prepare("UPDATE scans SET target_path=? WHERE id=?");
        setPath.run(targetPath + "/./", scanId);
        t.after(() => {
          setPath.run(targetPath, scanId);
        });
        await compare({ status: "closed" }, ["b"]);
        const { scan } = await command("get-scan", { scanId });
        assert.equal(scan.remediationAvailable, false);
        const [finding] = scan.findings;
        assert.equal(finding.occurrenceId, "b");
        assert.equal(finding.locations[0].absolutePath, undefined);
        assert.equal(finding.sourceExcerpt, undefined);
        await command("set-finding-triage", {
          occurrenceId: "b",
          status: "closed",
          closeReason: "already_fixed",
        });
      },
    );

    await t.test(
      "an inaccessible checkout keeps findings readable",
      async () => {
        await rename(targetPath, targetPath + "-moved");
        await symlink(targetPath, targetPath);
        const { scan } = await command("get-scan", { scanId });
        assert.equal(scan.remediationAvailable, false);
        const [finding] = scan.findings;
        assert.equal(finding.occurrenceId, "b");
        assert.equal(finding.locations[0].absolutePath, undefined);
        assert.equal(finding.sourceExcerpt, undefined);
        await command("set-finding-triage", {
          occurrenceId: "b",
          status: "open",
        });
        await compare({ status: "open" }, ["b", "c", "a"]);
      },
    );
  },
);
