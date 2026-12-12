import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parseJson } from "../src/helpers/json.ts";
import { bundledMcpUrl } from "./import-module.ts";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";

const helper = fileURLToPath(bundledMcpUrl("helpers"));
const git = "/usr/bin/git";

test(
  "feedback agrees with Python across linked checkouts and matched decisions",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { state, request, command, runWorkbench, openDatabase, targetPath } =
      await createWorkbenchFixture(t);
    const linked = targetPath + "-linked";
    const previous = process.env.CODEX_SECURITY_GIT;
    process.env.CODEX_SECURITY_GIT = git;
    t.after(() => {
      if (previous === undefined) delete process.env.CODEX_SECURITY_GIT;
      else process.env.CODEX_SECURITY_GIT = previous;
    });
    for (const args of [
      ["init", "-q"],
      ["add", "fixture.py"],
      [
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "--no-gpg-sign",
        "-qm",
        "fixture",
      ],
      ["worktree", "add", "--quiet", "--detach", linked],
    ])
      execFileSync(git, args, { cwd: targetPath });

    async function start(path: string, completion?: string): Promise<string> {
      const { deepScan } = await command("begin-deep-scan", {
        ...request,
        targetPath: path,
      });
      if (completion)
        openDatabase()
          .prepare(
            "UPDATE scans SET status='complete', completed_at=? WHERE id=?",
          )
          .run(completion, deepScan.scanId);
      return deepScan.scanId;
    }
    const clone = targetPath + "-clone";
    execFileSync(git, ["clone", "--quiet", targetPath, clone]);
    const unrelated = await start(clone, "2099-01-04T00:00:00Z");
    const first = await start(targetPath, "2099-01-01T00:00:00Z");
    const second = await start(linked, "2099-01-02T00:00:00Z");
    const current = await start(targetPath);
    const db = openDatabase();
    const earlier = "2099-01-03T00:00:00.1234567891Z";
    const later = "2099-01-03T01:00:00.1234567892+01:00";
    const add = db.prepare(`INSERT INTO finding_occurrences
      (id,finding_id,scan_id,title,summary,severity,confidence,remediation,created_at)
      VALUES (?,?,?,'title','summary','high','high','fix',?)`);
    for (const id of ["a", "b", "c", "d", "rediscovered", "blank"]) {
      db.prepare(
        `INSERT INTO findings (id,fingerprint,rule_id,identity_anchor,created_at,updated_at)
          VALUES (?,?,'rule','anchor',?,?)`,
      ).run(id, id, earlier, later);
      add.run(id, id, id === "b" ? second : first, earlier);
      db.prepare(
        `INSERT INTO finding_triage (occurrence_id,status,close_reason,note,updated_at)
          VALUES (?,'closed','false_positive',?,?)`,
      ).run(
        id,
        id === "blank" ? " " : "before\0after",
        id === "b" ? earlier : later,
      );
    }
    // An unrelated checkout must not override a decision on the same ID.
    add.run("other", "d", unrelated, later);
    db.prepare(
      "INSERT INTO finding_triage (occurrence_id,status,updated_at) VALUES ('other','open',?)",
    ).run(later);
    add.run("new", "rediscovered", second, earlier);
    db.exec(`UPDATE finding_triage SET updated_at='2099-01-01T12:00:00Z' WHERE occurrence_id='rediscovered';
      INSERT INTO finding_locations (occurrence_id,relative_path,start_line,end_line,sort_order)
        SELECT id,'fixture.py',1,1,0 FROM finding_occurrences;
      UPDATE finding_locations SET end_line=9007199254740993 WHERE occurrence_id='d';
      UPDATE findings SET identity_instance='instance' WHERE id='c'`);
    const wide = "界".repeat(700);
    db.prepare(
      "UPDATE finding_occurrences SET title=?,summary=? WHERE id='c'",
    ).run(wide, wide);
    db.prepare(
      `INSERT INTO finding_locations (occurrence_id,relative_path,start_line,end_line,role,sort_order)
      VALUES ('c',?,2,3,'root_control',1)`,
    ).run(wide);
    db.prepare("INSERT INTO scan_comparisons VALUES (?,?,'{}',?,?)").run(
      first,
      second,
      earlier,
      later,
    );
    db.exec(`INSERT INTO scan_comparison_matches
      SELECT before_scan_id,after_scan_id,id,'b','confirmed'
      FROM scan_comparisons, finding_occurrences WHERE id IN ('a','c')`);

    const scanId = current.slice(0, 12).toUpperCase();
    function feedback() {
      return parseJson(
        execFileSync(process.execPath, [helper, "get-scan-feedback"], {
          input: JSON.stringify({ stateDirectory: state, payload: { scanId } }),
          encoding: "utf8",
        }),
      );
    }
    async function compare(ids: string[]) {
      const result = feedback() as { falsePositives: { findingId: string }[] };
      const python = await runWorkbench(
        ["get-scan-feedback", "--scan-id", scanId],
        undefined,
        "text",
      );
      assert.deepEqual(result, parseJson(python));
      assert.deepEqual(
        result.falsePositives.map((row) => row.findingId),
        ids,
      );
    }

    // Exact timestamps pick c over b. Finding IDs break the remaining ties.
    await compare(["d", "c"]);
    // Component decisions tie at microsecond precision. The running scan's
    // larger occurrence ID reopens a, which also suppresses c through b.
    add.run("z", "a", current, earlier);
    db.prepare(
      "INSERT INTO finding_triage (occurrence_id,status,updated_at) VALUES ('z','open',?)",
    ).run(earlier);
    await compare(["d"]);

    db.exec("CREATE TABLE scan_admissions (scan_id TEXT)");
    assert.deepEqual(feedback(), { requiresPython: true });
    db.exec("DROP TABLE scan_admissions");

    db.prepare("UPDATE scans SET target_inode=target_inode+1 WHERE id=?").run(
      current,
    );
    assert.deepEqual(feedback(), { requiresPython: true });
    db.prepare(
      "UPDATE scans SET target_inode=target_inode-1,repository_generation=NULL WHERE id=?",
    ).run(current);
    assert.deepEqual(feedback(), { requiresPython: true });
  },
);
