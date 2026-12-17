import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { basename, join } from "node:path";
import { test } from "node:test";
import { helpersPath as helper } from "./support/commands.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

const findings = "list-global-findings";
const repositories = "list-repositories";
type Filters = Record<string, string | number>;

test(
  "indexed findings and repository pages stay scoped across checkouts",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { state, command, openDatabase, targetPath, linked, git, start } =
      await createRepositoryHistory(t);
    function native(name: string, payload: Filters = {}) {
      return JSON.parse(
        execFileSync(process.execPath, [helper, name], {
          input: JSON.stringify({ stateDirectory: state, payload }),
          encoding: "utf8",
          stdio: "pipe",
        }),
      );
    }
    async function compare(name: string, filters: Filters = {}) {
      const page = native(name, filters);
      assert.deepEqual(
        page,
        await command(name, filters),
        name + JSON.stringify(filters),
      );
      return page;
    }
    await compare(findings, { limit: 100 });
    await compare(repositories, { offset: 1 });
    assert.equal(existsSync(state), false);

    const clone = join(targetPath + "-other", basename(targetPath));
    git("clone", "--quiet", targetPath, clone);
    const first = await start(targetPath, "2099-03-01T00:00:00Z");
    const second = await start(linked, "2099-02-01T00:00:00Z");
    const last = await start(targetPath, "2099-01-01T00:00:00Z");
    const other = await start(clone, "2099-02-01T01:00:00+01:00");
    const db = openDatabase();
    // Start, completion timestamp and progress all disagree with completion sequence.
    db.prepare(
      "UPDATE scans SET started_at='2099-02-01T00:00:00Z' WHERE id=?",
    ).run(first);
    db.prepare(
      "UPDATE scan_progress SET updated_at='2099-06-01T00:00:00Z' WHERE scan_id=?",
    ).run(first);
    db.prepare(
      `INSERT INTO security_targets (id,current_path,git_checkout_root,display_name,created_at,updated_at)
      VALUES ('empty',?,?,'empty','then','then')`,
    ).run(targetPath + "-missing", targetPath + "-missing");
    db.prepare(
      "UPDATE security_targets SET display_name='Straße' WHERE current_path=?",
    ).run(targetPath);
    const early = "2099-04-01T00:00:00.1234567892Z";
    const tie = "2099-04-01T01:00:00.1234567891+01:00";
    const late = "2099-04-02T00:00:00Z";
    const add = db.prepare(`INSERT INTO finding_occurrences
      (id,finding_id,scan_id,title,summary,severity,confidence,remediation,created_at)
      VALUES (?,?,?,'title','summary',?,'high','fix',?)`);
    for (const id of ["a", "b", "c", "d", "e"]) {
      db.prepare(
        `INSERT INTO findings (id,fingerprint,rule_id,identity_anchor,created_at,updated_at)
        VALUES (?,?,'rule','anchor',?,?)`,
      ).run(id, id, early, late);
    }
    add.run("a", "a", first, "critical", early);
    add.run("b", "b", second, "low", tie);
    add.run("c", "c", last, "high", late);
    add.run("d", "d", second, "high", late);
    add.run("e", "e", last, "critical", early);
    add.run("clone", "a", other, "medium", late);
    const close =
      db.prepare(`INSERT INTO finding_triage (occurrence_id,status,close_reason,updated_at)
      VALUES (?,'closed',?,?)`);
    close.run("a", "wont_fix", early);
    close.run("b", "already_fixed", tie);
    close.run("e", "false_positive", late);
    for (const [before, after, a, b] of [
      [first, second, "a", "b"],
      [second, last, "b", "c"],
      [other, last, "clone", "e"],
    ]) {
      db.prepare("INSERT INTO scan_comparisons VALUES (?,?,'{}',?,?)").run(
        before,
        after,
        early,
        late,
      );
      db.prepare(
        "INSERT INTO scan_comparison_matches VALUES (?,?,?,?,'matched')",
      ).run(before, after, a, b);
    }
    const wide = "界".repeat(700);
    db.prepare(
      "UPDATE finding_occurrences SET title=?,summary=? WHERE id='c'",
    ).run(wide + "%", "test\0" + wide);
    db.exec(`INSERT INTO finding_locations (occurrence_id,relative_path,start_line,end_line,role,sort_order)
      VALUES ('c','sink.py',1,1,NULL,0), ('c','Straße.py',2,3,'root_control',1)`);

    // The microsecond tie selects b's decision. Rediscovery as c reopens
    // the entire component, but the unrelated clone remains separate.
    const page = await compare(findings);
    assert.deepEqual(
      page.findings.map((row: { occurrenceId: string }) => row.occurrenceId),
      ["c", "d", "clone", "e"],
    );
    const targetId = page.findings[0].targetId;
    await compare(findings, {
      repository: linked,
      status: "open",
      severity: "high",
      limit: 1,
    });
    await compare(findings, { targetId, offset: 1, limit: 1 });
    await compare(findings, { query: "\u0085STRASSE\u3000" });
    await compare(findings, { query: "%" });

    await compare(repositories);
    await compare(repositories, { status: "not_scanned" });
    await compare(repositories, {
      status: "open_findings",
      sort: "updated_desc",
      limit: 2,
    });
    await compare(repositories, {
      status: "scanned",
      sort: "name_asc",
      offset: 1,
      limit: 1,
    });
    const filtered = await compare(repositories, {
      query: "STRASSE",
      sort: "name_desc",
    });
    assert.equal(filtered.repositories[0].duplicateName, true);
    assert.equal(filtered.repositories[0].latestScan.scanId, last);

    assert.deepEqual(
      (await compare(findings, { query: "\u1c89" })).findings,
      [],
    );
    assert.deepEqual(
      (await compare(repositories, { query: "\u1c89" })).repositories,
      [],
    );
    db.prepare("UPDATE scans SET repository_generation=NULL WHERE id=?").run(
      last,
    );
    // A legacy scan belongs to this target. An unrelated generation fails
    // validation even when the target path and checkout inode still match.
    await compare(findings, { targetId });
    db.prepare(
      "UPDATE scans SET repository_generation='replaced' WHERE id=?",
    ).run(last);
    assert.throws(
      () => native(findings, { targetId }),
      /checkout no longer matches/,
    );
    const unavailable = await compare(repositories, {
      targetId,
      sort: "updated_desc",
    });
    assert.equal(unavailable.repositories[0].countsAvailable, false);
    await compare(findings, { repository: clone });
  },
);
