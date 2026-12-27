import assert from "node:assert/strict";
import {
  existsSync,
  mkdirSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, join } from "node:path";
import { test } from "node:test";
import { pipedWorkbench } from "./support/commands.ts";
import {
  createLinkedHistory,
  createRemediationHistory,
} from "./workbench-repository-fixture.ts";

type Filters = Record<string, string | number>;

for (const other of [false, true])
  test(
    `findings stay available when a file blocks a scan path in ${other ? "another" : "the same"} checkout`,
    { skip: process.platform !== "linux" },
    async (t) => {
      const { state, targetPath, git, start, scanId } =
        await createRemediationHistory(t, "finding", "cause");
      const root = other ? targetPath + "-other" : targetPath;
      if (other) git("clone", "--quiet", targetPath, root);
      const component = join(root, "component");
      const scanned = other ? join(component, "nested") : component;
      mkdirSync(scanned, { recursive: true });
      writeFileSync(join(scanned, "file.ts"), "export {};");
      await start(scanned, "2026-01-02T00:00:00Z");
      rmSync(component, { recursive: true });
      writeFileSync(component, "replacement");

      const env = { ...process.env, CODEX_SECURITY_GIT: undefined };
      const findings = (repository: string) =>
        pipedWorkbench(state, "list-global-findings", { repository }, env)
          .findings;
      assert.equal(findings(targetPath)[0].scanId, scanId);
      const { repositories } = pipedWorkbench(
        state,
        "list-repositories",
        { status: "open_findings" },
        env,
      );
      assert.equal(repositories.length, 1);
      assert.equal(repositories[0].targetPath, targetPath);
      assert.equal(repositories[0].openFindingsCount, 1);
      assert.throws(() => findings(scanned), /checkout no longer matches/);
    },
  );

test(
  "findings stay available when the parent of a deleted checkout becomes a link",
  { skip: process.platform === "win32" },
  async (t) => {
    const { state, targetPath, git, start, scanId } =
      await createRemediationHistory(t, "finding", "cause");
    const parent = targetPath + "-projects";
    const deleted = join(parent, "deleted");
    git("clone", "--quiet", targetPath, deleted);
    await start(deleted, "2026-01-02T00:00:00Z");
    rmSync(deleted, { recursive: true });
    renameSync(parent, parent + "-moved");
    symlinkSync(parent + "-moved", parent);

    const { findings } = pipedWorkbench(
      state,
      "list-global-findings",
      { repository: targetPath },
      { ...process.env, CODEX_SECURITY_GIT: undefined },
    );
    assert.equal(findings[0].scanId, scanId);
  },
);

test(
  "indexed findings and repository pages stay scoped across checkouts",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { state, compareRead, openDatabase, targetPath, linked, git, start } =
      await createLinkedHistory(t);
    async function compareFindings(filters: Filters = {}) {
      const page = (await compareRead("list-global-findings", filters)) as {
        findings: { occurrenceId: string; targetId: string }[];
      };
      return page.findings;
    }
    async function compareRepositories(filters: Filters = {}) {
      const page = (await compareRead("list-repositories", filters)) as {
        repositories: {
          duplicateName?: boolean;
          latestScan: { scanId: string } | null;
          countsAvailable?: boolean;
        }[];
      };
      return page.repositories;
    }
    await compareFindings({ limit: 100 });
    await compareRepositories({ offset: 1 });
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
    const tie = "2099-04-01T01:00:00.1234567892+01:00";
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

    // The exact tie selects b's decision. Rediscovery as c reopens
    // the entire component, but the unrelated clone remains separate.
    const page = await compareFindings();
    assert.deepEqual(
      page.map((row) => row.occurrenceId),
      ["c", "d", "clone", "e"],
    );
    const targetId = page[0].targetId;
    await compareFindings({
      repository: linked,
      status: "open",
      severity: "high",
      limit: 1,
    });
    await compareFindings({ targetId, offset: 1, limit: 1 });
    await compareFindings({ query: "\u0085STRASSE\u3000" });
    await compareFindings({ query: "%" });

    await compareRepositories();
    await compareRepositories({ status: "not_scanned" });
    await compareRepositories({
      status: "open_findings",
      sort: "updated_desc",
      limit: 2,
    });
    await compareRepositories({
      status: "scanned",
      sort: "name_asc",
      offset: 1,
      limit: 1,
    });
    const filtered = await compareRepositories({
      query: "STRASSE",
      sort: "name_desc",
    });
    assert.equal(filtered[0].duplicateName, true);
    assert.equal(filtered[0].latestScan?.scanId, last);

    // Swap composed and decomposed text on both sides of each search.
    const name = "Café " + "설정".normalize("NFD");
    const query = "CAFÉ".normalize("NFD") + " 설정";
    db.prepare(
      "UPDATE finding_locations SET relative_path=? WHERE occurrence_id='c' AND sort_order=0",
    ).run(`src/${name}.py`);
    assert.deepEqual(
      (await compareFindings({ query })).map((row) => row.occurrenceId),
      ["c"],
    );
    db.prepare(
      "UPDATE security_targets SET display_name=? WHERE current_path=?",
    ).run(name, targetPath);
    assert.deepEqual(
      (await compareRepositories({ query })).map(
        (row) => row.latestScan?.scanId,
      ),
      [last],
    );
    assert.deepEqual(await compareFindings({ query: "\u1c89" }), []);
    assert.deepEqual(await compareRepositories({ query: "\u1c89" }), []);
    db.prepare("UPDATE scans SET repository_generation=NULL WHERE id=?").run(
      last,
    );
    // A legacy scan belongs to this target. An unrelated generation fails
    // validation even when the target path and checkout inode still match.
    await compareFindings({ targetId });
    db.prepare(
      "UPDATE scans SET repository_generation='replaced' WHERE id=?",
    ).run(last);
    assert.throws(
      () => pipedWorkbench(state, "list-global-findings", { targetId }),
      /checkout no longer matches/,
    );
    const unavailable = await compareRepositories({
      targetId,
      sort: "updated_desc",
    });
    assert.equal(unavailable[0].countsAvailable, false);
    await compareFindings({ repository: clone });
  },
);
