import assert from "node:assert/strict";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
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
  "indexed findings and repository pages stay scoped across checkouts",
  { skip: process.platform !== "linux" },
  async (t) => {
    const {
      state,
      command,
      inProcess: list,
      openDatabase,
      targetPath,
      linked,
      git,
      start,
    } = await createLinkedHistory(t);
    async function ids(filters: Filters) {
      const { findings } = await list("list-global-findings", filters);
      return findings.map((row: { occurrenceId: string }) => row.occurrenceId);
    }
    async function repositories(filters: Filters = {}) {
      const page = (await list("list-repositories", filters)) as {
        repositories: {
          duplicateName?: boolean;
          latestScan: { scanId: string } | null;
          countsAvailable?: boolean;
        }[];
      };
      return page.repositories;
    }
    assert.deepEqual(await ids({ limit: 100 }), []);
    assert.deepEqual(await repositories({ offset: 1 }), []);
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
    const { findings } = await list("list-global-findings", {});
    assert.deepEqual(
      findings.map((row: { occurrenceId: string }) => row.occurrenceId),
      ["c", "d", "clone", "e"],
    );
    const { targetId } = findings[0];
    assert.partialDeepStrictEqual(findings[0], {
      matchedFindingIds: ["a", "b", "c"],
      status: "open",
      updatedAt: tie,
      locationPath: "Straße.py",
      title: wide.slice(0, 170),
      summary: "test\0" + wide.slice(0, 665),
    });
    // Dropping either filter adds another page.
    const lastOpen = await command("list-global-findings", {
      repository: linked,
      status: "open",
      offset: 1,
      limit: 1,
    });
    assert.deepEqual(lastOpen.findings, [findings[1]]);
    assert.equal(lastOpen.nextOffset, null);
    const firstHigh = await list("list-global-findings", {
      repository: linked,
      status: "open",
      severity: "high",
      limit: 1,
    });
    assert.deepEqual(firstHigh.findings, [findings[0]]);
    assert.equal(firstHigh.nextOffset, 1);
    const next = await list("list-global-findings", {
      targetId,
      offset: 1,
      limit: 1,
    });
    assert.deepEqual(next.findings, [findings[1]]);
    assert.equal(next.nextOffset, 2);
    assert.deepEqual(await ids({ targetId, offset: 1 }), ["d", "e"]);
    assert.deepEqual(await ids({ query: "\u0085STRASSE\u3000" }), ["c"]);
    assert.deepEqual(await ids({ severity: "medium" }), ["clone"]);
    assert.deepEqual(await ids({ query: "%" }), ["c"]);

    const pending = await list("list-repositories", {
      status: "not_scanned",
      limit: 1,
    });
    assert.equal(pending.total, 1);
    assert.equal(pending.repositories[0].targetId, "empty");

    const active = await list("list-repositories", {
      status: "open_findings",
      sort: "updated_desc",
      limit: 2,
    });
    assert.equal(active.repositories[0].latestScan.scanId, last);
    assert.equal(active.nextOffset, 2);
    // Root and clone have the same folder name. Their IDs break the tie.
    const named = await list("list-repositories", {
      status: "scanned",
      sort: "name_asc",
      offset: 1,
      limit: 1,
    });
    assert.equal(
      named.repositories[0].targetId,
      [targetId, findings[2].targetId].sort()[1],
    );
    assert.equal(named.nextOffset, 2);

    const { repositories: filtered } = await command("list-repositories", {
      query: "STRASSE",
      sort: "name_desc",
    });
    assert.equal(filtered.length, 1);
    assert.equal(filtered[0].duplicateName, true);
    assert.equal(filtered[0].latestScan?.scanId, last);

    // Swap composed and decomposed text on both sides of each search.
    const name = "Café " + "설정".normalize("NFD");
    const query = "CAFÉ".normalize("NFD") + " 설정";
    db.prepare(
      "UPDATE finding_locations SET relative_path=? WHERE occurrence_id='c' AND sort_order=0",
    ).run(`src/${name}.py`);
    assert.deepEqual(await ids({ query }), ["c"]);
    db.prepare(
      "UPDATE security_targets SET display_name=? WHERE current_path=?",
    ).run(name, targetPath);
    assert.deepEqual(
      (await repositories({ query })).map((row) => row.latestScan?.scanId),
      [last],
    );
    assert.deepEqual(await ids({ query: "\u1c89" }), []);
    assert.deepEqual(await repositories({ query: "\u1c89" }), []);
    db.prepare("UPDATE scans SET repository_generation=NULL WHERE id=?").run(
      last,
    );
    // A legacy scan belongs to this target. An unrelated generation fails
    // validation even when the target path and checkout inode still match.
    // The cross-checkout comparison to b requires two explicit generations.
    assert.deepEqual(await ids({ targetId }), ["c", "d", "e", "b"]);
    db.prepare(
      "UPDATE scans SET repository_generation='replaced' WHERE id=?",
    ).run(last);
    assert.throws(
      () => pipedWorkbench(state, "list-global-findings", { targetId }),
      /checkout no longer matches/,
    );
    const unavailable = await repositories({
      targetId,
      sort: "updated_desc",
    });
    assert.equal(unavailable[0].countsAvailable, false);
    assert.deepEqual(await ids({ repository: clone }), ["clone"]);
  },
);
