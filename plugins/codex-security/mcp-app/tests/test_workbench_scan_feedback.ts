import assert from "node:assert/strict";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { parseJson } from "../src/helpers/json.ts";
import { bundledWorkbench } from "./support/commands.ts";
import { importSource } from "./import-module.ts";
import {
  createLinkedHistory,
  createRepositoryHistory,
} from "./workbench-repository-fixture.ts";

const { scanFeedback } = (await importSource(
  "src/workbench/scan-feedback.ts",
)) as typeof import("../src/workbench/scan-feedback.ts");
test(
  "feedback follows matched decisions across linked checkouts",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { state, openDatabase, targetPath, linked, git, start } =
      await createLinkedHistory(t);
    const clone = targetPath + "-clone";
    git("clone", "--quiet", targetPath, clone);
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
    const read = () => scanFeedback(join(state, "workbench.sqlite3"), scanId);
    const initial = await read();
    assert.deepEqual(
      parseJson(bundledWorkbench(state, "get-scan-feedback", { scanId })),
      initial,
    );
    // Exact timestamps pick c over b. Finding IDs break the remaining ties.
    const [d, c] = initial.falsePositives;
    assert.deepEqual(
      initial.falsePositives.map((row) => row.findingId),
      ["d", "c"],
    );
    assert.equal(d.reason, "before\0after");
    assert.equal(d.locations[0].endLine, 9007199254740993n);
    assert.equal(c.locations[0].path, wide.slice(0, 682));
    // Only an exact tie lets z's larger occurrence ID reopen a and suppress c.
    add.run("z", "a", current, earlier);
    db.prepare(
      "INSERT INTO finding_triage (occurrence_id,status,updated_at) VALUES ('z','open',?)",
    ).run(earlier);
    assert.deepEqual(await read(), initial);
    db.prepare(
      "UPDATE finding_triage SET updated_at=? WHERE occurrence_id='z'",
    ).run(later);
    assert.deepEqual((await read()).falsePositives, [d]);

    db.exec("CREATE TABLE scan_admissions (scan_id TEXT)");
    db.prepare("INSERT INTO scan_admissions VALUES (?)").run(first);
    assert.throws(
      () =>
        bundledWorkbench(
          state,
          "get-scan-feedback",
          { scanId },
          { stdio: "pipe" },
        ),
      /scan admission history/,
    );
    db.exec("DROP TABLE scan_admissions");

    db.prepare("UPDATE scans SET target_inode=target_inode+1 WHERE id=?").run(
      current,
    );
    assert.deepEqual((await read()).falsePositives, []);
    db.prepare(
      "UPDATE scans SET target_inode=target_inode-1,repository_generation=NULL WHERE id=?",
    ).run(current);
    assert.deepEqual((await read()).falsePositives, []);
  },
);

test(
  "unversioned scans exclude unrelated decisions",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { state, start, targetPath, command, openDatabase, scanRoot } =
      await createRepositoryHistory(t);
    const local = targetPath + "-unversioned";
    const other = local + "-other";
    await mkdir(local);
    await mkdir(other);
    const at = "2099-01-01T00:00:00Z";
    const unrelated = await start(other, at);
    const previous = await start(local, at);
    const scanId = await start(local);
    const db = openDatabase();
    const scan = db
      .prepare("SELECT target_id,repository_generation FROM scans WHERE id=?")
      .get(scanId)!;
    assert.equal(scan.repository_generation, null);
    const read = () => scanFeedback(join(state, "workbench.sqlite3"), scanId);
    db.prepare(
      "INSERT INTO findings (id,fingerprint,rule_id,identity_anchor,created_at,updated_at) VALUES ('same','fp','rule','anchor',?,?)",
    ).run(at, at);
    function dismiss(source: string) {
      db.prepare(
        `INSERT INTO finding_occurrences(id,finding_id,scan_id,title,summary,severity,confidence,remediation,created_at)
        VALUES (?,'same',?,'title','summary','high','high','fix',?)`,
      ).run(source, source, at);
      db.prepare(
        "INSERT INTO finding_locations (occurrence_id,relative_path,start_line,end_line,sort_order) VALUES (?,'fixture.py',1,1,0)",
      ).run(source);
      db.prepare(
        `INSERT INTO finding_triage (occurrence_id,status,close_reason,note,updated_at)
        VALUES (?,'closed','false_positive','reviewed',?)`,
      ).run(source, at);
    }
    dismiss(unrelated);
    const empty = { scanId, targetId: scan.target_id, falsePositives: [] };
    assert.deepEqual(await command("get-scan-feedback", { scanId }), empty);
    assert.deepEqual(await read(), empty);
    dismiss(previous);
    const saved = await command("get-scan-feedback", { scanId });
    assert.equal(saved.falsePositives[0].sourceScanId, previous);
    assert.deepEqual(await read(), saved);

    const { registerCliScan } = await importSource(
      "src/workbench/scan-registration.ts",
    );
    const scanDir = join(scanRoot, "replace");
    await mkdir(scanDir, { recursive: true, mode: 0o700 });
    const marker = join(scanDir, "previous");
    await writeFile(marker, "original");
    const { archivedScanDir, scanId: next } = await registerCliScan(
      join(state, "workbench.sqlite3"),
      {
        scanDir,
        repository: local,
        archiveExisting: true,
        registration: JSON.stringify({
          recipe: {
            repository: local,
            mode: "standard",
            config: {},
            target: { kind: "repository", paths: [] },
          },
        }),
      },
    );
    const feedback = await command("get-scan-feedback", { scanId: next });
    assert.equal(feedback.falsePositives[0].sourceScanId, previous);

    db.prepare("UPDATE finding_triage SET note=' ' WHERE occurrence_id=?").run(
      previous,
    );
    assert.deepEqual(await command("get-scan-feedback", { scanId }), empty);
    assert.deepEqual(await read(), empty);
    assert.equal(
      await readFile(join(archivedScanDir, "previous"), "utf8"),
      "original",
    );
  },
);
