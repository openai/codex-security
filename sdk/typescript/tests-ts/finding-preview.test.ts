import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { expect, test } from "bun:test";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { useTestPython } from "./support/python.js";
import { execNodePython } from "./support/python-probe.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const python = useTestPython();
const scripts = join(PLUGIN_ROOT, "scripts");
const fixture = fileURLToPath(
  new URL("./fixtures/source_scopes.py", import.meta.url),
);
// Source-scope scenarios exercise many native Git commands on Windows.
const timeout = process.platform === "win32" ? 180_000 : 30_000;
const scenarios = {
  boundaries: "reads only the immutable source objects selected for the scan",
  aliases:
    "keeps captured filesystem aliases usable after their source paths disappear",
  descendant_aliases:
    "requires distinct filesystem witnesses for colliding descendants",
  replacements: "reads saved objects after replacement refs change",
  replacement_filters:
    "avoids working-tree filters when registering a committed-ref scan",
  replacement_snapshot:
    "omits source authority when replacement refs changed the scanned tree",
  working_tree_excerpt:
    "omits stale committed excerpts for working-tree diff scans",
  indexed_scopes: "indexes Git names once for large explicit scope lists",
  display_locations:
    "selects source excerpts from the displayed finding locations",
  selected_redirects: "rejects source scope through a selected directory link",
  unsafe_locations: "rejects unsafe finding locations before invoking Git",
  alias_evidence:
    "rejects links and reparse points as filesystem alias evidence",
  worktrees:
    "keeps subdirectory and linked-worktree targets bound to their selected tree",
};
const writers = ["workspace", "prompt", "headless", "deep", "cli"].map(
  (writer) =>
    [
      `writer_${writer}`,
      `records source authority through the ${writer} scan-start path`,
    ] as const,
);

function runFixture(...args: string[]) {
  return execNodePython(python()!, [fixture, scripts, ...args], process.env);
}

for (const [scenario, name] of [...Object.entries(scenarios), ...writers]) {
  test(
    name,
    () => {
      runFixture(scenario);
    },
    timeout,
  );
}

test(
  "source-scope upgrade rolls back conflicting history and preserves version-42 scans",
  async () => {
    await using root = await scopedTemporaryDirectory("source-scope-upgrade-");
    const path = join(root.path, "workbench.sqlite3");
    const timestamp = "2026-08-01T00:00:00Z";
    const upgrade = (...limit: string[]) =>
      JSON.parse(runFixture("migrate", path, timestamp, ...limit));
    expect(upgrade("42")).toBeNull();
    using db = new DatabaseSync(path, { enableForeignKeyConstraints: false });
    db.prepare(
      `INSERT INTO scans (id, workspace_id, target_path, target_revision, scope, mode, scan_dir,
                       status, phase, started_at, created_at, updated_at)
     VALUES ('synthetic-scan', 'synthetic-workspace', 'synthetic-target', 'synthetic-revision',
             '.', 'standard', 'synthetic-output', 'complete', 'reporting', ?1, ?1, ?1)`,
    ).run(timestamp);
    const snapshot = () => ({
      history: db
        .prepare("SELECT * FROM schema_migrations ORDER BY version")
        .all(),
      scans: db.prepare("SELECT * FROM scans").all(),
      schema: db
        .prepare("SELECT name, sql FROM sqlite_schema ORDER BY name")
        .all(),
    });

    const original = snapshot();
    db.prepare(
      "INSERT INTO schema_migrations VALUES (43, 'unrelated migration', ?)",
    ).run(timestamp);
    const conflicting = snapshot();
    expect(upgrade()).toEqual({
      systemExit: expect.stringContaining(
        "unsupported source-scope migration history",
      ),
    });
    expect(snapshot()).toEqual(conflicting);
    db.exec("DELETE FROM schema_migrations WHERE version = 43");
    expect(snapshot()).toEqual(original);

    expect(upgrade()).toBeNull();
    const upgraded = snapshot();
    expect(
      upgraded.history.filter((row) => Number(row["version"]) < 43),
    ).toEqual(original.history);
    const names = new Map(
      upgraded.history.map((row) => [row["version"], row["name"]]),
    );
    expect(names.get(43)).toBe("preserve severity assessments per scan");
    expect(names.get(50)).toBe("persist authorized source excerpt scopes");
    expect(upgraded.scans).toMatchObject([
      { ...original.scans[0], source_scopes_json: null },
    ]);
    expect(upgrade()).toBeNull();
    expect(snapshot()).toEqual(upgraded);
  },
  timeout,
);
