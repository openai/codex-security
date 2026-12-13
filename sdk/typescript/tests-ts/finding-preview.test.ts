import { execFileSync } from "node:child_process";
import { hash } from "node:crypto";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { expect, test } from "bun:test";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const fixture = fileURLToPath(
  new URL(
    "../../../plugins/codex-security/mcp-app/tests/source-scopes-fixture.ts",
    import.meta.url,
  ),
);
function runFixture(...args: string[]) {
  execFileSync(
    "node",
    [
      "--experimental-strip-types",
      "--test-reporter=spec",
      "--test-reporter-destination=stderr",
      fixture,
      ...args,
    ],
    {
      stdio: "pipe",
    },
  );
}

// Source-scope scenarios exercise many native Git commands on Windows.
test("source-scope capture and finding previews", () => runFixture(), 180_000);

test(
  "source-scope upgrade rolls back conflicting history and preserves version-42 scans",
  async () => {
    await using root = await scopedTemporaryDirectory("source-scope-upgrade-");
    const path = join(root.path, "workbench.sqlite3");
    const timestamp = "2026-08-01T00:00:00Z";
    const migrate = (step: "seed" | "expect-conflict" | "upgrade") =>
      runFixture("migrate", path, timestamp, step);
    migrate("seed");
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
    expect(original.history.at(-1)?.["version"]).toBe(42);
    db.prepare(
      "INSERT INTO schema_migrations VALUES (43, 'unrelated migration', ?)",
    ).run(timestamp);
    const conflicting = snapshot();
    migrate("expect-conflict");
    expect(snapshot()).toEqual(conflicting);
    db.exec("DELETE FROM schema_migrations WHERE version = 43");
    expect(snapshot()).toEqual(original);

    migrate("upgrade");
    const upgraded = snapshot();
    expect(upgraded.history.slice(0, original.history.length)).toEqual(
      original.history,
    );
    const names = new Map(
      upgraded.history.map((row) => [row["version"], row["name"]]),
    );
    expect(names.get(43)).toBe("preserve severity assessments per scan");
    expect(names.get(50)).toBe("persist authorized source excerpt scopes");
    expect(upgraded.scans).toMatchObject([
      {
        ...original.scans[0],
        target_id:
          "target_sha256_" +
          hash("sha256", "local-workspace\0synthetic-target"),
        source_scopes_json: null,
      },
    ]);
    migrate("upgrade");
    expect(snapshot()).toEqual(upgraded);
  },
  process.platform === "win32" ? 180_000 : 30_000,
);
