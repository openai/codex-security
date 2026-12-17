import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import {
  applyMigrations,
  migrationsThrough,
} from "../workbench-database-fixture.ts";

export const historicalTime = "2026-01-01T00:00:00.654321Z";

type Seed = readonly [through: number, sql: string];

export function upgrade(seeds: readonly Seed[], query: string) {
  const db = new DatabaseSync(":memory:", {
    enableForeignKeyConstraints: false,
  });
  try {
    for (const [version, seed] of seeds) {
      applyMigrations(db, migrationsThrough(version));
      db.prepare("UPDATE schema_migrations SET applied_at = ?").run(
        historicalTime,
      );
      db.exec(seed);
    }
    applyMigrations(db);
    const rows = db.prepare(query).all();
    applyMigrations(db);
    assert.deepEqual(
      db.prepare(query).all(),
      rows,
      "Repeated migration changed the stored rows",
    );
    return rows;
  } finally {
    db.close();
  }
}

export function upgradeFiles(paths: string[], setup = "") {
  for (const path of paths) {
    const db = new DatabaseSync(path);
    try {
      db.exec(setup);
      const foreignKeys = db.prepare("PRAGMA foreign_keys").get();
      applyMigrations(db);
      assert.deepEqual(db.prepare("PRAGMA foreign_keys").get(), foreignKeys);
      assert.equal(
        db.prepare("PRAGMA ignore_check_constraints").get()
          ?.ignore_check_constraints,
        0,
      );
    } finally {
      db.close();
    }
  }
}
