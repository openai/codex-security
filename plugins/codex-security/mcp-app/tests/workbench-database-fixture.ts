import { DatabaseSync } from "node:sqlite";
import type { TestContext } from "node:test";
import { applyMigrations, migrations } from "../src/workbench/migrations.ts";

export { applyMigrations, migrations };

export function migrationsThrough(version: number) {
  return migrations.filter((item) => item.version <= version);
}

export function openRaw(t: TestContext, path = ":memory:") {
  const database = new DatabaseSync(path);
  t.after(() => database.close());
  return database;
}

export function open(t: TestContext, path = ":memory:", selected = migrations) {
  const database = openRaw(t, path);
  applyMigrations(database, selected);
  return database;
}
