import { DatabaseSync } from "node:sqlite";
import type { TestContext } from "node:test";
import { importSource } from "./import-module.ts";
import type * as Migrations from "../src/workbench/migrations.ts";

export const { applyMigrations, migrations } = (await importSource(
  "src/workbench/migrations.ts",
)) as typeof Migrations;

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
