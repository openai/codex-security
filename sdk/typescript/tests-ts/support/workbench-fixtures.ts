import migrations from "../../../../plugins/codex-security/shared/workbench-migrations.json" with { type: "json" };
import { DatabaseSync } from "node:sqlite";
import { mkdir } from "node:fs/promises";
import {
  workbenchCommand,
  scanRegistrationArguments,
} from "./workbench-command.js";
import { join } from "node:path";
import type { JsonObject } from "../../src/config.js";
import { readJson, writeJson } from "./json.js";
import { copyCompletedScanFixture } from "../plugin-root.js";

export function workbenchMigrations(from: number, to: number) {
  return migrations.filter(({ version }) => from <= version && version <= to);
}

export async function createLegacyWorkbench(
  state: string,
  throughVersion: number,
  copyScansFrom?: string,
) {
  const module =
    "../../../../plugins/codex-security/mcp-app/src/workbench/migrations.ts";
  const { applyMigrations } = await import(module);
  await mkdir(state, { mode: 0o700 });
  using db = new DatabaseSync(":memory:");
  applyMigrations(db, workbenchMigrations(1, throughVersion));
  db.exec("UPDATE schema_migrations SET applied_at = '2026-01-01T00:00:00Z'");
  if (copyScansFrom !== undefined) {
    db.exec("BEGIN; PRAGMA defer_foreign_keys = ON");
    db.prepare("ATTACH DATABASE ? AS source").run(copyScansFrom);
    const columns = db.prepare(
      "SELECT group_concat(name) AS names FROM pragma_table_info(?, 'main')",
    );
    const tables = ["security_targets", "workspaces", "scans", "scan_progress"];
    for (const table of tables) {
      const names = columns.get(table)!["names"];
      if (names)
        db.exec(
          `INSERT INTO main.${table} (${names}) SELECT ${names} FROM source.${table}`,
        );
    }
    db.exec("COMMIT");
  }
  db.prepare("VACUUM main INTO ?").run(join(state, "workbench.sqlite3"));
}

/** Run fixture setup through the same parser and transitions as SDK clients. */
export async function runWorkbenchFixtureCommands(
  environment: NodeJS.ProcessEnv,
  commands: readonly (readonly string[])[],
): Promise<JsonObject[]> {
  const run = workbenchCommand(() => environment);
  const results: JsonObject[] = [];
  for (const command of commands)
    results.push((await run(command)) as JsonObject);
  return results;
}

/** Give the example draft the identity of a real workbench registration. */
export async function copyRegisteredDraft(
  scanDir: string,
  scanId: string,
  target: JsonObject = { kind: "directory_snapshot" },
  completedAt?: string,
) {
  await copyCompletedScanFixture(scanDir);
  const manifestPath = join(scanDir, "scan-manifest.json");
  const manifest = await readJson<{ scan: JsonObject }>(manifestPath);
  manifest.scan["id"] = scanId;
  manifest.scan["target"] = target;
  delete manifest.scan["artifacts"];
  if (completedAt !== undefined) manifest.scan["completedAt"] = completedAt;
  await writeJson(manifestPath, manifest);
  const findingsPath = join(scanDir, "findings.json");
  const findings = await readJson<{ scanId: string; findings: JsonObject[] }>(
    findingsPath,
  );
  findings.scanId = scanId;
  findings.findings[0]!["identity"] = { anchor: scanId };
  findings.findings[0]!["locations"] = [
    { path: "src/extract.py", startLine: 1, endLine: 1, role: "root_control" },
  ];
  await writeJson(findingsPath, findings);
  const coveragePath = join(scanDir, "coverage.json");
  await writeJson(coveragePath, {
    ...(await readJson<JsonObject>(coveragePath)),
    scanId,
  });
}

export async function registerFixtureScans(
  environment: NodeJS.ProcessEnv,
  scans: { target: string; scanDir: string }[],
) {
  for (const { scanDir } of scans) await mkdir(scanDir, { mode: 0o700 });
  const registrations = await runWorkbenchFixtureCommands(
    environment,
    scans.map(({ target, scanDir }) =>
      scanRegistrationArguments(target, scanDir),
    ),
  );
  return scans.map((scan, index) => ({
    ...scan,
    registered: registrations[index]!,
    scanId: registrations[index]!["scanId"] as string,
  }));
}

export function completeFixtureScans(
  environment: NodeJS.ProcessEnv,
  scans: { scanId: string }[],
) {
  return runWorkbenchFixtureCommands(
    environment,
    scans.map(({ scanId }) => ["complete-scan", "--scan-id", scanId]),
  );
}
