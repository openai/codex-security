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

// Exercise the SQLite dispatcher against private fixture state without a helper process.
export async function workbenchInProcess(
  { environment }: { environment: NodeJS.ProcessEnv },
  args: readonly string[],
  input?: string,
): Promise<JsonObject> {
  const stateDirectory = environment["CODEX_SECURITY_STATE_DIR"];
  if (!stateDirectory) throw new Error("Missing Workbench fixture directory");
  const module =
    "../../../../plugins/codex-security/mcp-app/src/workbench/cli.ts";
  const { workbenchCli } = await import(module);
  return workbenchCli({ stateDirectory, args, input });
}

export async function workbenchJsonInProcess(
  { environment }: { environment: NodeJS.ProcessEnv },
  args: readonly string[],
  input?: string,
): Promise<JsonObject> {
  const state = environment["CODEX_SECURITY_STATE_DIR"];
  if (!state || args.length !== 1 || !input)
    throw new Error("Expected a JSON Workbench command with private state");
  const module =
    "../../../../plugins/codex-security/mcp-app/src/workbench/commands.ts";
  const { dispatchWorkbench } = await import(module);
  return dispatchWorkbench(args[0], state, JSON.parse(input));
}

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
  const run = workbenchCommand(environment);
  const registrations = [];
  for (const scan of scans) {
    const registered = await run(
      scanRegistrationArguments(scan.target, scan.scanDir),
    );
    registrations.push({
      ...scan,
      registered,
      scanId: registered["scanId"] as string,
    });
  }
  return registrations;
}

export async function completeFixtureScans(
  environment: NodeJS.ProcessEnv,
  scans: { scanId: string }[],
) {
  const run = workbenchCommand(environment);
  for (const { scanId } of scans)
    await run(["complete-scan", "--scan-id", scanId]);
}
