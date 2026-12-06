import { Database } from "bun:sqlite";
import { chmod, mkdir } from "node:fs/promises";
import { dirname, join } from "node:path";
import { runWorkbench } from "../../src/runtime.js";
import type { FindingsDocument } from "../../src/models.js";
import { copyCompletedScanFixture, PLUGIN_ROOT } from "../plugin-root.js";
import { readJson } from "./json.js";
import { useTestPython } from "./python.js";
import { writePublicationFindings } from "./sealed-scan.js";
import { createLegacyWorkbench } from "./workbench-fixtures.js";

const pythonPath = useTestPython(false);

export async function copyPublicationScan(
  scanDirectory: string,
  scanId: string,
  count: number,
) {
  await copyCompletedScanFixture(scanDirectory);
  if (process.platform !== "win32") await chmod(scanDirectory, 0o700);
  return writePublicationFindings(scanDirectory, scanId, count);
}

export async function publicationHistory(
  root: string,
  scanId: string,
  {
    count = 2,
    databaseVersion = "current" as number | "current" | "missing",
    seedScan = true,
    stateDirectoryName = "state",
  } = {},
) {
  const python = pythonPath();
  if (!python) throw new Error("Publication tests require Python.");
  const scanDirectory = join(root, "scan");
  const stateDirectory = join(root, stateDirectoryName);
  const databasePath = join(stateDirectory, "workbench.sqlite3");
  const findings = await copyPublicationScan(scanDirectory, scanId, count);
  const environment: NodeJS.ProcessEnv = {
    PATH: process.env["PATH"],
    SystemRoot: process.env["SystemRoot"],
    PYTHON: python,
    CODEX_SECURITY_STATE_DIR: stateDirectory,
  };
  const workbench = (args: readonly string[], input?: string) =>
    runWorkbench({ python, pluginRoot: PLUGIN_ROOT, environment }, args, input);
  if (databaseVersion !== "missing") {
    if (databaseVersion === "current") await workbench(["database-info"]);
    else await createLegacyWorkbench(stateDirectory, databaseVersion);
    if (seedScan) await seedPublicationScan(databasePath, scanDirectory);
  }
  return {
    databasePath,
    environment,
    findings,
    python,
    scanDirectory,
    stateDirectory,
    workbench,
  };
}

export async function seedPublicationScan(
  databasePath: string,
  scanDirectory: string,
) {
  const { scanId, findings } = await readJson<FindingsDocument>(
    join(scanDirectory, "findings.json"),
  );
  const repository = join(dirname(scanDirectory), "repository");
  await mkdir(repository, { mode: 0o700, recursive: true });
  using database = new Database(databasePath);
  database.run("PRAGMA foreign_keys = ON");
  const workspaceId = crypto.randomUUID();
  const time = "2026-08-01T00:00:00Z";
  database.transaction(() => {
    database.run(
      "INSERT INTO workspaces (id, created_at, updated_at) VALUES (?1, ?2, ?2)",
      [workspaceId, time],
    );
    database.run(
      `INSERT INTO scans
         (id, workspace_id, target_path, target_revision, scope, mode, scan_dir, status,
          phase, started_at, completed_at, created_at, updated_at)
       VALUES (?1, ?2, ?3, 'deadbeef', '.', 'standard', ?4, 'complete',
               'reporting', ?5, ?5, ?5, ?5)`,
      [scanId, workspaceId, repository, scanDirectory, time],
    );
    database.run(
      "INSERT INTO scan_progress(scan_id, updated_at) VALUES (?, ?)",
      [scanId, time],
    );
    for (const finding of findings) {
      database.run(
        `INSERT INTO findings (id, fingerprint, rule_id, identity_anchor, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?5) ON CONFLICT(id) DO NOTHING`,
        [
          finding.findingId,
          finding.fingerprints.primary,
          finding.ruleId,
          finding.identity.anchor,
          time,
        ],
      );
      database.run(
        `INSERT INTO finding_occurrences
         (id, finding_id, scan_id, title, summary, severity, confidence, remediation, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          finding.occurrenceId,
          finding.findingId,
          scanId,
          finding.title,
          finding.summary,
          finding.severity.level,
          finding.confidence.level,
          finding.remediation,
          time,
        ],
      );
    }
  })();
}
