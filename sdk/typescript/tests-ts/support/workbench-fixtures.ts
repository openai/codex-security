import { DatabaseSync } from "node:sqlite";
import { mkdir } from "node:fs/promises";
import { scanRegistrationArguments } from "./workbench-command.js";
import { join } from "node:path";
import type { JsonObject } from "../../src/config.js";
import { readJson, writeJson } from "./json.js";
import { copyCompletedScanFixture, PLUGIN_ROOT } from "../plugin-root.js";
import { runCommand } from "./shell.js";

export async function workbenchMigrations(from: number, to: number) {
  const migrations = await readJson<
    { version: number; name: string; statements: string[] }[]
  >(join(PLUGIN_ROOT, "shared/workbench-migrations.json"));
  return migrations.filter(({ version }) => from <= version && version <= to);
}

export async function createLegacyWorkbench(
  state: string,
  throughVersion: number,
  copyScansFrom?: string,
) {
  const migrations = await workbenchMigrations(1, throughVersion);
  const appliedAt =
    copyScansFrom === undefined
      ? "2026-08-01T00:00:00Z"
      : "2026-01-01T00:00:00Z";
  await mkdir(state, { mode: 0o700 });
  using db = new DatabaseSync(join(state, "workbench.sqlite3"));
  db.exec("BEGIN; PRAGMA defer_foreign_keys = ON");
  db.exec(
    "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)",
  );
  const record = db.prepare("INSERT INTO schema_migrations VALUES (?, ?, ?)");
  for (const { version, name, statements } of migrations) {
    for (const statement of statements) db.exec(statement);
    record.run(version, name, appliedAt);
  }

  if (copyScansFrom !== undefined) {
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
  }
  db.exec("COMMIT");
}

const setupProgram = String.raw`
import contextlib, io, json, runpy, sys
script = sys.argv[1]
commands = json.load(sys.stdin)
workbench = runpy.run_path(script)
results = []
for arguments in commands:
    sys.argv = [script, *arguments]
    sys.stdin = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        workbench["main"]()
    results.append(json.loads(output.getvalue()))
print(json.dumps(results))
`;

/** Run fixture setup through the real parser and transitions, sharing Python startup. */
export async function runWorkbenchFixtureCommands(
  python: string,
  environment: NodeJS.ProcessEnv,
  commands: readonly (readonly string[])[],
): Promise<JsonObject[]> {
  const result = await runCommand(
    python,
    [
      "-I",
      "-X",
      "utf8",
      "-B",
      "-c",
      setupProgram,
      join(PLUGIN_ROOT, "scripts", "workbench_db.py"),
    ],
    { env: environment, input: JSON.stringify(commands), timeout: 0 },
  );
  if (result.status !== 0)
    throw new Error(result.stderr || "Workbench fixture setup failed.", {
      cause: result.error,
    });
  return JSON.parse(result.stdout) as JsonObject[];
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
  python: string,
  environment: NodeJS.ProcessEnv,
  scans: { target: string; scanDir: string }[],
) {
  for (const { scanDir } of scans) await mkdir(scanDir, { mode: 0o700 });
  const registrations = await runWorkbenchFixtureCommands(
    python,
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
  python: string,
  environment: NodeJS.ProcessEnv,
  scans: { scanId: string }[],
) {
  return runWorkbenchFixtureCommands(
    python,
    environment,
    scans.map(({ scanId }) => ["complete-scan", "--scan-id", scanId]),
  );
}
