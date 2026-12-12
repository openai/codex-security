import { execNodePython } from "./python-probe.js";
import { join } from "node:path";
import { runWorkbench } from "../../src/runtime.js";
import { PLUGIN_ROOT } from "../plugin-root.js";

export function workbenchCommand(
  python: string,
  environment: string | (() => NodeJS.ProcessEnv),
) {
  if (typeof environment === "string")
    return workbenchCommand(python, () => ({
      PATH: process.env["PATH"],
      CODEX_SECURITY_STATE_DIR: environment,
    }));
  return (args: readonly string[], input?: string) =>
    runWorkbench(
      { python, pluginRoot: PLUGIN_ROOT, environment: environment() },
      args,
      input,
    );
}

export function scanRegistrationArguments(
  repository: string,
  scanDirectory: string,
  mode: "standard" | "deep" = "standard",
  paths: string[] = [],
): string[] {
  return [
    "register-cli-scan",
    "--repository",
    repository,
    "--scan-dir",
    scanDirectory,
    "--recipe-json",
    JSON.stringify({
      config: {},
      mode,
      repository,
      target: { kind: paths.length ? "paths" : "repository", paths },
    }),
  ];
}

const savedAliasFindings = String.raw`
import sqlite3, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import workbench_db as workbench
from filesystem_identity import serialize_filesystem_identity
state, repository, alias = map(Path, sys.argv[2:5])
state.mkdir(exist_ok=True)
with sqlite3.connect(state / "workbench.sqlite3") as connection:
    connection.row_factory = sqlite3.Row
    workbench.apply_migrations(connection)
    def insert(table, **values):
        connection.execute(f"INSERT INTO {table} ({','.join(values)}) VALUES ({','.join('?' for _ in values)})", tuple(values.values()))
    timestamp = "2026-08-01T00:00:00Z"
    for name, target in (("canonical", repository), ("alias", alias)):
        metadata = target.stat()
        insert("security_targets", id=name, current_path=str(target), display_name=name, created_at=timestamp, updated_at=timestamp)
        insert("workspaces", id=name, target_id=name, created_at=timestamp, updated_at=timestamp)
        insert("scans", id=name, workspace_id=name, target_id=name, target_path=str(target), target_revision="unversioned", target_device=serialize_filesystem_identity(metadata.st_dev), target_inode=serialize_filesystem_identity(metadata.st_ino), scope=".", mode="standard", scan_dir=str(state / name), status="complete", phase="reporting", started_at=timestamp, completed_at=timestamp, created_at=timestamp, updated_at=timestamp)
        insert("scan_progress", scan_id=name, updated_at=timestamp)
        insert("findings", id=name, fingerprint=name, rule_id="synthetic-rule", identity_anchor=name, created_at=timestamp, updated_at=timestamp)
        insert("finding_occurrences", id=name, finding_id=name, scan_id=name, title=name, summary="Synthetic finding", severity="high", confidence="high", remediation="Constrain the path", details_json="{}", created_at=timestamp)
    if sys.argv[5] == "stale":
        connection.execute("UPDATE scans SET target_inode = ? WHERE id = 'alias'", (serialize_filesystem_identity(alias.stat().st_ino + 1),))
`;

export function seedAliasFindings(
  python: string,
  state: string,
  repository: string,
  alias: string,
  stale = false,
) {
  execNodePython(
    python,
    [
      "-c",
      savedAliasFindings,
      join(PLUGIN_ROOT, "scripts"),
      state,
      repository,
      alias,
      stale ? "stale" : "current",
    ],
    process.env,
  );
  return workbenchCommand(python, state);
}
