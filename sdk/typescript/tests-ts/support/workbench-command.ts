import { execFileSync } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { statSync } from "node:fs";
import { join } from "node:path";
import { runWorkbench } from "../../src/runtime.js";
import { PLUGIN_ROOT } from "../plugin-root.js";

export function workbenchCommand(
  source: string | NodeJS.ProcessEnv,
  instructionRoot?: string,
) {
  return (args: readonly string[], input?: string) => {
    const environment =
      typeof source === "string"
        ? { PATH: process.env["PATH"], CODEX_SECURITY_STATE_DIR: source }
        : source;
    return runWorkbench(
      { pluginRoot: PLUGIN_ROOT, environment, instructionRoot },
      args,
      input,
    );
  };
}

export function scanRegistrationArguments(
  repository: string,
  scanDirectory: string,
  mode: "standard" | "deep" = "standard",
  paths: string[] = [],
  excludePaths?: string[],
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
      excludePaths,
      target: { kind: paths.length ? "paths" : "repository", paths },
    }),
  ];
}

function aliasIdentity(path: string) {
  if (process.platform !== "win32") return statSync(path, { bigint: true });
  // Seed the volume and file IDs that the Node workbench reads. Bun can
  // report different values for a Windows junction and its destination.
  const [dev, ino] = execFileSync(
    "node",
    [
      "-e",
      'const {dev, ino} = require("node:fs").statSync(process.argv[1], {bigint: true}); console.log(String(dev), String(ino))',
      path,
    ],
    { encoding: "utf8" },
  )
    .trim()
    .split(" ");
  return { dev: BigInt(dev!), ino: BigInt(ino!) };
}

export function seedAliasFindings(
  state: string,
  repository: string,
  alias: string,
  stale = false,
) {
  execFileSync(
    "node",
    [join(PLUGIN_ROOT, "scripts", "workbench_db.mjs"), "database-info"],
    { env: { ...process.env, CODEX_SECURITY_STATE_DIR: state } },
  );
  // Node 22.13 predates DatabaseSync[Symbol.dispose].
  const db = new DatabaseSync(join(state, "workbench.sqlite3"));
  try {
    const timestamp = "2026-08-01T00:00:00Z";
    const identity = (value: bigint) =>
      value < 1n << 63n ? value : "stat:" + value.toString(16);
    for (const [id, path] of [
      ["canonical", repository],
      ["alias", alias],
    ] as const) {
      const stat = aliasIdentity(path);
      db.prepare(
        "INSERT INTO security_targets(id,current_path,display_name,created_at,updated_at) VALUES(?,?,?,?,?)",
      ).run(id, path, id, timestamp, timestamp);
      db.prepare(
        "INSERT INTO workspaces(id,target_id,created_at,updated_at) VALUES(?,?,?,?)",
      ).run(id, id, timestamp, timestamp);
      db.prepare(
        `INSERT INTO scans(id,workspace_id,target_id,target_path,target_revision,target_device,target_inode,scope,mode,scan_dir,status,phase,started_at,completed_at,created_at,updated_at)
      VALUES(?,?,?,?,'unversioned',?,?,'.','standard',?,'complete','reporting',?,?,?,?)`,
      ).run(
        id,
        id,
        id,
        path,
        identity(stat.dev),
        identity(stat.ino + (stale && id === "alias" ? 1n : 0n)),
        join(state, id),
        timestamp,
        timestamp,
        timestamp,
        timestamp,
      );
      db.prepare(
        "INSERT INTO scan_progress(scan_id,updated_at) VALUES(?,?)",
      ).run(id, timestamp);
      db.prepare(
        "INSERT INTO findings(id,fingerprint,rule_id,identity_anchor,created_at,updated_at) VALUES(?,?,'synthetic-rule',?,?,?)",
      ).run(id, id, id, timestamp, timestamp);
      db.prepare(
        `INSERT INTO finding_occurrences(id,finding_id,scan_id,title,summary,severity,confidence,remediation,details_json,created_at)
      VALUES(?,?,?,?,'Synthetic finding','high','high','Constrain the path','{}',?)`,
      ).run(id, id, id, id, timestamp);
    }
  } finally {
    db.close();
  }
  return workbenchCommand(state);
}
