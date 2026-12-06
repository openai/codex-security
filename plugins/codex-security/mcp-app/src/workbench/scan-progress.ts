import { DatabaseSync } from "node:sqlite";
import snapshot from "../../../shared/workbench-scan-progress.json";
import { parseJson } from "../helpers/json";
import { sqliteFilename } from "../windows-path";
import { requireSqliteText } from "./database";

export function readScanProgress(databasePath: string, scanId: string) {
  requireSqliteText([scanId]);
  const database = new DatabaseSync(sqliteFilename(databasePath), {
    readOnly: true,
  });
  try {
    database.exec("PRAGMA busy_timeout = 5000");
    const row = database
      .prepare(`SELECT progress_json FROM (${snapshot.join("\n")})`)
      .get(scanId);
    if (!row) throw new Error("Codex Security scan not found.");
    return { scan: { progress: parseJson(String(row.progress_json)) } };
  } finally {
    database.close();
  }
}
