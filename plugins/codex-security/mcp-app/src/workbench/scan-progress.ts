import snapshot from "../../../shared/workbench-scan-progress.json";
import { parseJson } from "../helpers/json";
import { requireSqliteText, withReadOnlyDatabase } from "./database";

export function readScanProgress(databasePath: string, scanId: string) {
  requireSqliteText([scanId]);
  return withReadOnlyDatabase(databasePath, (database) => {
    const row = database
      .prepare(`SELECT progress_json FROM (${snapshot.join("\n")})`)
      .get(scanId);
    if (!row) throw new Error("Codex Security scan not found.");
    return { scan: { progress: parseJson(String(row.progress_json)) } };
  });
}
