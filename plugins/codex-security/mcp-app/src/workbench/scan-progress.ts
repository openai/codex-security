import { readFileSync } from "node:fs";
import snapshot from "../../../shared/workbench-scan-progress.json";
import { withReadOnlyDatabase, workbenchDatabasePath } from "./database-reader";

// A fresh process isolates each SDK poll from SQLite lock waits.
try {
  const scanId = process.argv[2];
  if (!scanId) throw new Error("Missing scan ID.");
  const { stateDirectory } = JSON.parse(readFileSync(0, "utf8"));
  const row = withReadOnlyDatabase(
    workbenchDatabasePath(stateDirectory),
    (database) =>
      database
        .prepare(`SELECT progress_json FROM (${snapshot.join("\n")})`)
        .get(scanId),
  );
  if (!row) throw new Error("Codex Security scan not found.");
  const progress = JSON.parse(String(row.progress_json));
  console.log(JSON.stringify({ scan: { progress } }));
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
