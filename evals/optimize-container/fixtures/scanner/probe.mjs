import { copyFileSync, existsSync, readFileSync, readdirSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";

const { exitCode, stdout } = JSON.parse(readFileSync(0, "utf8"));
const result = JSON.parse(stdout);
const replacement = process.argv[2] === "replacement";
const output = "/output/current";
const mounts = "/run/optimizer-state";
const db = mounts + "/output/.codex-security-state/workbench.sqlite3";
const json = (file) => JSON.parse(readFileSync(mounts + file, "utf8"));

// A WAL database may need a writable shared-memory index. Read a private
// snapshot after the command exits, keeping the original mounts read-only.
for (const suffix of ["", "-wal"]) {
  if (existsSync(db + suffix))
    copyFileSync(db + suffix, "/tmp/history" + suffix);
}
const history = new DatabaseSync("/tmp/history", { readOnly: true });
const rows = history.prepare("SELECT id, status, scan_dir FROM scans").all();
history.close();

const archives = readdirSync(mounts + "/output").filter((name) =>
  name.startsWith("current.previous-"),
);
const roots = [output, ...archives.map((name) => "/output/" + name)];
const scans = roots.map((root) => {
  const { scan } = json(root + "/scan-manifest.json");
  const { findings } = json(root + "/findings.json");
  const sarif = json(root + "/exports/results.sarif");
  return {
    id: scan.id,
    persisted:
      scan.status === "completed" &&
      rows.some(
        (row) =>
          row.id === scan.id &&
          row.status === "complete" &&
          row.scan_dir === root,
      ),
    mockFindings:
      findings.length === 12 &&
      findings.every((finding) => finding.extensions.mock === true),
    sarif:
      sarif.version === "2.1.0" &&
      sarif.runs.length === 1 &&
      sarif.runs[0].results.length === 12,
  };
});
const current = scans[0];
const previous = scans[1];
// Eight mock finding identities recur. The replacement must see them
// under both scan IDs in its own JSON, proving application-level reads.
const recurring = result.repositoryFindings.filter(
  ({ knownScanIds }) =>
    knownScanIds.length === 2 &&
    knownScanIds.includes(current.id) &&
    knownScanIds.includes(previous?.id),
);
console.log(
  JSON.stringify({
    commandResult:
      exitCode === 0 &&
      result.turn.mock === true &&
      result.scanDir === output &&
      result.manifest.scan.status === "completed" &&
      result.manifest.scan.id === current.id &&
      result.findings.findings.length === 12,
    stateRead: replacement
      ? archives.length === 1 &&
        previous.persisted &&
        previous.id !== current.id &&
        result.repositoryFindings.length === 16 &&
        recurring.length === 8
      : archives.length === 0 &&
        current.persisted &&
        result.repositoryFindings.length === 12,
    stateWrite: current.persisted && rows.length === (replacement ? 2 : 1),
    mockFindings: scans.every((scan) => scan.mockFindings),
    sarif: scans.every((scan) => scan.sarif),
  }),
);
