import { DatabaseSync } from "node:sqlite";
import { listRepositoryFindings } from "../src/api.js";
import { seedAliasFindings } from "./support/workbench-command.js";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { expect, test } from "bun:test";
import type { JsonObject } from "../src/index.js";
import { legacyFindings } from "./plugin-root.js";
import { mockWorkbench, TestClient } from "./support/api-client.js";
import {
  completedCodex,
  scanRuntimeDependencies,
} from "./support/api-events.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test("matches a linked checkout in repository history and excludes an independent clone", async () => {
  await using root = await scopedTemporaryDirectory("linked-findings-");
  const repository = join(root.path, "repository");
  const home = join(root.path, "codex-home");
  const scanDir = join(root.path, "scan");
  for (const dir of [repository, home, scanDir])
    await mkdir(dir, { mode: 0o700 });

  const targetId = "target_sha256_example";
  const current = {
    targetId,
    scanId: "scan_example_001",
    occurrenceId: "occ_e79cb19591e696572a1c22be",
  };
  const linked = {
    targetId: "linked",
    scanId: "prior",
    occurrenceId: "prior-occurrence",
  };
  const clone = {
    targetId: "clone",
    scanId: "other",
    occurrenceId: "other-occurrence",
  };
  const merged = {
    ...(await legacyFindings()).findings[0]!,
    ...current,
    status: "open" as const,
    confirmedInLatestScan: true,
    knownScanIds: [linked.scanId, current.scanId],
  };
  const comparison = {
    matches: [
      {
        beforeOccurrenceIds: [linked.occurrenceId],
        afterOccurrenceIds: [current.occurrenceId],
        reason: "Same root cause",
        confidence: "high" as const,
      },
    ],
    uncertain: [],
  };
  const inputs: unknown[] = [];
  const saved: unknown[] = [];
  await using client = TestClient.withDependencies({
    ...scanRuntimeDependencies(home, scanDir),
    createCodex: completedCodex(root.path),
    async matchFindings({ before, after }) {
      inputs.push({ before, after });
      return comparison;
    },
    async runWorkbench(_options, args, input): Promise<JsonObject> {
      const value = (name: string) => args[args.indexOf(name) + 1];
      if (args[0] === "list-repository-findings") {
        if (value("--target-id") !== targetId) return { findings: [clone] };
        return {
          findings: value("--status") === "open" ? [merged] : [linked, current],
        };
      }
      if (args[0] === "list-unmatched-scan-pairs")
        return {
          batches: [
            {
              afterScanId: current.scanId,
              afterFindings: [current],
              beforeScans: [linked, clone].map((finding) => ({
                scanId: finding.scanId,
                findings: [finding],
              })),
            },
          ],
        };
      if (args[0] === "save-scan-comparison")
        saved.push([
          value("--before-scan-id"),
          value("--after-scan-id"),
          JSON.parse(input!),
        ]);
      return mockWorkbench(args, input);
    },
  });
  const result = await client.run(repository);
  expect(inputs).toEqual([{ before: [linked], after: [current] }]);
  expect(saved).toEqual([[linked.scanId, current.scanId, comparison]]);
  expect(result.toJSON()["repositoryFindings"]).toEqual([merged]);
});

test("repository history includes a continuously open finding while another is closed", async () => {
  await using root = await scopedTemporaryDirectory("repository-history-");
  const repository = join(root.path, "repository");
  const other = join(root.path, "other");
  const state = join(root.path, "state");
  await mkdir(repository);
  await mkdir(other);
  const read = seedAliasFindings(state, repository, other);
  using db = new DatabaseSync(join(state, "workbench.sqlite3"));
  const ids = Array.from(
    { length: 20 },
    (_, i) => "case" + String(i).padStart(2, "0"),
  );
  for (const id of ids) {
    db.prepare(
      "INSERT INTO findings(id,fingerprint,rule_id,identity_anchor,created_at,updated_at) SELECT ?,?,rule_id,?,created_at,updated_at FROM findings WHERE id='canonical'",
    ).run(id, id, id);
    db.prepare(
      `INSERT INTO finding_occurrences(id,finding_id,scan_id,title,summary,severity,confidence,remediation,created_at)
       SELECT ?,?,scan_id,title,summary,severity,confidence,remediation,created_at
       FROM finding_occurrences WHERE id='canonical'`,
    ).run(id, id);
  }
  const rows = await listRepositoryFindings(async (args) => {
    const result = await read(args);
    // Closing the first row moves the 21st into the first page.
    db.exec(`INSERT OR IGNORE INTO finding_triage(occurrence_id,status,close_reason,note,updated_at)
      VALUES('canonical','closed','wont_fix','Reviewed','2026-09-01T00:00:00Z')`);
    return result;
  }, "canonical");
  expect(rows?.map((row) => row["occurrenceId"])).toEqual([
    "canonical",
    ...ids,
  ]);
  const after = await listRepositoryFindings(read, { repository });
  expect(after?.map((row) => row["occurrenceId"])).toEqual(ids);
});
