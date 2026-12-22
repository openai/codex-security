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
      if (args[0] === "list-global-findings") {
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
