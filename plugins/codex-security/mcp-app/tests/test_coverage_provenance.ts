import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { test } from "node:test";
import {
  publishCoverageFixture,
  writeReceipt,
  type DiscoveryAttempt,
} from "./deep_scan_coverage_fixture.ts";
import { reviewSurface } from "./scan-draft-fixture.ts";

const provenance = {
  description: "Worker notes",
  details: { evidence: ["source review"] },
  workerId: "forged",
  attempt: 99,
  sourceId: "forged",
  candidateId: "forged",
};
function inspect(completeness: string, reason: string): DiscoveryAttempt {
  return async ({ record, output }) => {
    const refs = ["artifacts/review.md"];
    await writeReceipt(output, refs[0], reason);
    await record({
      coverage: {
        completeness,
        reviews: [
          { workerId: "forged", attempt: 99, completeness: "complete" },
        ],
        surfaces: [
          {
            ...reviewSurface("route", "Archive route", "needs_follow_up", refs),
            provenance,
          },
          {
            ...reviewSurface(
              "route",
              "Archive settings",
              "no_issue_found",
              refs,
            ),
            provenance,
          },
          { label: "Response writer", disposition: "no_issue_found" },
        ],
        explicitExclusions: [
          { pattern: "vendor/", reason: "External dependency.", provenance },
          { id: "1", pattern: "generated/", reason: "Generated output." },
        ],
        deferred: [
          {
            id: "gap",
            candidateId: "candidate-1",
            reason,
            surfaceIds: ["route"],
            provenance,
          },
          { reason: "Pending routing review" },
        ],
        openQuestions: [
          `  ${reason} deployment?  `,
          {
            question: `  ${reason} runtime?  `,
            followUpPrompt: " Check the settings. ",
            provenance,
          },
        ],
      },
    });
  };
}

for (const [history, acceptedWorkers, outcome] of [
  ["live reduction", 0, "completion"],
  ["continued legacy reducer", 1, "frozen recovery"],
  ["restored legacy reducer", 2, "no parent"],
] as const) {
  test(`each accepted worker owns its linked coverage through ${history} and ${outcome}`, async (t) => {
    const { scanDir, scanId, runWorkbench, coverage, workers, terminal } =
      await publishCoverageFixture(
        t,
        [
          [async () => {}, inspect("unknown", "Symlinks")],
          [inspect("partial", "Entry bounds")],
        ],
        { acceptedWorkers, outcome },
      );
    assert.equal(terminal.noNewStreak, 2);
    assert.equal("completeness" in coverage, false);
    assert.equal(workers.length, 2);
    assert.equal(coverage.reviews.length, 2);

    assert.equal(coverage.openQuestions.length, 4);
    assert.equal(coverage.explicitExclusions.length, 4);
    const gaps = coverage.deferred.filter((gap) => gap.id !== "scan-stopped");
    for (const [records, count] of [
      [coverage.surfaces, 6],
      [gaps, 4],
    ] as const) {
      assert.equal(records.length, count);
      assert.ok(records.every((row) => row.id));
      assert.equal(new Set(records.map((row) => row.id)).size, count);
    }
    for (const worker of workers) {
      const owner = { workerId: worker.id, attempt: worker.attempt };
      const reason = worker.attempt === 2 ? "Symlinks" : "Entry bounds";
      assert.ok(
        coverage.reviews.some(
          (row) =>
            row.workerId === owner.workerId && row.attempt === owner.attempt,
        ),
      );
      const notes = {
        ...owner,
        description: "Worker notes",
        details: { evidence: ["source review"] },
      };
      const [route, settings, writer] = coverage.surfaces.filter(
        (s) => s.provenance.workerId === worker.id,
      );
      assert.deepEqual(
        [route.label, settings.label, writer.label],
        ["Archive route", "Archive settings", "Response writer"],
      );
      assert.deepEqual(route.provenance, { ...notes, sourceId: "route" });
      assert.deepEqual(settings.provenance, { ...notes, sourceId: "route-2" });
      for (const surface of [route, settings])
        assert.equal(
          await readFile(path.join(scanDir, surface.receiptRefs[0]), "utf8"),
          reason,
        );
      const gap = coverage.deferred.find((row) => row.reason === reason);
      assert.deepEqual(gap?.provenance, {
        ...notes,
        sourceId: "gap",
        candidateId: "candidate-1",
      });
      assert.deepEqual(gap?.surfaceIds, [route.id]);
      assert.ok(
        gaps.some(
          (row) =>
            row.reason === "Pending routing review" &&
            row.provenance.workerId === worker.id,
        ),
      );
      const exclusions = coverage.explicitExclusions.filter(
        (row) => row.provenance.workerId === worker.id,
      );
      assert.deepEqual(exclusions.map((row) => row.pattern).sort(), [
        "generated/",
        "vendor/",
      ]);
      assert.deepEqual(
        exclusions.find((row) => row.pattern === "vendor/")?.provenance,
        notes,
      );
      const [deployment, runtime] = coverage.openQuestions.filter(
        (row) => row.provenance.workerId === worker.id,
      );
      assert.equal(deployment.question.trim(), reason + " deployment?");
      assert.deepEqual(deployment.provenance, owner);
      assert.equal(runtime.question.trim(), reason + " runtime?");
      assert.equal(runtime.followUpPrompt, " Check the settings. ");
      assert.deepEqual(runtime.provenance, notes);
    }
    if (outcome === "no parent") {
      const checkpoint = JSON.stringify({
        scanId,
        complete: false,
        findings: [],
        reviewState: {
          surfaces: [],
          deferred: [],
          openQuestions: ["Late review"],
        },
      });
      await writeFile(
        path.join(
          workers[0].artifactDir,
          "checkpoints",
          hash("sha256", checkpoint) + ".json",
        ),
        checkpoint,
      );
      const { scan } = await runWorkbench(["get-scan", "--scan-id", scanId]);
      assert.equal(scan.resultsRecoveryNeeded, true);
    }
  });
}
