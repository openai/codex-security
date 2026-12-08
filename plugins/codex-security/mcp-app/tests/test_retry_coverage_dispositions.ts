import assert from "node:assert/strict";
import test from "node:test";
import {
  publishCoverageFixture,
  type DiscoveryAttempt,
} from "./deep_scan_coverage_fixture.ts";
import { finding, reviewSurface } from "./scan-draft-fixture.ts";
import { readJson } from "./support/json.ts";
import type { JsonObject } from "../src/types.js";

const dispositions = ["rejected", "not_applicable", "reported"] as const;
function decisions(complete: boolean) {
  const surfaces: JsonObject[] = [];
  const deferred: JsonObject[] = [];
  const findings: JsonObject[] = [];
  for (const disposition of dispositions) {
    for (const history of ["closed", "reopened", "surface-only"]) {
      const candidateId = history + "-" + disposition;
      const pending = history === "closed" ? !complete : complete;
      if (!pending) {
        surfaces.push({
          ...reviewSurface(candidateId, candidateId, disposition),
          candidateId,
        });
        if (disposition === "reported")
          findings.push({
            ...finding(candidateId, "source.py"),
            provenance: { source: "local_plugin", candidateId },
          });
        continue;
      }
      const id = "pending-" + candidateId;
      const surface = {
        ...reviewSurface(id, id, "needs_follow_up"),
        candidateId,
      };
      surfaces.push(surface);
      if (history === "surface-only") {
        surfaces.push({ ...surface, id: id + "-2" });
      } else {
        for (const reason of ["Read", "Write"])
          deferred.push({
            id: reason + "-" + candidateId,
            reason,
            candidateId,
            surfaceIds: [id],
          });
      }
    }
  }
  return {
    complete,
    findings,
    reviewState: { surfaces, deferred, explicitExclusions: [] },
  };
}
const before = decisions(false);
const after = decisions(true);
const separateWorker: DiscoveryAttempt = async ({ record }) => {
  await record({
    reviewState: {
      surfaces: [],
      explicitExclusions: [],
      deferred: dispositions.map((disposition) => ({
        id: "independent-" + disposition,
        candidateId: "closed-" + disposition,
        reason: "Unverified in another worker",
      })),
    },
  });
};

for (const acceptedWorkers of [0, 2]) {
  test(`stopping before parent publication recovers the latest candidate decisions from ${acceptedWorkers ? "legacy" : "live"} workers`, async (t) => {
    const { coverage, scanDir } = await publishCoverageFixture(
      t,
      [
        [
          async ({ record }) => {
            await record(before);
          },
          async ({ record }) => {
            await record(after);
          },
        ],
        [separateWorker],
      ],
      {
        outcome: "no parent",
        acceptedWorkers,
        acceptedFindings: [...before.findings, ...after.findings],
      },
    );
    const retained = await readJson(scanDir, "findings.json");
    assert.deepEqual(
      retained.findings.map((row: { ruleId: string }) => row.ruleId).sort(),
      [
        "cross-site-scripting.closed-reported",
        "cross-site-scripting.reopened-reported",
        "cross-site-scripting.surface-only-reported",
      ],
    );
    for (const disposition of dispositions) {
      const forCandidate = (id: string) =>
        coverage.surfaces.filter((s) => s.provenance.candidateId === id);
      const gaps = (id: string) =>
        coverage.deferred.filter((g) => g.provenance?.candidateId === id);
      const closed = "closed-" + disposition;
      assert.deepEqual(
        forCandidate(closed).map((s) => s.disposition),
        [disposition],
      );
      const independent = gaps(closed);
      assert.deepEqual(
        independent.map((g) => g.reason),
        ["Unverified in another worker"],
      );
      assert.notEqual(
        independent[0].provenance.workerId,
        forCandidate(closed)[0].provenance.workerId,
      );
      const reopened = "reopened-" + disposition;
      const pending = forCandidate(reopened);
      assert.deepEqual(
        pending.map((s) => s.disposition),
        ["needs_follow_up"],
      );
      assert.deepEqual(
        gaps(reopened).map((g) => [g.reason, g.surfaceIds]),
        [
          ["Read", [pending[0].id]],
          ["Write", [pending[0].id]],
        ],
      );
      const surfaceOnly = forCandidate("surface-only-" + disposition);
      const expected = ["needs_follow_up", "needs_follow_up"];
      if (disposition !== "reported") expected.push(disposition);
      assert.deepEqual(
        surfaceOnly.map((s) => s.disposition).sort(),
        expected.sort(),
      );
    }
  });
}
