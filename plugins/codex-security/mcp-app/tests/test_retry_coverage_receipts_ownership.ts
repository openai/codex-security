import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import {
  publishCoverageFixture,
  writeReceipt,
  type DiscoveryAttempt,
} from "./deep_scan_coverage_fixture.ts";
import { reviewSurface } from "./scan-draft-fixture.ts";
import type { SurfaceDisposition } from "../src/models.js";

const shared = "artifacts/01_context/false_positive_feedback.json";
const local = "artifacts/evidence.txt";
const worker = "artifacts/deep_discovery/workers/discovery-0001";
const empty = { surfaces: [], deferred: [], explicitExclusions: [] };

function surface(
  id: string,
  disposition: SurfaceDisposition,
  refs: string[],
  candidateId?: string,
) {
  return {
    ...reviewSurface(id, id, disposition, refs),
    ...(candidateId ? { candidateId } : {}),
  };
}

async function evidence({
  scanDir,
  coverage,
}: Awaited<ReturnType<typeof publishCoverageFixture>>) {
  const observations: Record<string, string[]> = {};
  for (const row of coverage.surfaces) {
    assert.ok(!Object.hasOwn(row.provenance, "scanReceiptRefs"));
    assert.ok(!Object.hasOwn(observations, row.label), row.label);
    observations[row.label] = [
      row.disposition,
      ...(
        await Promise.all(
          row.receiptRefs.map((ref) =>
            readFile(path.join(scanDir, ref), "utf8"),
          ),
        )
      ).sort(),
    ];
  }
  return observations;
}

const firstCheckpoint: DiscoveryAttempt = async ({
  scanDir,
  output,
  record,
}) => {
  await writeReceipt(scanDir, shared, "shared checkpoint");
  await writeReceipt(scanDir, local, "unrelated parent");
  await writeReceipt(output, local, "local checkpoint");
  await record({
    complete: false,
    reviewState: {
      ...empty,
      surfaces: [
        surface("closed", "needs_follow_up", [shared, local]),
        surface("retained", "no_issue_found", [shared]),
        {
          ...surface("local", "no_issue_found", [local]),
          provenance: { scanReceiptRefs: [local] },
        },
      ],
      deferred: [
        { id: "gap", reason: "Verify boundary.", surfaceIds: ["closed"] },
      ],
    },
  });
};
const finish: DiscoveryAttempt = async ({ output, record }) => {
  await writeReceipt(output, shared, "local closeout");
  await record({
    reviewState: {
      ...empty,
      surfaces: [
        surface("closed", "no_issue_found", [shared]),
        surface("fresh", "no_issue_found", [shared]),
      ],
      resolvedDeferred: [{ id: "gap", reason: "Boundary verified." }],
    },
  });
};

const sameAttempt: DiscoveryAttempt = async (context) => {
  await firstCheckpoint(context);
  await finish(context);
};
for (const [history, attempts, outcome, acceptedWorkers] of [
  ["same-attempt", [sameAttempt], "completion", 0],
  ["same-attempt", [sameAttempt], "no parent", 1],
  ["retry", [firstCheckpoint, finish], "completion", 1],
] as const) {
  test(`${history} closeout keeps the evidence read by each checkpoint through ${outcome}`, async (t) => {
    const result = await publishCoverageFixture(t, [[...attempts]], {
      outcome,
      acceptedWorkers,
    });
    const { coverage, workers } = result;
    assert.deepEqual(
      coverage.deferred.map((row) => row.id),
      outcome === "completion" ? [] : ["scan-stopped"],
    );
    assert.deepEqual(coverage.resolvedDeferred, [
      {
        id: workers[0].id + "-attempt-" + attempts.length + "-resolved-gap",
        reason: "Boundary verified.",
      },
    ]);
    assert.deepEqual(await evidence(result), {
      closed: [
        "no_issue_found",
        "local checkpoint",
        "local closeout",
        "shared checkpoint",
      ],
      retained: ["no_issue_found", "shared checkpoint"],
      local: ["no_issue_found", "local checkpoint"],
      fresh: ["no_issue_found", "local closeout"],
    });
  });
}

for (const outcome of ["completion", "no parent"] as const) {
  test(`a resumed thread can reuse a receipt name without changing earlier evidence through ${outcome}`, async (t) => {
    const interrupted: DiscoveryAttempt = async ({ output, record }) => {
      await writeReceipt(output, local, "first observation");
      await record({
        complete: false,
        reviewState: {
          ...empty,
          surfaces: [surface("first", "no_issue_found", [local])],
        },
      });
      throw new Error("Transient worker failure");
    };
    const resume: DiscoveryAttempt = async ({ resumed, output, record }) => {
      assert.ok(resumed);
      assert.equal(
        await readFile(path.join(output, local), "utf8"),
        "first observation",
      );
      await writeReceipt(output, local, "second observation");
      await record({
        reviewState: {
          ...empty,
          surfaces: [surface("second", "no_issue_found", [local])],
        },
      });
    };
    const result = await publishCoverageFixture(t, [[interrupted, resume]], {
      outcome,
    });
    assert.deepEqual(await evidence(result), {
      first: ["no_issue_found", "first observation"],
      second: ["no_issue_found", "second observation"],
    });
  });
}

const firstGap = {
  id: "pending",
  candidateId: "candidate",
  reason: "Verify entry.",
  surfaceIds: ["route", "settings"],
};
const interrupted: DiscoveryAttempt = async ({ scanDir, output, record }) => {
  await writeReceipt(scanDir, shared, "shared");
  await writeReceipt(scanDir, local, "unrelated parent");
  await writeReceipt(output, local, "original local");
  await writeReceipt(output, "artifacts/empty.txt", "");
  await record({
    complete: false,
    reviewState: {
      ...empty,
      surfaces: [
        surface(
          "route",
          "needs_follow_up",
          [shared, local, worker + "/attempts/attempt-01/artifacts/empty.txt"],
          "candidate",
        ),
        surface(
          "settings",
          "needs_follow_up",
          [
            shared.replace("artifacts/", "artifacts/./"),
            worker + "/output/./" + local,
          ],
          "candidate",
        ),
        surface("retained", "no_issue_found", [shared]),
        surface("decision", "needs_follow_up", [shared], "rejected-candidate"),
      ],
      deferred: [
        firstGap,
        { ...firstGap, id: "second", reason: "Verify exit." },
        {
          id: "rejected-gap",
          reason: "Verify guard.",
          candidateId: "rejected-candidate",
          surfaceIds: ["decision"],
        },
      ],
    },
  });
};
const second: DiscoveryAttempt = async ({ output, scanDir, record }) => {
  await writeReceipt(scanDir, "artifacts/current.txt", "");
  await writeReceipt(output, shared, "middle local");
  await record({
    complete: false,
    reviewState: {
      ...empty,
      surfaces: [
        surface("middle", "no_issue_found", ["artifacts/current.txt"]),
      ],
    },
  });
};

const closeout: DiscoveryAttempt = async ({ output, record }) => {
  await writeReceipt(output, shared, "new local");
  await writeReceipt(output, local, "final local");
  const result = await record({
    reviewState: {
      ...empty,
      surfaces: [
        surface("retained", "no_issue_found", [shared]),
        surface("fresh", "no_issue_found", [
          shared,
          worker + "/output/./" + local,
        ]),
        surface("decision", "rejected", [shared], "rejected-candidate"),
      ],
      deferred: [{ ...firstGap, reason: "Recheck entry." }],
    },
  });
  await record({ reviewState: result.reviewState });
};
for (const [outcome, acceptedWorkers] of [
  ["completion", 0],
  ["recovery", 1],
  ["no parent", 1],
] as const) {
  test(`receipt owners and linked gaps survive two archives, a returned draft and ${outcome}`, async (t) => {
    const result = await publishCoverageFixture(
      t,
      [[interrupted, second, closeout]],
      { outcome, acceptedWorkers },
    );
    const { coverage } = result;
    assert.deepEqual(await evidence(result), {
      middle: ["no_issue_found", ""],
      route: ["needs_follow_up", "", "original local", "shared"],
      settings: ["needs_follow_up", "original local", "shared"],
      retained: ["no_issue_found", "shared"],
      fresh: ["no_issue_found", "final local", "new local"],
      decision: ["rejected", "new local"],
    });
    const linked = ["route", "settings"].map((id) =>
      coverage.surfaces.find((row) => row.label === id)!,
    );
    const gaps = coverage.deferred.filter((gap) => gap.id !== "scan-stopped");
    assert.deepEqual(gaps.map((gap) => gap.reason).sort(), [
      "Recheck entry.",
      "Verify exit.",
    ]);
    for (const gap of gaps) {
      assert.equal(gap.provenance.candidateId, "candidate");
      assert.ok(gap.candidateId);
      assert.ok(linked.every((row) => row.candidateId === gap.candidateId));
      assert.deepEqual(
        gap.surfaceIds,
        linked.map((row) => row.id),
      );
    }
  });
}
