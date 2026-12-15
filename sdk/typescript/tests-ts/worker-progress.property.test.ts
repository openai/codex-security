import { expect, test } from "bun:test";
import fc from "fast-check";
import {
  scanProgressUpdatesFromEvent,
  workerStatusFromEvent,
} from "../src/worker-progress.js";
import { propertyOptions } from "./support/property.js";

function message(marker: string, data: Record<string, unknown>) {
  return {
    type: "item.completed",
    item: { type: "agent_message", text: `${marker} ${JSON.stringify(data)}` },
  };
}

const count = fc.integer({ min: 0, max: Number.MAX_SAFE_INTEGER });
const scanPhase = fc.constantFrom(
  "preflight",
  "threat_model",
  "discovery",
  "validation",
  "attack_path",
  "reporting",
);
const workerPhase = fc.constantFrom(
  "ranking",
  "file_review",
  "validation",
  "attack_path",
);

test("preserves ordered counts through maximum safe totals", () => {
  fc.assert(
    fc.property(count, count, scanPhase, workerPhase, (a, b, phase, worker) => {
      const completed = Math.min(a, b);
      const total = Math.max(a, b);
      const progress = { phase, filesCompleted: completed, filesTotal: total };
      const dispatch = { phase: worker, planned: total, started: completed };
      expect(
        scanProgressUpdatesFromEvent(
          message("CODEX_SECURITY_SCAN_PROGRESS", progress),
        ),
      ).toEqual([progress]);
      expect(
        workerStatusFromEvent(
          message("CODEX_SECURITY_WORKER_STATUS", dispatch),
        ),
      ).toEqual({ kind: "dispatch", ...dispatch });
    }),
    {
      ...propertyOptions,
      examples: [
        [0, 0, "preflight", "ranking"],
        [
          Number.MAX_SAFE_INTEGER,
          Number.MAX_SAFE_INTEGER,
          "reporting",
          "validation",
        ],
      ],
    },
  );
});

test.each([
  [-1, 1],
  [0.5, 1],
  [0, 0.5],
  [0, Number.MAX_SAFE_INTEGER + 1],
  [2, 1],
  [null, 1],
  [0, null],
  ["1", 1],
  [1, "1"],
] as const)(
  "rejects invalid progress and dispatch counts %j of %j",
  (completed, total) => {
    expect(
      scanProgressUpdatesFromEvent(
        message("CODEX_SECURITY_SCAN_PROGRESS", {
          phase: "discovery",
          filesCompleted: completed,
          filesTotal: total,
        }),
      ),
    ).toEqual([]);
    expect(
      workerStatusFromEvent(
        message("CODEX_SECURITY_WORKER_STATUS", {
          phase: "ranking",
          started: completed,
          planned: total,
        }),
      ),
    ).toBeNull();
  },
);
