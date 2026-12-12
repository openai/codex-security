import assert from "node:assert/strict";
import test from "node:test";
import { checkRuntime } from "./runtime-check.mts";

const plan = { runtimeVersion: "1", model: "model-a", reasoningEffort: "high" };
const turn = { model: "model-a", reasoningEffort: "high" };
const main = { delegated: false, cliVersion: "1", turns: [turn] };

test("a matching retry cannot hide earlier settings changes or unknowns", () => {
  const worker = {
    delegated: true,
    cliVersion: "2",
    turns: [turn, { model: null, reasoningEffort: "medium" }, turn],
  };
  const attempts = [
    { status: "failed", sessions: [main, worker] },
    { status: "completed", sessions: [main] },
  ];
  assert.deepEqual(checkRuntime(plan, attempts), [
    {
      missing: ["sessions[1].turns[1].model"],
      differences: [
        { field: "sessions[1].cliVersion", expected: "1", observed: "2" },
        {
          field: "sessions[1].turns[1].reasoningEffort",
          expected: "high",
          observed: "medium",
        },
      ],
    },
    { missing: [], differences: [] },
  ]);
});

test("missing sessions and workers without a main session leave gaps", () => {
  const worker = { delegated: true, cliVersion: null, turns: [] };
  const results = checkRuntime(plan, [
    {},
    { sessions: [] },
    { sessions: [worker] },
  ]);
  assert.deepEqual(
    results.map((result) => result.missing),
    [
      ["main session"],
      ["main session"],
      ["main session", "sessions[0].cliVersion", "sessions[0].turns"],
    ],
  );
  assert.throws(() => checkRuntime(plan, []), /No attempts/);
  assert.throws(() => checkRuntime({ ...plan, model: "" }, [{}]), /Specify/);
});
