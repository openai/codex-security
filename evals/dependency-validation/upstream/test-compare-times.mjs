import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const script = join(import.meta.dirname, "compare-times.mjs");
function fixtures(t) {
  const root = mkdtempSync(join(tmpdir(), "compare-times-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  let n = 0;
  return (results, timing = "invocation") => {
    const dir = join(root, String(++n));
    mkdirSync(dir);
    writeFileSync(
      join(dir, "results.json"),
      JSON.stringify({ timing, results }),
    );
    return dir;
  };
}
const run = (...args) =>
  spawnSync(process.execPath, [script, ...args], { encoding: "utf8" });
const pass = {
  id: "thumbor-meta",
  sourceSha: "sha",
  promptSha256: "question",
  status: "passed",
  elapsedMs: 100,
  grade: {
    pass: true,
    verdictCorrect: true,
    callerCorrect: true,
    versionCorrect: true,
  },
};

test("compares only passing invocation medians and retains errors and verdict accuracy", (t) => {
  const save = fixtures(t);
  const proc = run(
    save([pass]),
    save([{ ...pass, elapsedMs: 300 }]),
    "--",
    save([pass]),
    save([
      {
        ...pass,
        status: "grade_error",
        elapsedMs: 1,
        grade: {
          pass: false,
          verdictLabelCorrect: true,
          callerCorrect: true,
          versionCorrect: true,
        },
      },
    ]),
    save([{ id: pass.id, status: "execution_error" }]),
  );
  assert.equal(proc.status, 0, proc.stderr);
  const [row] = JSON.parse(proc.stdout);
  assert.equal(row.baseline.medianPassedMs, 200);
  assert.deepEqual(row.candidate, {
    attempts: 3,
    passed: 1,
    verdictCorrect: 2,
    callerVerdictVersionCorrect: 2,
    medianCallerVerdictVersionMs: 50.5,
    gradeErrors: 1,
    executionErrors: 1,
    medianPassedMs: 100,
  });
  assert.equal(row.speedup, 2);
  assert.equal(row.callerVerdictVersionSpeedup, 200 / 50.5);
});

test("no speedup without a passing sample on each side", (t) => {
  const save = fixtures(t);
  const proc = run(
    save([pass]),
    "--",
    save([
      { ...pass, status: "execution_error", grade: undefined, elapsedMs: 1 },
    ]),
  );
  assert.equal(proc.status, 0, proc.stderr);
  const [row] = JSON.parse(proc.stdout);
  assert.equal(row.candidate.medianPassedMs, null);
  assert.equal(row.speedup, null);
});

test("rejects unmatched cases, snapshots, questions, and historical timings that included grading", (t) => {
  const save = fixtures(t);
  const baseline = save([pass]);
  assert.match(
    run(baseline, baseline + "/.", "--", baseline).stderr,
    /Repeated run/,
  );
  for (const other of [
    save([{ ...pass, id: "other" }]),
    save([{ ...pass, sourceSha: "other" }]),
    save([{ ...pass, promptSha256: "other" }]),
    save([pass], "legacy"),
  ]) {
    assert.notEqual(run(baseline, "--", other).status, 0);
  }
});

test("partial timing includes a matching finding even when the selected finding is wrong", (t) => {
  const save = fixtures(t);
  const dir = save([
    {
      ...pass,
      status: "grade_error",
      elapsedMs: 800,
      grade: {
        pass: false,
        verdictLabelCorrect: false,
        callerCorrect: false,
        versionCorrect: true,
        callerVerdictVersionCorrect: true,
      },
    },
  ]);
  const proc = run(dir, "--", dir);
  assert.equal(proc.status, 0, proc.stderr);
  const [row] = JSON.parse(proc.stdout);
  assert.equal(row.baseline.verdictCorrect, 1);
  assert.equal(row.baseline.medianCallerVerdictVersionMs, 800);
  assert.equal(row.baseline.medianPassedMs, null);
});
