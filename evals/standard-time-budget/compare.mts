import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { isValidAttempt, validateExperiment } from "./experiment.mts";
import type { SummaryRecord, Variant } from "./experiment.mts";
import type { Fixture, SourceCase } from "./fixtures.mts";
import { gradeResult } from "./grade.mts";
import { summarizeExperiment } from "./summary.mts";

function load(directory: string) {
  const read = (path: string) =>
    JSON.parse(readFileSync(join(directory, path), "utf8"));
  const saved = read("experiment.json");
  const config = validateExperiment(saved);
  const { source, evaluator, reasoningEffort } = saved;
  const fixture: Fixture = read("fixture.json");
  const files = new Map(
    Object.entries(fixture.files).map(([path, text]) => [
      path,
      hash("sha256", text),
    ]),
  );
  assert.deepEqual(Object.fromEntries(files), source, "Fixture hashes changed");

  function index(cases: SourceCase[]) {
    const byId = new Map<string, object>();
    for (const { id, path, line, endLine, cwes } of cases) {
      assert(!byId.has(id), `Duplicate case: ${id}`);
      const hash = files.get(path);
      assert(hash, `Missing source file for ${id}`);
      byId.set(id, [path, hash, line, endLine ?? line, new Set(cwes)]);
    }
    return byId;
  }

  const attempts: unknown = read("runs.json");
  assert(Array.isArray(attempts), "Expected attempts in runs.json");
  const runs = attempts.map((run: unknown): SummaryRecord => {
    assert(isValidAttempt(run, config.pairs), "Invalid attempt in runs.json");
    const budget = run.variant === "baseline" ? null : config.budgetMinutes;
    assert(
      run.reasoningEffort === reasoningEffort &&
        (run.advisoryBudgetMinutes === undefined ||
          run.advisoryBudgetMinutes === budget),
      `Attempt settings differ from experiment.json: ${run.pair}/${run.variant}`,
    );
    const { pair, variant, usage, elapsedMs = null } = run;
    assert(
      elapsedMs === null ||
        (typeof elapsedMs === "number" &&
          Number.isFinite(elapsedMs) &&
          elapsedMs >= 0),
      `Invalid elapsedMs for ${pair}/${variant}`,
    );
    const metadata = { pair, variant, usage, elapsedMs };
    const regrade = () =>
      gradeResult(read(`pair-${pair}-${variant}/result.json`), fixture);
    if (run.status === "failed") {
      assert(typeof run.error === "string", "Missing attempt error");
      // Delivery counts the same regraded corpus even when no report survived.
      return {
        ...metadata,
        status: "failed",
        expectedCount: fixture.positives.length,
        error: run.error,
        report: run.report ? regrade() : undefined,
      };
    }
    return { ...metadata, status: "completed", report: regrade() };
  });
  return {
    settings: {
      ...config,
      reasoningEffort: reasoningEffort ?? null,
      fixturesSha256: evaluator?.["fixtures.mts"] ?? null,
      originalGraderSha256: evaluator?.["grade.mts"] ?? null,
    },
    files,
    positives: index(fixture.positives),
    controls: index(fixture.controls),
    runs,
    ...summarizeExperiment(runs, config.pairs),
  };
}

function diff<T>(before: Map<string, T>, after: Map<string, T>) {
  const comparable: string[] = [];
  const changed: string[] = [];
  const removed: string[] = [];
  for (const [id, value] of before) {
    if (!after.has(id)) removed.push(id);
    else if (isDeepStrictEqual(value, after.get(id))) comparable.push(id);
    else changed.push(id);
  }
  const added = [...after.keys()].filter((id) => !before.has(id));
  return { comparable, added, removed, changed };
}

const directories = process.argv.slice(2);
if (directories.length !== 2 || directories.includes(""))
  throw new Error("Usage: compare.mts <reference-run-dir> <candidate-run-dir>");
const [reference, candidate] = directories.map(load);
const positives = diff(reference.positives, candidate.positives);
const controls = diff(reference.controls, candidate.controls);
const sharedControls = new Set(controls.comparable);

function summarize(run: typeof reference, variant: Variant) {
  const summary = run.arms[variant];
  const { completed } = summary;
  const found = new Map(positives.comparable.map((id) => [id, 0]));
  const failures = [];
  const comparableHitsPerRun = [];
  let total = 0;
  let controlFindings = 0;
  for (const { variant: arm, pair, status, report, error } of run.runs) {
    if (arm !== variant) continue;
    if (status === "failed") {
      failures.push({ pair, error });
      continue;
    }
    const hits = report.matchedIds.filter((id) => found.has(id));
    for (const id of hits) found.set(id, found.get(id)! + 1);
    total += hits.length;
    comparableHitsPerRun.push({ pair, hits: hits.length });
    for (const { controlIds } of report.safeControlDetails) {
      if (controlIds.some((id) => sharedControls.has(id))) controlFindings++;
    }
  }
  const expected = found.size * completed;
  const caseRecall = Object.fromEntries(
    [...found].map(([id, count]) => [id, completed ? count / completed : null]),
  );
  return {
    ...summary,
    missing: run.progress.missingResults[variant],
    failures,
    comparableHitsPerRun,
    caseRecall,
    comparableRecall: expected ? total / expected : null,
    comparableSafeControlFindings:
      sharedControls.size && completed ? controlFindings : null,
  };
}

function compare(variant: Variant) {
  const before = summarize(reference, variant);
  const after = summarize(candidate, variant);
  const base = before.comparableRecall;
  const next = after.comparableRecall;
  return {
    reference: before,
    candidate: after,
    comparableRecallDelta: base === null || next === null ? null : next - base,
  };
}
const report = {
  graderSha256: hash(
    "sha256",
    readFileSync(new URL("./grade.mts", import.meta.url)),
  ),
  reference: reference.settings,
  candidate: candidate.settings,
  corpus: {
    positives,
    controls,
    sourceFiles: diff(reference.files, candidate.files),
  },
  arms: { baseline: compare("baseline"), "time-aware": compare("time-aware") },
};
console.log(JSON.stringify(report, null, 2));
