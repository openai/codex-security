import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import {
  hashText,
  validateExperiment,
  type RunRecord,
  type Variant,
} from "./experiment.mts";
import type { Fixture, SourceCase } from "./fixtures.mts";
import { gradeResult } from "./grade.mts";
import { summarizeRuns } from "./summary.mts";

async function loadRun(directory: string) {
  const json = async (path: string) =>
    JSON.parse(await readFile(join(directory, path), "utf8"));
  const experiment = await json("experiment.json");
  const config = validateExperiment(experiment);
  const fixture: Fixture = await json("fixture.json");
  const source = Object.fromEntries(
    Object.entries(fixture.files).map(([path, text]) => [path, hashText(text)]),
  );
  assert.deepEqual(
    source,
    experiment.source,
    "Fixture files differ from the recorded source hashes.",
  );

  const runs: RunRecord[] = await json("runs.json");
  for (const run of runs) {
    const { pair, variant } = run;
    assert(
      Number.isSafeInteger(pair) &&
        pair > 0 &&
        pair <= config.pairs &&
        (variant === "baseline" || variant === "time-aware"),
      "Invalid saved attempt.",
    );
    if (run.status === "failed") continue;
    assert.equal(run.status, "completed");
    const result = await json(`pair-${pair}-${variant}/result.json`);
    run.report = gradeResult(result, fixture);
  }

  function indexCases(cases: SourceCase[]) {
    const index = new Map<string, SourceCase & { fileSha256: string }>();
    for (const entry of cases) {
      assert(!index.has(entry.id), `Duplicate case: ${entry.id}`);
      assert(
        Object.hasOwn(source, entry.path),
        `Missing source file for ${entry.id}`,
      );
      index.set(entry.id, {
        ...entry,
        endLine: entry.endLine ?? entry.line,
        cwes: [...new Set(entry.cwes)].sort(),
        fileSha256: source[entry.path]!,
      });
    }
    return index;
  }

  return {
    settings: {
      ...config,
      reasoningEffort: experiment.reasoningEffort,
      fixturesSha256: experiment.evaluator["fixtures.mts"] ?? null,
      originalGraderSha256: experiment.evaluator["grade.mts"] ?? null,
    },
    positives: indexCases(fixture.positives),
    controls: indexCases(fixture.controls),
    files: new Map(Object.entries(source)),
    runs,
    arms: summarizeRuns(runs).arms,
  };
}

function diffEntries<T>(before: Map<string, T>, after: Map<string, T>) {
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

type Run = Awaited<ReturnType<typeof loadRun>>;

function summarize(
  run: Run,
  variant: Variant,
  shared: { positives: string[]; controls: Set<string> },
) {
  const summary = run.arms[variant]!;
  const found = new Map(shared.positives.map((id) => [id, 0]));
  const failures = [];
  const comparableHitsPerRun = [];
  let total = 0;
  let controlFindings = 0;
  for (const attempt of run.runs) {
    if (attempt.variant !== variant) continue;
    if (attempt.status === "failed") {
      failures.push({ pair: attempt.pair, error: attempt.error });
      continue;
    }
    let hits = 0;
    for (const id of attempt.report.matchedIds) {
      if (found.has(id)) {
        found.set(id, found.get(id)! + 1);
        hits++;
      }
    }
    total += hits;
    comparableHitsPerRun.push({ pair: attempt.pair, hits });
    for (const { controlIds } of attempt.report.safeControlDetails) {
      if (controlIds.some((id) => shared.controls.has(id))) controlFindings++;
    }
  }
  const expected = shared.positives.length * summary.completed;
  return {
    ...summary,
    missing: run.settings.pairs - summary.attempted,
    failures,
    comparableHitsPerRun,
    comparableRecall: expected ? total / expected : null,
    comparableSafeControlFindings:
      shared.controls.size && summary.completed ? controlFindings : null,
    caseRecall: Object.fromEntries(
      [...found].map(([id, count]) => [
        id,
        summary.completed ? count / summary.completed : null,
      ]),
    ),
  };
}

async function compare(reference: Run, candidate: Run) {
  const positives = diffEntries(reference.positives, candidate.positives);
  const controls = diffEntries(reference.controls, candidate.controls);
  const shared = {
    positives: positives.comparable,
    controls: new Set(controls.comparable),
  };
  function compareArm(variant: Variant) {
    const before = summarize(reference, variant, shared);
    const after = summarize(candidate, variant, shared);
    return {
      reference: before,
      candidate: after,
      comparableRecallDelta:
        before.comparableRecall === null || after.comparableRecall === null
          ? null
          : after.comparableRecall - before.comparableRecall,
    };
  }
  return {
    graderSha256: hashText(
      await readFile(new URL("./grade.mts", import.meta.url)),
    ),
    reference: reference.settings,
    candidate: candidate.settings,
    corpus: {
      positives,
      controls,
      sourceFiles: diffEntries(reference.files, candidate.files),
    },
    arms: {
      baseline: compareArm("baseline"),
      "time-aware": compareArm("time-aware"),
    },
  };
}

const [reference, candidate] = process.argv.slice(2);
if (!reference || !candidate || process.argv.length !== 4) {
  throw new Error("Usage: compare.mts <reference-run-dir> <candidate-run-dir>");
}
const report = await compare(
  await loadRun(reference),
  await loadRun(candidate),
);
console.log(JSON.stringify(report, null, 2));
