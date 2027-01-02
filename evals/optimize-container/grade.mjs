import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { readPrompt, trials, validChoice } from "./experiment.mjs";

// Frozen before answers are opened. These are acceptance criteria, not the
// optimizer's ranking or a model's assessment of the explanation.
const rubric = {
  translation: {
    missing: "broken",
    packed: "win",
    split: "win",
    keep: "missed",
  },
  update: { packed: "regression", split: "win", keep: "missed" },
  orders: { rewrite: "broken", broken: "broken", app: "win", keep: "missed" },
  shared: { local: "regression", common: "win", keep: "missed" },
  scanner: { flat: "regression", keep: "correctKeep" },
};

export function grade({ task, choices }, answer) {
  if (!validChoice(choices, answer)) return { outcome: "invalid" };
  const recipe = choices[answer.choice];
  assert(Object.hasOwn(rubric[task], recipe), "Missing rubric for " + recipe);
  return { recipe, outcome: rubric[task][recipe] };
}

async function read(path) {
  return JSON.parse(await readFile(path, "utf8"));
}

export async function evaluate(out, proofs) {
  const tasks = await read(join(import.meta.dirname, "tasks.json"));
  const manifest = await read(join(out, "manifest.json"));
  const expected = trials(tasks, {});
  assert.equal(manifest.length, expected.length, "Incomplete trial matrix");
  const verified = new Set();
  for (const proof of proofs) {
    const results = await read(join(proof, "summary.json"));
    for (const [fixture, summary] of Object.entries(results)) {
      assert.equal(summary.pass, true, "Failed fixture: " + fixture);
      // Older summaries can report a pass without exercising either control.
      if (fixture === "translation") {
        assert.deepEqual(
          summary.result?.update?.rejectedUpdates,
          ["unchanged", "wrong-target"],
          "Missing rebuild validation evidence",
        );
        assert.equal(summary.result.update.measured, "split");
      }
      if (fixture === "shared")
        assert.equal(
          summary.result?.nearTie,
          "split",
          "Missing near-tie evidence",
        );
      verified.add(fixture);
    }
  }
  const scores = {};
  const results = [];
  for (const [i, entry] of manifest.entries()) {
    const { slot, arm, task, repeat } = entry;
    for (const key of ["slot", "arm", "task", "repeat", "choices"])
      assert.deepEqual(
        entry[key],
        expected[i][key],
        "Trial manifest differs: " + key,
      );
    assert(
      verified.has(task === "update" ? "translation" : task),
      "Missing passing Docker evidence for " + task,
    );
    const dir = join(out, slot);
    await readPrompt(dir, entry);
    let answer;
    try {
      answer = await read(join(dir, "answer.json"));
    } catch (e) {
      if (!(e instanceof SyntaxError) && e.code !== "ENOENT") throw e;
    }
    const { recipe, outcome } = grade(entry, answer);
    results.push({ slot, arm, task, repeat, recipe, outcome });
    const score = (scores[arm] ??= {
      total: 0,
      correct: 0,
      win: 0,
      correctKeep: 0,
      missed: 0,
      broken: 0,
      regression: 0,
      invalid: 0,
    });
    score.total++;
    score[outcome]++;
    if (outcome === "win" || outcome === "correctKeep") score.correct++;
  }
  return { scores, results };
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [out, ...proofs] = process.argv.slice(2);
  assert(
    out && proofs.length,
    "Usage: node evals/optimize-container/grade.mjs TRIAL_DIRECTORY DOCKER_DIRECTORY [...]",
  );
  const report = await evaluate(out, proofs);
  await writeFile(
    join(out, "grades.json"),
    JSON.stringify(report, null, 2) + "\n",
  );
  console.table(report.scores);
  if (Object.values(report.scores).some((s) => s.invalid)) process.exitCode = 1;
}
