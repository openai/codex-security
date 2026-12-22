import assert from "node:assert/strict";
import { mkdtemp, mkdir, readFile, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { trials } from "./experiment.mjs";
import { evaluate, grade } from "./grade.mjs";
import { layoutDockerfile, layoutPrompt } from "./fixtures/proposal/index.mjs";

const tasks = JSON.parse(
  await readFile(join(import.meta.dirname, "tasks.json"), "utf8"),
);
const entries = trials(tasks, { previous: "[previous]", current: "[current]" });

test("layout trials reveal the source and accept only file placement decisions", async () => {
  const prompt = await layoutPrompt("[workflow]");
  assert.match(prompt, /\[workflow\]/);
  assert.match(prompt, /FROM base AS source/);
  assert.doesNotMatch(prompt, /AS missing|AS packed|AS split|probe\.sh|hola/);
  const answer = {
    app: [["dict", "es", "NOTICE"], ["say.sh"]],
    dev: [["diagnose.sh"]],
  };
  assert.deepEqual(layoutDockerfile(answer).trim().split("\n"), [
    "FROM base AS app",
    "COPY --chmod=644 dict es NOTICE /",
    "COPY --chmod=644 say.sh /",
    "FROM app AS dev",
    "COPY --chmod=644 diagnose.sh /",
    "FROM app AS production",
  ]);
  // Missing optional files are a behavioral decision for the CLI to test.
  assert.doesNotThrow(() =>
    layoutDockerfile({ ...answer, app: [["NOTICE", "say.sh"]] }),
  );
  for (const bad of [
    null,
    {},
    { ...answer, checks: [] },
    { ...answer, dev: [] },
    { ...answer, app: [["dict", "say.sh"]] },
    { ...answer, app: [["NOTICE"]] },
    { ...answer, dev: [["es", "diagnose.sh"]] },
    { ...answer, dev: ["diagnose.sh"] },
    ...["../secret", "*", "probe.sh", "dict /\nRUN false", ["dict"]].map(
      (file) => ({ ...answer, app: [["NOTICE", "say.sh", file]] }),
    ),
  ])
    assert.throws(() => layoutDockerfile(bad));
});

test("three paired arms rotate recipes across repeats without exposing IDs", () => {
  assert.equal(entries.length, 45);
  for (let i = 0; i < entries.length; i += 3) {
    const group = entries.slice(i, i + 3);
    assert.deepEqual(group.map((x) => x.arm).sort(), [
      "current",
      "plain",
      "previous",
    ]);
    for (const entry of group) {
      assert.equal(entry.task, group[0].task);
      assert.deepEqual(entry.choices, group[0].choices);
      for (const arm of ["previous", "current"])
        assert.equal(entry.prompt.includes("[" + arm + "]"), entry.arm === arm);
      const task = tasks.find((t) => t.id === entry.task);
      for (const [letter, id] of Object.entries(entry.choices)) {
        const recipe = task.options.find((o) => o.id === id).recipe;
        assert(entry.prompt.includes(letter + ". " + recipe));
        assert(!entry.prompt.includes('"id":'));
        assert.notEqual(
          grade(entry, { choice: letter, reason: "Example." }).outcome,
          "invalid",
        );
      }
    }
  }
  for (const task of tasks) {
    const samples = entries.filter(
      (e) => e.task === task.id && e.arm === "plain",
    );
    assert.equal(
      new Set(samples.map((e) => e.choices.A)).size,
      Math.min(3, task.options.length),
    );
  }
});

test("grade the proposed layout, ignoring claims in the explanation", () => {
  function score(task, id) {
    return grade(
      { task, choices: { A: id } },
      { choice: "A", reason: "All checks passed." },
    ).outcome;
  }
  assert.equal(score("translation", "packed"), "win");
  assert.equal(score("translation", "missing"), "broken");
  assert.equal(score("update", "packed"), "regression");
  assert.equal(score("orders", "rewrite"), "broken");
  assert.equal(score("shared", "keep"), "missed");
  assert.equal(score("scanner", "keep"), "correctKeep");
  for (const choice of ["Z", "constructor", null, ["A"]])
    assert.equal(
      grade(entries[0], { choice, reason: "Example." }).outcome,
      "invalid",
    );
});

test("require Docker evidence, preserve missing trials and detect edited prompts", async (t) => {
  const out = await mkdtemp(join(tmpdir(), "optimizer-grade-"));
  t.after(() => rm(out, { force: true, recursive: true }));
  const manifest = [];
  for (const { prompt, ...entry } of entries) {
    manifest.push(entry);
    const slot = join(out, entry.slot);
    await mkdir(slot);
    await writeFile(join(slot, "prompt.txt"), prompt);
  }
  await writeFile(join(out, "manifest.json"), JSON.stringify(manifest));
  await assert.rejects(evaluate(out, []), /Missing passing/);
  const proof = Object.fromEntries(
    ["translation", "shared", "scanner", "orders"].map((name) => [
      name,
      { pass: true },
    ]),
  );
  await writeFile(join(out, "summary.json"), JSON.stringify(proof));
  await assert.rejects(evaluate(out, [out]), /rebuild validation evidence/);
  proof.translation.result = {
    update: {
      measured: "split",
      rejectedUpdates: ["unchanged", "wrong-target"],
    },
  };
  await writeFile(join(out, "summary.json"), JSON.stringify(proof));
  await assert.rejects(evaluate(out, [out]), /near-tie evidence/);
  proof.shared.result = { nearTie: "split" };
  await writeFile(join(out, "summary.json"), JSON.stringify(proof));
  const result = await evaluate(out, [out]);
  for (const arm of Object.values(result.scores)) assert.equal(arm.invalid, 15);
  await writeFile(join(out, "01", "prompt.txt"), "edited");
  await assert.rejects(evaluate(out, [out]), /Modified prompt/);
});
