import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { hashText, runComparison } from "./experiment.mts";
import { createFixture, type Fixture, type SourceCase } from "./fixtures.mts";
import { gradeResult } from "./grade.mts";

const diagnostic = "Failed in /synthetic/run-2";

async function save(directory: string, fixture: Fixture, found: SourceCase[]) {
  const json = (file: string, value: unknown) =>
    writeFile(join(directory, file), JSON.stringify(value));
  const source = Object.fromEntries(
    Object.entries(fixture.files).map(([path, text]) => [path, hashText(text)]),
  );
  const config = { model: "synthetic", pairs: 1, budgetMinutes: 5 };
  const findings = found.map(({ id, path, line, cwes }) => ({
    title: id,
    taxonomy: { cwe: [cwes[0]!] },
    locations: [{ path, startLine: line, role: "root_control" }],
    codeEvidence: [
      {
        path,
        startLine: line,
        code: fixture.files[path]!.split("\n")[line - 1]!,
      },
    ],
  }));
  const runs = await runComparison({
    config,
    prepared: { fixture, repo: directory, runtime: directory },
    run: async (_, { variant }) => {
      if (variant === "time-aware") throw new Error(diagnostic);
      // Simulate a historical grader that missed the supplied findings.
      return {
        semanticResult: { findings },
        report: gradeResult({ findings: [] }, fixture),
      };
    },
  });
  await mkdir(join(directory, "pair-1-baseline"), { recursive: true });
  await json("experiment.json", { ...config, pairs: 2, evaluator: {}, source });
  await json("fixture.json", fixture);
  await json("runs.json", runs);
  await json("pair-1-baseline/result.json", { findings });
}

test("release comparison regrades saved findings and detects a decline masked by added cases", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "comparison-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const reference = join(root, "reference");
  const candidate = join(root, "candidate");
  const compare = () =>
    JSON.parse(
      execFileSync(
        process.execPath,
        [
          "--experimental-strip-types",
          join(import.meta.dirname, "compare.mts"),
          reference,
          candidate,
        ],
        { encoding: "utf8" },
      ),
    );

  const fixture = createFixture();
  fixture.positives = fixture.positives.slice(0, 7);
  const shared = fixture.positives.slice(0, 4);
  const added = fixture.positives.slice(4);
  const lost = shared[0]!;
  const controls = fixture.controls.slice(0, 1);
  const referenceFixture = { ...fixture, positives: shared, controls };
  const addedControls = fixture.controls.slice(1, 3);
  await save(reference, referenceFixture, [...shared.slice(0, 2), ...controls]);
  await save(candidate, fixture, [shared[1]!, ...added, ...addedControls]);
  const { arms, corpus } = compare();
  const { baseline } = arms;
  assert.equal(baseline.reference.meanRecall, 2 / 4);
  assert.equal(baseline.candidate.meanRecall, 4 / 7);
  assert.equal(baseline.comparableRecallDelta, -1 / 4);
  assert.deepEqual(baseline.candidate.comparableHitsPerRun, [
    { pair: 1, hits: 1 },
  ]);
  assert.equal(baseline.reference.caseRecall[lost.id], 1);
  assert.equal(baseline.candidate.caseRecall[lost.id], 0);
  assert.deepEqual(
    corpus.positives.added,
    added.map((c) => c.id),
  );
  assert.equal(baseline.candidate.usage.total_tokens, null);
  assert.equal(baseline.candidate.usage.missingUsageRuns, 1);
  assert.equal(baseline.reference.safeControlFindings, 1);
  assert.equal(baseline.candidate.safeControlFindings, 2);
  assert.equal(baseline.reference.comparableSafeControlFindings, 1);
  assert.equal(baseline.candidate.comparableSafeControlFindings, 0);
  assert.equal(
    arms["time-aware"].candidate.comparableSafeControlFindings,
    null,
  );
  assert.equal(arms["time-aware"].comparableRecallDelta, null);
  assert.equal(arms["time-aware"].reference.missing, 1);
  assert.deepEqual(arms["time-aware"].reference.failures, [
    { pair: 1, error: diagnostic },
  ]);

  fixture.files[lost.path] += "\n";
  shared[1]!.line++;
  shared[2]!.cwes = ["CWE-20"];
  fixture.positives = shared.slice(0, 3);
  await save(candidate, fixture, []);
  const changed = compare();
  assert.deepEqual(
    changed.corpus.positives.changed,
    fixture.positives.map((c) => c.id),
  );
  assert.deepEqual(changed.corpus.positives.removed, [shared[3]!.id]);
  assert.equal(changed.arms.baseline.comparableRecallDelta, null);
});
