// Compare repeated invocations of the same cases. A quick incorrect answer or
// failed process contributes to the counts, never to the successful latency.
import { readFile, realpath } from "node:fs/promises";
import { join } from "node:path";

const usage =
  "Usage: node compare-times.mjs BASE_DIR [BASE_DIR ...] -- CANDIDATE_DIR [CANDIDATE_DIR ...]";
const args = process.argv.slice(2);
if (args.length === 1 && args[0] === "--help") {
  console.log(usage);
  process.exit(0);
}
const split = args.indexOf("--");
if (split < 1 || split === args.length - 1 || args.lastIndexOf("--") !== split)
  throw Error(usage);

const inputs = new Map();
async function collect(dirs) {
  const byCase = new Map();
  const seen = new Set();
  for (const dir of dirs) {
    const file = await realpath(join(dir, "results.json"));
    if (seen.has(file)) throw Error(`Repeated run in ${dir}`);
    seen.add(file);
    const { timing, results } = JSON.parse(await readFile(file, "utf8"));
    if (timing !== "invocation" || !results?.length)
      throw Error(`Expected a timed upstream run in ${dir}`);
    for (const row of results) {
      const { id, sourceSha, promptSha256, status, elapsedMs } = row;
      if (!["passed", "grade_error", "execution_error"].includes(status))
        throw Error(`Unexpected status for ${id} in ${dir}`);
      // A preparation failure can precede both hashes. Count it, but never
      // infer a matching input or a latency sample from it.
      if (sourceSha && promptSha256) {
        const prior = inputs.get(id);
        if (
          prior &&
          (prior.sourceSha !== sourceSha || prior.promptSha256 !== promptSha256)
        )
          throw Error(`Different source or question for ${id} in ${dir}`);
        inputs.set(id, { sourceSha, promptSha256 });
      } else if (status !== "execution_error") {
        throw Error(`Missing source or question for ${id} in ${dir}`);
      }
      if (
        (status === "passed" && !row.grade?.pass) ||
        (status !== "execution_error" &&
          (!Number.isFinite(elapsedMs) || elapsedMs < 0))
      )
        throw Error(`Invalid timed result for ${id} in ${dir}`);
      if (!byCase.has(id)) byCase.set(id, []);
      byCase.get(id).push(row);
    }
  }
  return byCase;
}

function median(rows) {
  const times = rows.map((r) => r.elapsedMs).sort((a, b) => a - b);
  const middle = Math.floor(times.length / 2);
  return !times.length
    ? null
    : times.length % 2
      ? times[middle]
      : (times[middle - 1] + times[middle]) / 2;
}

function summarize(rows) {
  const passed = rows.filter((r) => r.status === "passed");
  const rightVerdict = rows.filter(
    ({ status, grade }) =>
      status !== "execution_error" &&
      (grade?.verdictCorrect ??
        (grade?.verdictLabelCorrect || grade?.callerVerdictVersionCorrect)),
  );
  const rightCaller = rightVerdict.filter(
    ({ grade }) =>
      grade.callerVerdictVersionCorrect ??
      (grade.callerCorrect && grade.versionCorrect),
  );
  return {
    attempts: rows.length,
    passed: passed.length,
    verdictCorrect: rightVerdict.length,
    callerVerdictVersionCorrect: rightCaller.length,
    gradeErrors: rows.filter((r) => r.status === "grade_error").length,
    executionErrors: rows.filter((r) => r.status === "execution_error").length,
    medianPassedMs: median(passed),
    medianCallerVerdictVersionMs: median(rightCaller),
  };
}

function ratio(before, after) {
  return before && after ? before / after : null;
}

const first = await collect(args.slice(0, split));
const second = await collect(args.slice(split + 1));
const ids = new Set([...first.keys(), ...second.keys()]);
const comparison = [...ids].map((id) => {
  if (!first.has(id) || !second.has(id))
    throw Error(`Missing comparison for ${id}`);
  const baseline = summarize(first.get(id));
  const candidate = summarize(second.get(id));
  return {
    id,
    ...inputs.get(id),
    baseline,
    candidate,
    speedup: ratio(baseline.medianPassedMs, candidate.medianPassedMs),
    callerVerdictVersionSpeedup: ratio(
      baseline.medianCallerVerdictVersionMs,
      candidate.medianCallerVerdictVersionMs,
    ),
  };
});
console.log(JSON.stringify(comparison, null, 2));
