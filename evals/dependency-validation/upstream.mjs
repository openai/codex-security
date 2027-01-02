import { materialize } from "./upstream/assets.mts";
import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { invokeCli, runPaths, startRun, writeCliLogs } from "./cli.mjs";
import {
  commitFixture,
  jsonFile,
  retainCliReport,
  saveResults,
  sha256,
} from "./fixtures.mjs";
import { cases } from "./upstream/cases.mjs";
import { gradeSnapshot, validateSnapshot } from "./upstream/grade.mjs";

const usage = `Usage: node upstream.mjs --cache DIR [--suite mailparser|pillow|backstage|thumbor|zulip] [--case ID]
       (--prepare-only | --cli PATH [--hosted] | --skill-baseline | --grade-existing RESULTS_DIR [--hosted]) [--jobs N] [--model MODEL] [--out NEW_DIR]
       For --skill-baseline, append -- COMMAND [ARG...] to evaluate a local adapter.
Fetch verified public inputs using: node upstream/assets.mts fetch CACHE`;
const separator = process.argv.indexOf("--", 2);
const adapter = separator < 0 ? [] : process.argv.slice(separator + 1);
const { values } = parseArgs({
  args: process.argv.slice(2, separator < 0 ? undefined : separator),
  options: {
    cache: { type: "string" },
    suite: { type: "string" },
    case: { type: "string" },
    cli: { type: "string" },
    hosted: { type: "boolean", default: false },
    jobs: { type: "string", default: "1" },
    "skill-baseline": { type: "boolean" },
    out: { type: "string" },
    model: { type: "string" },
    "prepare-only": { type: "boolean" },
    "grade-existing": { type: "string" },
    help: { type: "boolean", short: "h" },
  },
});
if (values.help) {
  console.log(usage + "\nCases: " + cases.map((c) => c.id).join(", "));
  process.exit(0);
}
const jobs = Number(values.jobs);
const prepare = values["prepare-only"];
const skill = values["skill-baseline"];
const existing = values["grade-existing"];
if (
  !Number.isSafeInteger(jobs) ||
  jobs < 1 ||
  (separator >= 0 && (!adapter.length || !skill || values.model)) ||
  !values.cache ||
  (values.hosted && !values.cli && !existing) ||
  [prepare, values.cli, skill, existing].filter(Boolean).length !== 1
)
  throw Error(usage);
const selected = cases.filter(
  (c) =>
    (!values.suite || c.suite === values.suite) &&
    (!values.case || c.id === values.case),
);
if (!selected.length) throw Error(usage);
const { cli, cache, out } = await runPaths(values, "upstream-results-");
const signal = startRun(out);
const results = [];

// Only time the investigator, including its process startup and response.
// Keep the question identity and duration even when the invocation fails.
async function timedInvocation(result, question, invoke) {
  result.promptSha256 = sha256(question);
  const start = performance.now();
  try {
    return await invoke();
  } finally {
    result.elapsedMs = Math.round(performance.now() - start);
  }
}
async function runCase(scenario, runSkill) {
  const dest = join(out, scenario.id);
  await mkdir(dest, { mode: 0o700 });
  const scratch = await mkdtemp(join(tmpdir(), "upstream-eval-"));
  const result = {
    id: scenario.id,
    suite: scenario.suite,
    cve: scenario.cve,
    upstreamRevision: scenario.revision,
  };
  try {
    const repo = await materialize(cache, join(scratch, "tree"), scenario);
    const sha = commitFixture(repo);
    result.sourceSha = sha;
    result.evidence = validateSnapshot(scenario, repo, sha);
    function gradeReport(report) {
      result.status = "grade_error";
      result.grade = gradeSnapshot(report, scenario, repo, sha, {
        hosted: values.hosted,
      });
    }
    if (existing) {
      result.status = "grade_error";
      const original = join(existing, scenario.id, "report.json");
      gradeReport(JSON.parse(await readFile(original, "utf8")));
    } else if (runSkill) {
      const { runBaseline } = await import("./upstream/skill-baseline.mjs");
      const { answer, grade, usage } = await runBaseline(
        (cwd, prompt, schema) =>
          timedInvocation(result, prompt, () => runSkill(cwd, prompt, schema)),
        scenario,
        repo,
        sha,
      );
      Object.assign(result, {
        grade,
        usage,
        evaluator: adapter.length ? "adapter" : "attack-path-analysis",
      });
      await jsonFile(join(dest, "answer.json"), answer);
    } else if (cli && values.hosted) {
      const { runHosted } = await import("./upstream/hosted.mjs");
      const start = performance.now();
      const { report, usage } = await runHosted({
        cli,
        repo,
        scratch,
        cve: scenario.cve,
        callerScope: scenario.callerScope,
        signal,
        model: values.model,
      });
      result.elapsedMs = Math.round(performance.now() - start);
      result.usage = usage;
      await jsonFile(join(dest, "report.json"), report);
      gradeReport(report);
    } else if (cli) {
      const config = join(scratch, "scope.json");
      await jsonFile(config, {
        validation: { scope: { instructions: scenario.callerScope } },
      });
      const reportFile = join(scratch, "answer.json");
      const args = [
        "validate",
        scenario.cve,
        "--config",
        config,
        "--cyber-access-program",
        "daybreak_blue",
        "--report-file",
        reportFile,
        "--format",
        "json",
      ];
      if (values.model) args.push("--model", values.model);
      const proc = await timedInvocation(
        result,
        JSON.stringify([scenario.cve, scenario.callerScope]),
        () => invokeCli(cli, repo, args, { signal }),
      );
      await writeCliLogs(dest, proc);
      const report = await retainCliReport(dest, reportFile, proc, result);
      if (report !== undefined) gradeReport(report);
    } else result.status = "prepared";
    if (result.grade)
      result.status = result.grade.pass ? "passed" : "grade_error";
  } catch (error) {
    result.status ??= "execution_error";
    result.error = error.message;
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
  console.log(scenario.id + ": " + result.status);
  return result;
}
async function runSelected(runSkill) {
  const mode = values.hosted
    ? "hosted"
    : skill
      ? "skill"
      : prepare
        ? "prepare"
        : "cli";
  const queue = selected.entries();
  let saved = Promise.resolve();
  async function worker() {
    for (const [index, scenario] of queue) {
      if (signal.aborted) return;
      results[index] = await runCase(scenario, runSkill);
      saved = saved.then(() =>
        saveResults(out, {
          model: values.model ?? null,
          mode,
          ...((cli && !values.hosted) || skill ? { timing: "invocation" } : {}),
          results: results.filter(Boolean),
        }),
      );
      await saved;
    }
  }
  await Promise.all(
    Array.from({ length: Math.min(jobs, selected.length) }, worker),
  );
}
if (adapter.length) {
  const { runAdapter } = await import("./upstream/adapter.mjs");
  await runSelected((repo, prompt) =>
    runAdapter(adapter, repo, prompt, signal),
  );
} else if (skill) {
  const { withModel } = await import("./model.mts");
  await withModel(values.model, (state) => runSelected(state.run));
} else {
  await runSelected();
}
const expected = prepare ? "prepared" : "passed";
if (selected.some((_, i) => results[i]?.status !== expected))
  process.exitCode ||= 1;
