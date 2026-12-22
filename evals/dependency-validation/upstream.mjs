import assert from "node:assert/strict";
import { materialize } from "./upstream/assets.mts";
import {
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { invokeCli, writeCliLogs } from "./cli.mjs";
import { commitFixture, jsonFile, sha256 } from "./fixtures.mjs";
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
if (
  !Number.isSafeInteger(jobs) ||
  jobs < 1 ||
  (separator >= 0 &&
    (!adapter.length || !values["skill-baseline"] || values.model)) ||
  !values.cache ||
  (values.hosted && !values.cli && !values["grade-existing"]) ||
  [
    values["prepare-only"],
    values.cli,
    values["skill-baseline"],
    values["grade-existing"],
  ].filter(Boolean).length !== 1
)
  throw Error(usage);
const selected = cases.filter(
  (c) =>
    (!values.suite || c.suite === values.suite) &&
    (!values.case || c.id === values.case),
);
if (!selected.length) throw Error(usage);
const cli = values.cli && (await realpath(resolve(values.cli)));
const cache = resolve(values.cache);
const out = values.out
  ? resolve(values.out)
  : await mkdtemp(join(tmpdir(), "upstream-results-"));
if (values.out) await mkdir(out, { mode: 0o700 });
const abort = new AbortController();
for (const signal of ["SIGINT", "SIGTERM"])
  process.once(signal, () => {
    process.exitCode = signal === "SIGINT" ? 130 : 143;
    abort.abort();
  });
const results = [];
let saved = Promise.resolve();
console.log("Results: " + out);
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
  const scratch = await mkdtemp(join(tmpdir(), "upstream-eval-"));
  const dest = join(out, scenario.id);
  await mkdir(dest, { mode: 0o700 });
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
    result.status = "prepared";
    if (values["grade-existing"]) {
      result.status = "grade_error";
      const original = join(
        resolve(values["grade-existing"]),
        scenario.id,
        "report.json",
      );
      const report = JSON.parse(await readFile(original, "utf8"));
      result.grade = gradeSnapshot(report, scenario, repo, sha, {
        hosted: values.hosted,
      });
      result.status = result.grade.pass ? "passed" : "grade_error";
    }
    if (runSkill) {
      result.status = "execution_error";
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
      result.status = grade.pass ? "passed" : "grade_error";
    }
    if (cli && values.hosted) {
      result.status = "execution_error";
      const { runHosted } = await import("./upstream/hosted.mjs");
      const start = performance.now();
      const { report, usage } = await runHosted({
        cli,
        repo,
        scratch,
        cve: scenario.cve,
        callerScope: scenario.callerScope,
        signal: abort.signal,
        model: values.model,
      });
      result.elapsedMs = Math.round(performance.now() - start);
      result.usage = usage;
      await jsonFile(join(dest, "report.json"), report);
      result.status = "grade_error";
      result.grade = gradeSnapshot(report, scenario, repo, sha, {
        hosted: true,
      });
      result.status = result.grade.pass ? "passed" : "grade_error";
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
        () => invokeCli(cli, repo, args, { signal: abort.signal }),
      );
      await writeCliLogs(dest, proc);
      if (proc.code !== 0) {
        result.status = "execution_error";
        result.exitCode = proc.code;
        result.signal = proc.signal;
      } else {
        result.status = "grade_error";
        const reportBytes = await readFile(reportFile);
        await writeFile(join(dest, "report.json"), reportBytes, {
          mode: 0o600,
          flag: "wx",
        });
        const report = JSON.parse(reportBytes.toString("utf8"));
        assert.deepEqual(report, JSON.parse(proc.stdout.toString("utf8")));
        result.grade = gradeSnapshot(report, scenario, repo, sha, {
          hosted: values.hosted,
        });
        result.status = result.grade.pass ? "passed" : "grade_error";
      }
    }
  } catch (error) {
    result.status =
      result.status === "grade_error" ? "grade_error" : "execution_error";
    result.error = error.message;
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
  console.log(scenario.id + ": " + result.status);
  results.push(result);
  saved = saved.then(() =>
    writeFile(
      join(out, "results.json"),
      JSON.stringify(
        {
          model: values.model ?? null,
          ...((cli && !values.hosted) || values["skill-baseline"]
            ? { timing: "invocation" }
            : {}),
          mode: values.hosted
            ? "hosted"
            : values["skill-baseline"]
              ? "skill"
              : values["prepare-only"]
                ? "prepare"
                : "cli",
          results: selected.flatMap((c) =>
            results.filter((r) => r.id === c.id),
          ),
        },
        null,
        2,
      ) + "\n",
      { mode: 0o600 },
    ),
  );
  await saved;
}
async function runSelected(runSkill) {
  const queue = selected.values();
  async function worker() {
    for (const scenario of queue) {
      if (abort.signal.aborted) return;
      await runCase(scenario, runSkill);
    }
  }
  await Promise.all(
    Array.from({ length: Math.min(jobs, selected.length) }, worker),
  );
}
if (adapter.length) {
  const { runAdapter } = await import("./upstream/adapter.mjs");
  await runSelected((repo, prompt) =>
    runAdapter(adapter, repo, prompt, abort.signal),
  );
} else if (values["skill-baseline"]) {
  const { withModel } = await import("./model.mts");
  await withModel(values.model, (state) => runSelected(state.run));
} else {
  await runSelected();
}
if (
  results.length !== selected.length ||
  results.some(
    (r) => r.status !== (values["prepare-only"] ? "prepared" : "passed"),
  )
)
  process.exitCode ||= 1;
