import assert from "node:assert/strict";
import {
  cp,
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
import { gradeMixed, gradeStack } from "./grade.mjs";
import {
  git,
  jsonFile,
  mixedFixture,
  mixedServiceVersions,
  restorePackets,
  reviewedCve,
  sha256,
  summaryCve,
  summaryFixtures,
} from "./fixtures.mjs";

const usage = `Usage: node run.mjs behavior [--out NEW_DIR]
       node run.mjs contracts --cli /path/to/codex-security.mjs [--out NEW_DIR]
       node run.mjs benchmark --cli /path/to/codex-security.mjs [--out NEW_DIR]
       node run.mjs live --cli /path/to/codex-security.mjs [--case CASE] [--model MODEL] [--out NEW_DIR]
Use --packets DIR to reuse an earlier run's packets/ directory.
Cases: positive, fixed, unbound, missing-version, mixed-services, mixed-package, mixed-evidence, mixed-evidence-no-access, or all (default).`;
const { positionals, values } = parseArgs({
  allowPositionals: true,
  options: {
    packets: { type: "string" },
    help: { type: "boolean", short: "h" },
    cli: { type: "string" },
    model: { type: "string" },
    case: { type: "string" },
    out: { type: "string" },
  },
});
if (values.help) {
  console.log(usage);
  process.exit(0);
}
const [mode] = positionals;
const allCases = [
  "positive",
  "fixed",
  "unbound",
  "missing-version",
  "mixed-services",
  "mixed-package",
  "mixed-evidence",
  "mixed-evidence-no-access",
];
if (
  positionals.length !== 1 ||
  !["behavior", "benchmark", "contracts", "live"].includes(mode) ||
  (mode !== "behavior" && !values.cli) ||
  (values.case &&
    (mode !== "live" || ![...allCases, "all"].includes(values.case))) ||
  (values.model && mode !== "live") ||
  (values.packets && mode === "behavior")
) {
  throw new Error(usage);
}
const selected =
  values.case && values.case !== "all" ? [values.case] : allCases;
const cli = values.cli && (await realpath(resolve(values.cli)));
const out = values.out
  ? resolve(values.out)
  : await mkdtemp(join(tmpdir(), "dependency-results-"));
if (values.out) await mkdir(out, { mode: 0o700 });
const scratch = await mkdtemp(join(tmpdir(), "dependency-samples-"));
const abort = new AbortController();
for (const signal of ["SIGTERM", "SIGINT"]) {
  process.once(signal, () => {
    process.exitCode = signal === "SIGTERM" ? 143 : 130;
    abort.abort();
  });
}
console.log("Results: " + out);

async function runJson(repo, args, input) {
  const result = await invokeCli(
    cli,
    repo,
    ["exploitability", ...args, "--json"],
    {
      input,
      signal: abort.signal,
    },
  );
  if (result.code !== 0)
    throw new Error(result.stderr || "CLI terminated: " + result.signal);
  return JSON.parse(result.stdout.toString("utf8"));
}
async function initialize(fixture) {
  const state = join(
    await mkdtemp(join(scratch, "investigation-")),
    "state.sqlite",
  );
  const [sink] = fixture.docs.sinks.sinks;
  const { summary } = fixture.advisory;
  const initial = await runJson(fixture.repo, [
    "run",
    "init",
    summaryCve,
    "--state",
    state,
    "--repo",
    fixture.repo,
    "--analyzer-input",
    "stacks=" + fixture.input,
  ]);
  assert.equal(initial.stage, "advisory_analysis");
  const tool = (verb, input) =>
    runJson(
      fixture.repo,
      [
        "run",
        verb,
        "--state",
        state,
        ...(input === undefined ? [] : ["--json-stdin"]),
      ],
      input,
    );
  await tool("record-trigger-analysis", {
    triggerAnalysis: [
      {
        sinkId: sink.id,
        conditions: [
          {
            advisoryId: summaryCve,
            label: sink.preconditions[0],
            quote: summary,
          },
        ],
      },
    ],
  });
  return tool;
}

// Exercise the public host and grader without a model.
async function contracts(fixture) {
  const tool = await initialize(fixture);
  const {
    observations: [{ id: observationId, receiptId }],
    scopes,
  } = await tool("next");
  const {
    result: { structuredContent: item },
  } = await tool("read-evidence", { id: receiptId });
  const { frames } = item.stack;
  const pkg = frames[0].package;
  const caller = frames.findIndex((frame) => frame.name === "parseBatch");
  const receiptSelections = [0, caller].map((index) => ({
    receiptId,
    textBlock: null,
    record: ["stack", "frames", index],
  }));
  const { claims } = await tool("record-claims", {
    claims: [
      {
        id: "running-version",
        scope: fixture.scope.service,
        expectedRevision: 0,
        statement: pkg.name + " " + pkg.version + " was loaded by the service.",
        receiptSelections: [receiptSelections[0]],
        receiptIds: [],
        sources: [],
        dependencies: [],
      },
    ],
  });
  const site = { path: frames[caller].location, line: frames[caller].line };
  await tool("record-assessments", {
    items: [
      {
        id: "summary-call",
        observationId,
        use: {
          scope: scopes[0].id,
          location: fixture.scope.service,
          verdict: "ruled_out",
          version: pkg.version,
          reason: "The recorded version is outside the advisory range.",
          premises: claims,
          receiptSelections,
          evidence: [
            {
              path: site.path,
              startLine: site.line,
              endLine: site.line,
              supports: ["exclusion"],
            },
          ],
          proof: {
            sink: { function: frames[0].name, callSite: site },
            conditions: [],
          },
          observations: [],
          remainingQuestions: [],
        },
      },
    ],
  });
  const draft = await tool("draft");
  assert.equal((await tool("next")).stage, "investigation");
  const final = await tool("finalize");
  assert.deepEqual(final, draft, "final report matches the draft");
  const { report } = final;
  await jsonFile(join(out, "scripted-report.json"), report);
  const grade = gradeStack(report, fixture, { reviewed: false });
  const tampered = structuredClone(report);
  const { receipts } = tampered.vulnerabilities[0].analyses[0].evidence;
  const sink = Object.values(receipts).find(
    (row) => row.selection?.record.at(-1) === 0,
  );
  sink.result.package.version = "0.2.0";
  assert.throws(
    () => gradeStack(tampered, fixture, { reviewed: false }),
    /original capture selection/u,
  );
  return grade;
}

async function benchmark(fixture) {
  const trials = [];
  for (let i = 1; i <= 5; i++) {
    const tool = await initialize(fixture);
    const claims = Array.from({ length: 10 }, (_, index) => ({
      id: "sample-" + index,
      expectedRevision: 0,
      statement: "Sample " + index + " examines the summary operation.",
      scope: "summary",
      sources: [{ path: "sample-summary/index.cjs", startLine: 2, endLine: 3 }],
      dependencies: [],
      receiptIds: [],
    }));
    const start = performance.now();
    const { claims: written } = await tool("record-claims", { claims });
    const read = await tool("query-claims", { ids: written.map((c) => c.id) });
    const elapsedMs = performance.now() - start;
    assert.equal(read.claims.length, 10);
    for (const [index, ref] of written.entries()) {
      const claim = read.claims.find((entry) => entry.id === ref.id);
      assert.equal(claim?.revision, 1);
      assert.equal(claim.hash, ref.hash);
      assert.equal(claim.value.statement, claims[index].statement);
    }
    trials.push({ elapsedMs });
  }
  const medianMs = trials.map((t) => t.elapsedMs).sort((a, b) => a - b)[2];
  return {
    measurement:
      "ten claims in one transaction and one lookup in a second CLI process",
    trials,
    medianMs,
  };
}

try {
  let summaries;
  if (mode !== "live" || selected.some((id) => !id.startsWith("mixed-"))) {
    if (values.packets) {
      summaries = {
        fixtures: await restorePackets(scratch, resolve(values.packets)),
      };
    } else {
      summaries = await summaryFixtures(scratch);
      await jsonFile(join(out, "behavior.json"), summaries.outcomes);
      console.log(
        summaries.outcomes.map((o) => o.version + " " + o.after).join(", "),
      );
    }
    await mkdir(join(out, "packets"));
    for (const [id, fixture] of Object.entries(summaries.fixtures)) {
      await cp(fixture.input, join(out, "packets", id), { recursive: true });
    }
  }
  if (mode === "contracts") {
    const result = await contracts(summaries.fixtures.fixed);
    await jsonFile(join(out, "contracts.json"), result);
    console.log(
      "Fixed package attribution, reopened claims and tamper check passed",
    );
  }
  if (mode === "benchmark") {
    const result = await benchmark(summaries.fixtures.positive);
    await jsonFile(join(out, "benchmark.json"), result);
    console.log(
      "Median write plus lookup: " + result.medianMs.toFixed(1) + " ms",
    );
  }
  if (mode === "live") {
    const results = [];
    for (const id of selected) {
      if (abort.signal.aborted) break;
      const runDir = join(out, id);
      await mkdir(runDir, { mode: 0o700 });
      const mixed = id.startsWith("mixed-");
      const fixture = mixed
        ? await mixedFixture(scratch)
        : summaries.fixtures[id];
      // Keep labels such as "positive" out of the command's arguments.
      const answerDir = await mkdtemp(join(scratch, "answer-"));
      const reportFile = join(answerDir, "report.json");
      const subject =
        id === "mixed-package"
          ? ["--package", "npm:linkify-it"]
          : [mixed ? reviewedCve : summaryCve];
      const config = join(answerDir, "project.json");
      const args = ["validate", ...subject, "--config", config];
      let transcript;
      if (!mixed) {
        await jsonFile(config, {
          exploitability: { analyzers: { stacks: {} } },
        });
        args.push("--analyzer-input", "stacks=" + fixture.input);
      } else if (id.startsWith("mixed-evidence")) {
        const records = join(answerDir, "records.json");
        transcript = join(answerDir, "calls.jsonl");
        await writeFile(transcript, "", { mode: 0o600 });
        await jsonFile(records, {
          notes: {
            release_record: `Service notes was running revision ${fixture.sha} and loaded npm package linkify-it version ${mixedServiceVersions.notes}.`,
            ...(id === "mixed-evidence" && {
              request_record: `An anonymous client sent its own text to POST /preview on service notes at revision ${fixture.sha}, and received the parsed links from its submitted body.`,
            }),
          },
        });
        await jsonFile(config, {
          exploitability: {
            evidence_sources: [
              {
                server: "service_records",
                instructions:
                  "Use the release and request records to check which package is running in a service and who could reach its parser.",
              },
            ],
          },
          codex: {
            mcp_servers: {
              service_records: {
                command: process.execPath,
                args: [
                  join(import.meta.dirname, "fixtures", "evidence-server.mjs"),
                  records,
                  transcript,
                ],
                enabled_tools: ["release_record", "request_record"],
              },
            },
          },
        });
      } else await jsonFile(config, {});
      if (values.model) args.push("--model", values.model);
      args.push("--format", "json", "--report-file", reportFile);
      assert.equal(git(fixture.repo, "status", "--porcelain"), "");
      const result = {
        id,
        sourceSha: mixed ? fixture.sha : fixture.target.sha,
        fixtureDigest: mixed
          ? fixture.sha
          : sha256(JSON.stringify(fixture.docs)),
      };
      const start = performance.now();
      try {
        const processResult = await invokeCli(cli, fixture.repo, args, {
          signal: abort.signal,
        });
        result.elapsedMs = Math.round(performance.now() - start);
        await writeCliLogs(runDir, processResult);
        const calls = transcript
          ? (await readFile(transcript, "utf8"))
              .trim()
              .split("\n")
              .filter(Boolean)
              .map((line) => JSON.parse(line))
          : undefined;
        if (calls) await jsonFile(join(runDir, "source-calls.json"), calls);
        if (processResult.code !== 0) {
          result.status = "execution_error";
          result.exitCode = processResult.code;
          result.signal = processResult.signal;
        } else {
          result.status = "grade_error";
          const reportBytes = await readFile(reportFile);
          await writeFile(join(runDir, "report.json"), reportBytes, {
            mode: 0o600,
            flag: "wx",
          });
          const report = JSON.parse(reportBytes.toString("utf8"));
          assert.deepEqual(
            JSON.parse(processResult.stdout.toString("utf8")),
            report,
            "stdout equals saved report",
          );
          result.grade = mixed
            ? gradeMixed(
                report,
                fixture,
                id === "mixed-package",
                calls && { calls, withAccess: id === "mixed-evidence" },
              )
            : gradeStack(report, fixture, { reviewed: true });
          result.status = "passed";
        }
      } catch (error) {
        result.elapsedMs ??= Math.round(performance.now() - start);
        result.status ??= "execution_error";
        result.error = error.message;
      }
      results.push(result);
      console.log(id + ": " + result.status + " (" + result.elapsedMs + " ms)");
      if (result.error) console.error(result.error);
      await writeFile(
        join(out, "results.json"),
        JSON.stringify({ model: values.model ?? null, results }, null, 2) +
          "\n",
        { mode: 0o600 },
      );
    }
    if (
      results.length !== selected.length ||
      results.some((r) => r.status !== "passed")
    )
      process.exitCode ||= 1;
  }
} finally {
  await rm(scratch, { recursive: true, force: true });
}
