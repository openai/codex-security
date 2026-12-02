import { expect, spyOn, test } from "bun:test";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Readable } from "node:stream";
import { main } from "../src/cli.js";
import { prepareStackPacket } from "../src/exploitability/analyzers/stacks/packet.js";
import { exploitabilityReportSchema } from "../src/exploitability/report/schema.js";
import { dependencies } from "./cli-fixtures.js";
import { git } from "./git-fixture.js";
import { createCliTest } from "./support/cli-run.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const cve = "CVE-2099-0001";
const condition = "An attacker must control the bytes supplied to decode.";
const advisory = {
  id: cve,
  details: condition,
  affected: [
    {
      package: { name: "sample-codec", ecosystem: "npm" },
      versions: ["1.0.0"],
    },
  ],
};
const path = "app.js";
const handler = {
  scope: "1.1",
  location: "handler",
  version: "1.0.0",
  verdict: "potentially_exploitable",
  reason: "The handler forwards the request body to decode.",
  evidence: [
    {
      path,
      startLine: 1,
      endLine: 2,
      supports: ["affected_copy", "affected_use"],
    },
  ],
  proof: {
    sink: { function: "decode", callSite: { path, line: 2 } },
    conditions: [],
  },
  observations: [],
  remainingQuestions: ["Can an external caller reach the handler?"],
};

async function fixture(root: string) {
  const repo = join(root, "repo");
  await mkdir(repo);
  await writeFile(
    join(repo, path),
    [
      'import { decode } from "npm:sample-codec@1.0.0";',
      "export const handler = req => decode(req.body);",
      "export const job = plugin => plugin.decode(plugin.read());",
    ].join("\n"),
  );
  git(repo, "init", "--quiet");
  git(repo, "add", path);
  git(repo, "-c", "commit.gpgSign=false", "commit", "-qm", "Example callers");

  async function run(args: string[], input?: unknown) {
    const deps = dependencies({
      currentDirectory: repo,
      onCodex: () => {
        throw new Error("A hosted investigation must not launch Codex.");
      },
    });
    deps.environment["CODEX_SECURITY_ENABLE_DEPENDENCY_EXPLOITABILITY"] = "1";
    if (input) deps.recordsInput = Readable.from([JSON.stringify(input)]);
    const io = createCliTest(main);
    const code = await io.runCli(
      [
        "exploitability",
        "run",
        ...args,
        "--state",
        join(root, "run.sqlite"),
        ...(input ? ["--json-stdin"] : []),
      ],
      deps,
    );
    if (code) throw new Error(io.stderr.text());
    return JSON.parse(io.stdout.text());
  }
  return { repo, run };
}

test("a hosted CVE investigation can assess a caller without a stack or a second agent", async () => {
  await using dir = await scopedTemporaryDirectory("hosted-check-");
  const { repo, run } = await fixture(dir.path);
  using lookup = spyOn(globalThis, "fetch").mockResolvedValue(
    Response.json(advisory),
  );
  const init = ["init", cve, "--repo", repo];
  await run(init);
  expect(await run(["next"])).toMatchObject({
    advisoryDetails: [{ id: cve, body: condition }],
    scopes: [{ id: handler.scope, component: "sample-codec" }],
  });
  const trace = await run(["trace-code"], {
    package: "sample-codec",
    files: [path],
    max_hops: 0,
    time_budget_ms: 5000,
  });
  expect(trace).toHaveProperty("coverage");
  await run(["record-assessments"], {
    items: [{ id: "request", use: handler }],
  });
  expect((await run(init)).graph).toMatchObject({
    witnesses_found: 0,
    observed_calls_found: 0,
  });
  const { report, attributions } = await run(["finalize", "--json"]);
  const [issue] = exploitabilityReportSchema.parse(report).vulnerabilities;
  expect(issue).toMatchObject({
    id: cve,
    findings: [
      {
        analyzer: "repository",
        verdict: handler.verdict,
        location: handler.location,
      },
    ],
    result: { review: { status: "not_reviewed" } },
  });
  expect(attributions).toEqual([]);
  expect(lookup).toHaveBeenCalledTimes(1);
});

test("hosted init freezes raw captures, catalog selectors and scope for resume", async () => {
  await using dir = await scopedTemporaryDirectory("hosted-raw-");
  const { repo, run } = await fixture(dir.path);
  const raw = join(dir.path, "raw");
  await mkdir(raw);
  const write = (name: string, data: unknown) =>
    writeFile(join(raw, name + ".json"), JSON.stringify(data));
  const capture = (name: string) =>
    write("stacks", {
      format: "codex-security.stacks/v2",
      captures: [{ stacks: [{ frames: [{ name: "decode" }, { name }] }] }],
    });
  await capture("handler");
  await write("sources", {
    format: "codex-security.sources/v2",
    sources: [
      { id: "request", function: "handler" },
      { id: "worker", function: "job" },
    ],
  });
  await write("sinks", {
    format: "codex-security.sinks/v2",
    cve,
    sinks: [
      {
        id: "decoder",
        function: "decode",
        package: "sample-codec",
        versionScheme: "semver",
        affectedVersions: ["1.0.0"],
        preconditions: [],
      },
    ],
  });
  using lookup = spyOn(globalThis, "fetch").mockResolvedValue(
    Response.json(advisory),
  );
  const init = [
    "init",
    cve,
    "--repo",
    repo,
    "--analyzer-input",
    `stacks=${raw}`,
    "--sources",
    "handler",
    "--sinks",
    "decode",
  ];
  const scope = { callerScope: "External HTTP caller", runId: "test-request" };
  const plan = [
    { step: "Check who controls the input", status: "in_progress" },
  ];
  await expect(
    run(["init", cve, "--repo", repo, "--inputs", raw]),
  ).rejects.toThrow(/inputs/i);
  const state = await run(init, { ...scope, plan });
  expect(state).toMatchObject({
    ...scope,
    stage: "advisory_analysis",
    coverage: { plan: { plan } },
    endpointScope: { sources: ["handler"], sinks: ["decode"] },
    sinks: [{ id: "decoder" }],
    sources: [{ id: "request" }],
    observations: [{ id: "captures/0/stacks/0" }],
  });
  await run(["record-trigger-analysis"], {
    triggerAnalysis: [
      {
        sinkId: "decoder",
        conditions: [{ advisoryId: cve, label: condition, quote: condition }],
      },
    ],
  });
  expect(await run(init, scope)).toMatchObject({
    stage: "investigation",
    ...scope,
  });
  await capture("job");
  await expect(run(init, scope)).rejects.toThrow(/changed|different|match/i);
  expect((await run(["next"])).observations).toEqual(state.observations);
  expect(lookup).toHaveBeenCalledTimes(1);
});

test("hosted assessments cite their own observations even when submitted in reverse order", async () => {
  await using dir = await scopedTemporaryDirectory("hosted-callers-");
  const { repo, run } = await fixture(dir.path);
  const stacksPath = join(dir.path, "stacks.json");
  const inputsDir = join(dir.path, "packet");
  const sourceRevision = git(repo, "rev-parse", "HEAD");
  const stacks = ["handler", "job"].map((name, i) => ({
    labels: { caller: name },
    frames: [
      { name: "decode" },
      { name, location: path, line: i + 2, sourceRevision },
    ],
  }));
  await writeFile(
    stacksPath,
    JSON.stringify({
      format: "codex-security.stacks/v2",
      captures: [{ origin: "debugger", stacks }],
    }),
  );
  using lookup = spyOn(globalThis, "fetch").mockResolvedValue(
    Response.json(advisory),
  );
  await prepareStackPacket({
    cve,
    stacksPath,
    inputsDir,
    repository: repo,
    toolRevision: "test",
  });
  const init = [
    "init",
    cve,
    "--repo",
    repo,
    "--analyzer-input",
    `stacks=${inputsDir}`,
  ];
  const { graph } = await run(init);
  expect(graph).toMatchObject({ witnesses_found: 2, observed_calls_found: 2 });
  const { observations } = await run(["next"]);
  expect(observations).toHaveLength(2);
  const observed = (caller: string) =>
    observations.find(
      (o: { labels: { caller: string } }) => o.labels.caller === caller,
    );
  const { witnesses, matches_found } = await run(["query-graph"], {
    search: "decode",
  });
  expect(matches_found).toBe(2);
  const [sample] = witnesses;
  expect(sample).toMatchObject({
    native_id: observed("handler").id,
    scope: { caller: "handler" },
  });
  const { frames, frame_receipts } = await run(["query-graph"], {
    witness: sample.id,
  });
  const view = await run(["read-evidence"], {
    id: frame_receipts[1].receiptSelections[0].receiptId,
  });
  expect(view.arguments.receiptId).toBe(observed("handler").receiptId);
  expect(view.result.structuredContent.observations[0].frames).toMatchObject([
    { name: "handler", rawIndex: 1 },
    { name: "decode", rawIndex: 0 },
  ]);
  const job = {
    scope: handler.scope,
    location: "job",
    version: null,
    verdict: "unknown",
    reason: "The injected plugin chooses the decoder and the input.",
    evidence: [{ path, startLine: 3, endLine: 3, supports: ["context"] }],
    proof: { conditions: [] },
    observations: [],
    remainingQuestions: ["Which plugin does the job load?"],
  };
  function assess(use: typeof handler | typeof job) {
    const { id, receiptId } = observed(use.location);
    return {
      id: use.location,
      use: {
        ...use,
        receiptSelections: [
          { receiptId, textBlock: null, record: ["stack", "frames", 0] },
        ],
      },
      observationId: id,
    };
  }
  const request = assess(handler);
  const worker = assess(job);
  const submit = (items: unknown[]) => run(["record-assessments"], { items });
  await expect(
    submit([{ ...request, observationId: worker.observationId }]),
  ).rejects.toThrow(/observation|receipt/i);
  // Even with the job's own receipt, the handler's call site cannot establish the job's verdict.
  await expect(
    submit([
      {
        ...worker,
        use: {
          ...request.use,
          receiptSelections: worker.use.receiptSelections,
        },
      },
    ]),
  ).rejects.toThrow(/frame|caller/i);
  await submit([worker]);
  expect((await run(["next"])).assessments).toMatchObject([
    {
      id: worker.id,
      verdict: "unknown",
      remainingQuestions: job.remainingQuestions,
    },
  ]);
  await expect(submit([{ ...worker, id: "duplicate" }])).rejects.toThrow(
    /duplicate/i,
  );
  await expect(run(["finalize"])).rejects.toThrow(/missing observations/i);
  expect((await run(init)).graph).toEqual(graph);
  await submit([request]);
  const { report, attributions } = await run(["finalize", "--json"]);
  const detail = await run(["query-graph"], {
    witness: sample.id,
    node: frames[1],
  });
  expect(detail.observed_calls).toMatchObject([
    { from: { name: "handler" }, to: { name: "decode" } },
  ]);
  await expect(run(["update-graph"], {})).rejects.toThrow(/finalized/i);
  const [issue] = exploitabilityReportSchema.parse(report).vulnerabilities;
  expect(issue?.result?.review.status).toBe("not_reviewed");
  expect(attributions).toHaveLength(2);
  for (const use of [handler, job]) {
    const attribution = attributions.find(
      (a: { observationId: string }) =>
        a.observationId === observed(use.location).id,
    );
    const finding = issue!.findings.find(
      (f) =>
        f.analyzer === "repository" &&
        f.conclusionClaim?.id === attribution.assessmentId,
    );
    expect(finding).toMatchObject({
      verdict: use.verdict,
      reason: use.reason,
      version: use.version,
    });
  }
  expect(lookup).toHaveBeenCalledTimes(1);
});
