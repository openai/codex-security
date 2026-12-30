import {
  captureCounts,
  prepareDependencyReport,
} from "../src/validation/report/model.js";
import { renderDependencyReport } from "../src/validation/report/renderer.js";
import {
  renderDependencyReportMarkdown,
  summarizeDependencyReport,
} from "../src/validation/report/text.js";
import { hash } from "node:crypto";
import { symlinkSync } from "node:fs";
import { expect, spyOn, test } from "bun:test";
import {
  mkdir,
  readFile,
  rename,
  rmdir,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { Readable } from "node:stream";
import { prepareStackInput } from "../src/validation/analyzers/stacks/packet.js";
import { openSqliteDatabase } from "../src/sqlite.js";
import { DependencyAttemptStore } from "../src/validation/attempt-store.js";
import {
  investigationSkill,
  repositorySkill,
} from "../src/validation/instructions.js";
import { main } from "../src/cli.js";
import {
  exploitabilityReportSchema,
  hostedReportSchema,
} from "../src/validation/report/schema.js";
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

const decodeSink = {
  id: "decode",
  function: "decode",
  package: "sample-codec",
  versionScheme: "semver",
  affectedVersions: ["<2.0.0"],
  preconditions: [],
};

function document(name: string) {
  return {
    format: "codex-security.stacks/v2",
    captures: [{ stacks: [{ frames: [{ name: "decode" }, { name }] }] }],
  };
}

function selectFrames(receiptId: string, indices = [0]) {
  return indices.map((index) => ({
    receiptId,
    textBlock: null,
    record: ["stack", "frames", index],
  }));
}

async function fixture(
  root: string,
  files: Record<string, string> = {
    [path]: [
      'import { decode } from "npm:sample-codec@1.0.0";',
      "export const handler = req => decode(req.body);",
      "export const job = plugin => plugin.decode(plugin.read());",
    ].join("\n"),
  },
) {
  const repo = join(root, "repo");
  await mkdir(repo);
  for (const [file, contents] of Object.entries(files))
    await writeFile(join(repo, file), contents);
  git(repo, "init", "--quiet");
  git(repo, "add", ".");
  git(repo, "-c", "commit.gpgSign=false", "commit", "-qm", "Example callers");

  async function invoke(
    command: "validate" | "exploitability",
    args: string[],
    input?: unknown,
  ) {
    const deps = dependencies({
      currentDirectory: root,
      onCodex: () => {
        throw new Error("A hosted investigation must not launch Codex.");
      },
    });
    if (input instanceof Readable) deps.recordsInput = input;
    else if (input) deps.recordsInput = Readable.from([JSON.stringify(input)]);
    const io = createCliTest(main);
    const code = await io.runCli(
      [
        command,
        command === "validate" ? "session" : "run",
        ...args,
        "--state",
        join(root, "run.sqlite"),
        ...(input ? ["--json-stdin"] : []),
      ],
      deps,
    );
    if (code) throw new Error(io.stderr.text());
    if (command === "exploitability") {
      expect(io.stderr.text()).toContain("deprecated");
      expect(io.stderr.text()).toContain("cs validate session");
    } else {
      expect(io.stderr.text()).not.toContain("deprecated");
    }
    return JSON.parse(io.stdout.text());
  }
  return {
    repo,
    run: (args: string[], input?: unknown) => invoke("validate", args, input),
    legacyRun: (args: string[]) => invoke("exploitability", args),
    state: join(root, "run.sqlite"),
  };
}

test.skipIf(process.platform === "win32")(
  "session init follows a directory link before resolving its parent",
  async () => {
    await using dir = await scopedTemporaryDirectory("session-parent-");
    const { run, repo } = await fixture(dir.path);
    const service = join(repo, "service");
    await mkdir(join(service, "src"), { recursive: true });
    symlinkSync(join(service, "src"), join(repo, "shortcut"));
    const init = ["init", ...hypothesis, "--repo"];
    await run([...init, "repo/shortcut/.."]);
    await expect(run([...init, repo])).rejects.toThrow(/different checkout/);
    expect(await run([...init, service])).toMatchObject({
      stage: "investigation",
    });
  },
);

test("trace coverage keeps exact manifest paths and identifies changes in scope", async () => {
  await using dir = await scopedTemporaryDirectory("hosted-trace-");
  const { run, repo } = await fixture(dir.path);
  const manifest = (name: string) =>
    JSON.stringify({ dependencies: { [name]: "1.0.0" } });
  for (const name of [" app", "app", "worker"]) {
    await mkdir(join(repo, name));
    await writeFile(
      join(repo, name, "package.json"),
      manifest(name === "app" ? "other" : "sample-codec"),
    );
  }
  git(repo, "add", ".");
  git(repo, "-c", "commit.gpgSign=false", "commit", "-qm", "Add manifests");
  await run(["init", ...hypothesis, "--repo", repo]);
  await writeFile(join(repo, "worker", "package.json"), manifest("other"));
  const trace = (file: string) =>
    run(["trace-code"], {
      package: "sample-codec",
      files: [file],
      source_only: true,
      max_hops: 0,
      time_budget_ms: 30000,
    });
  expect(await trace(" app/package.json")).toMatchObject({
    trace: [{ from: { name: " app/package.json" } }],
    coverage: { complete: true },
  });
  expect(await trace("app/package.json")).toMatchObject({
    trace: [],
    coverage: { complete: true },
  });
  expect(await trace("worker/package.json")).toMatchObject({
    trace: [],
    coverage: {
      complete: false,
      limits: [expect.stringContaining("pinned revision")],
    },
  });
  await run(["record-observations"], document("handler"));
  const {
    observations: [{ id, receiptId }],
  } = await run(["next"]);
  await run(["record-assessments"], {
    items: [
      {
        id: "request",
        observationId: id,
        use: { ...handler, receiptSelections: selectFrames(receiptId) },
      },
    ],
  });
  const { report } = await run(["draft"]);
  expect(summarizeDependencyReport(prepareDependencyReport(report))).toContain(
    "The traced worktree differs from the pinned revision.",
  );
  expect(report.vulnerabilities[0].analyses[0].coverage.searches).toMatchObject(
    [
      { result: "matches", completeness: "complete" },
      { result: "no_match", completeness: "complete" },
      { result: "unknown", completeness: "partial" },
    ],
  );
});

test("a capture displays only the frames selected by its own assessment", async () => {
  await using dir = await scopedTemporaryDirectory("session-frames-");
  const { repo, run } = await fixture(dir.path);
  await run(["init", ...hypothesis, "--repo", repo]);
  await run(["record-observations"], document("anotherCaller"));
  const {
    observations: [{ id, receiptId }],
  } = await run(["next"]);
  await run(["record-assessments"], {
    items: [
      {
        id: "request",
        observationId: id,
        use: { ...handler, receiptSelections: selectFrames(receiptId) },
      },
      {
        id: "other",
        use: { ...handler, receiptSelections: selectFrames(receiptId, [1]) },
      },
    ],
  });
  const { report } = await run(["finalize"]);
  const summary =
    report.vulnerabilities[0].analyses[0].evidence.receipts[receiptId];
  function frames() {
    return prepareDependencyReport(report)
      .sections[0]!.prepared?.findings.find((f) => f.item.observationId === id)
      ?.capture?.frames.map((f) => f.rawIndex);
  }
  expect(summary.originalPayloadSha256).toMatch(/^[0-9a-f]{64}$/u);
  expect(frames()).toEqual([0]);
  expect(
    summarizeDependencyReport(prepareDependencyReport(report, "summary")),
  ).toBe(summarizeDependencyReport(prepareDependencyReport(report)));
  summary.originalPayloadSha256 = "f".repeat(64);
  expect(frames()).toEqual([]);
  // Reports saved before the summary included a digest still bind by selection.
  delete summary.originalPayloadSha256;
  expect(frames()).toEqual([0]);
});

test("validate session skill includes self-review but omits repository-only roles", async () => {
  const io = createCliTest(main);
  const code = await io.runCli(
    ["validate", "session", "skill"],
    dependencies(),
  );
  expect(code, io.stderr.text()).toBe(0);
  const skill = io.stdout.text();
  expect(skill).toContain("name: validation-session");
  expect(skill).toContain("cs validate session");
  expect(skill).toContain(investigationSkill("Review"));
  expect(skill).not.toContain(repositorySkill("Split work"));
  expect(skill).not.toContain(repositorySkill("Repository review"));
});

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
  // A bad dismissal in a mixed batch must also leave the valid use uncommitted.
  await expect(
    run(["record-assessments"], {
      items: [
        { id: "request", use: handler },
        {
          id: "dismissal",
          disposition: {
            scope: handler.scope,
            kind: "dismissed",
            reason: "No candidate identified.",
            locations: [],
            evidence: [],
            observations: [],
          },
        },
      ],
    }),
  ).rejects.toThrow(/coverage disposition requires original source/);
  expect((await run(["next"])).assessments).toEqual([]);
  await run(["record-assessments"], {
    items: [{ id: "request", use: handler }],
  });
  expect((await run(init)).graph).toMatchObject({
    witnesses_found: 0,
    observed_calls_found: 0,
  });
  const { report } = await run(["finalize", "--json"]);
  expect(await run(["finalize", "--json"])).toEqual({ report });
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
  expect(issue?.analyses[0]?.coverage?.searches).toMatchObject([
    {
      tool: "trace-code",
      source: "Checkout trace graph",
      scope: expect.arrayContaining(["package=sample-codec"]),
    },
  ]);
  expect(lookup).toHaveBeenCalledTimes(1);
});

test("hosted init freezes raw captures, catalog selectors and scope for resume", async () => {
  await using dir = await scopedTemporaryDirectory("hosted-raw-");
  const { repo, run } = await fixture(dir.path);
  const raw = join(dir.path, "raw");
  await mkdir(raw);
  const write = (name: string, data: unknown) =>
    writeFile(join(raw, name + ".json"), JSON.stringify(data));
  const capture = (name: string) => write("stacks", document(name));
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
    sinks: [{ ...decodeSink, id: "decoder", affectedVersions: ["1.0.0"] }],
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
  const scope = { callerScope: "External HTTP caller" };
  const plan = [
    { step: "Check who controls the input", status: "in_progress" },
  ];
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
  expect(await run(["record-observations"], document("handler"))).toEqual({
    observationIds: ["captures/0/stacks/0"],
  });
  expect((await run(init, scope)).observations).toEqual(state.observations);
  expect((await run(["next"])).observations).toEqual(state.observations);
  const [{ id, receiptId }] = state.observations;
  const use = {
    ...handler,
    verdict: "exploitable",
    receiptSelections: selectFrames(receiptId),
    proof: {
      ...handler.proof,
      conditions: [
        {
          label: "Attacker controls decoder input",
          status: "met",
          explanation: handler.reason,
          citations: [handler.proof.sink.callSite],
        },
      ],
    },
  };
  await expect(
    run(["record-assessments"], {
      items: [{ id: "handler", observationId: id, use }],
    }),
  ).rejects.toThrow(new RegExp(`proof\\.conditions.*${condition}.*missing`));
  expect(lookup).toHaveBeenCalledTimes(1);
});

test("hosted assessments cite their own observations even when submitted in reverse order", async () => {
  await using dir = await scopedTemporaryDirectory("hosted-callers-");
  const { repo, run } = await fixture(dir.path);
  const stacksPath = join(dir.path, "stacks.json");
  const sourceRevision = git(repo, "rev-parse", "HEAD");
  const stacks = ["handler", "job"].map((name, i) => ({
    labels: { caller: name },
    frames: [
      {
        name: "decode",
        package: { name: "sample-codec", version: handler.version },
      },
      i === 0
        ? { name, location: "./" + path, line: 2, sourceRevision }
        : { name, location: path + ":3", sourceRevision },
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
  const init = [
    "init",
    cve,
    "--repo",
    repo,
    "--analyzer-input",
    `stacks=${stacksPath}`,
    "--sinks",
    "decode",
  ];
  const { graph } = await run(init);
  expect(graph).toMatchObject({ witnesses_found: 2, observed_calls_found: 2 });
  using read = spyOn(DependencyAttemptStore.prototype, "get");
  const { observations } = await run(["next"]);
  expect(read.mock.calls.filter(([kind]) => kind === "capture-source")).toEqual(
    [["capture-source", "0"]],
  );
  expect(observations).toMatchObject(
    [2, 3].map((line) => ({
      leads: [{ sinkId: "decode", rawIndex: 0, caller: { path, line } }],
    })),
  );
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
    reason: handler.reason,
    evidence: [{ path, startLine: 3, endLine: 3, supports: ["context"] }],
    proof: { conditions: [] },
    observations: [],
    remainingQuestions: ["Which plugin does the job load?"],
  };
  function assess(use: typeof handler | typeof job, indices = [0]) {
    const { id, receiptId } = observed(use.location);
    return {
      id: use.location,
      use: { ...use, receiptSelections: selectFrames(receiptId, indices) },
      observationId: id,
    };
  }
  const request = assess(handler);
  const worker = assess(job);
  const submit = (items: unknown[]) => run(["record-assessments"], { items });
  await expect(
    submit([assess({ ...handler, version: "1.0" })]),
  ).rejects.toThrow("version must match");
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
  ).rejects.toThrow(/Frame 0: .*cite app\.js:3/i);
  await submit([worker]);
  expect((await run(["next"])).assessments).toMatchObject([
    {
      id: worker.id,
      use: { verdict: "unknown", remainingQuestions: job.remainingQuestions },
    },
  ]);
  await expect(submit([{ ...worker, id: "duplicate" }])).rejects.toThrow(
    /duplicate/i,
  );
  await expect(run(["finalize"])).rejects.toThrow(/missing observations/i);
  expect((await run(init)).graph).toEqual(graph);
  await expect(submit([assess(handler, [1])])).rejects.toThrow(
    /Frame 1: .*proof\.sink\.function.*handler/i,
  );
  const dotted = structuredClone(handler);
  dotted.evidence[0]!.path = "./" + path;
  dotted.proof.sink.callSite.path = "./" + path;
  await submit([assess(dotted, [1, 0])]);
  const { report } = await run(["finalize", "--json"]);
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
  expect(issue?.analyses[0]?.coverage?.observations).toEqual({
    ids: observations.map((o: { id: string }) => o.id),
    observed: 2,
    noMatch: 0,
    noCoverage: 0,
  });
  expect(issue!.result!.reason.split(handler.reason)).toHaveLength(2);
  for (const use of [handler, job]) {
    const finding = issue!.findings.find(
      (f) => f.observationId === observed(use.location).id,
    );
    expect(finding).toMatchObject({
      verdict: use.verdict,
      reason: use.reason,
      version: use.version,
    });
  }
  expect(lookup).toHaveBeenCalledTimes(1);
});

test.each([
  ["codec", "codec"],
  ["Codec", "CODEC"],
] as const)(
  "a NuGet sink for %s cannot exclude an unresolved npm:codec use",
  async (name, nugetName) => {
    await using dir = await scopedTemporaryDirectory("hosted-ecosystems-");
    const version = "3.0.0";
    const { repo, run } = await fixture(dir.path, {
      "package-lock.json": JSON.stringify({
        packages: { "node_modules/codec": { version } },
      }),
      "packages.lock.json": JSON.stringify({
        dependencies: {
          net8: { [nugetName]: { type: "Direct", resolved: version } },
        },
      }),
    });
    // Neither Git range decides the version. Only NuGet has a sink range.
    const ranges = [
      {
        type: "GIT",
        repo: "https://example.invalid/codec",
        events: [{ introduced: "0" }, { fixed: "a".repeat(40) }],
      },
    ];
    const affected = [
      { package: { ecosystem: "npm", name: "codec" }, ranges },
      { package: { ecosystem: "NuGet", name: nugetName }, ranges },
    ];
    using lookup = spyOn(globalThis, "fetch").mockResolvedValue(
      Response.json({ ...advisory, affected }),
    );
    const sink = { ...decodeSink, ecosystem: "NuGet", package: name };
    const {
      scopes: [npm, nuget],
    } = await run(["init", cve, "--repo", repo], {
      sinks: [sink],
    });
    await run(["record-trigger-analysis"], {
      triggerAnalysis: [{ sinkId: sink.id, conditions: [] }],
    });
    const frames = [{ name: "decode", package: { name: "CoDeC", version } }];
    await run(["record-observations"], {
      format: "codex-security.stacks/v2",
      captures: [{ stacks: [{ frames }] }],
    });
    const [{ id, receiptId }] = (await run(["next"])).observations;
    const exclusion = (scope: string, path: string, operation?: string) => ({
      scope,
      location: path,
      version,
      verdict: "ruled_out",
      reason: "The selected release is outside the affected range.",
      evidence: [
        {
          path,
          startLine: 1,
          endLine: 1,
          supports: ["affected_copy", "exclusion"],
        },
      ],
      proof: {
        sink: operation && { function: operation, callSite: { path, line: 1 } },
        conditions: [],
      },
      observations: [],
      remainingQuestions: [],
    });
    await run(["record-assessments"], {
      items: [
        {
          id: "dotnet",
          observationId: id,
          use: {
            ...exclusion(nuget.id, "packages.lock.json", "decode"),
            receiptSelections: selectFrames(receiptId),
          },
        },
      ],
    });
    for (const use of [
      exclusion(nuget.id, "packages.lock.json", "other"),
      exclusion(npm.id, "package-lock.json", "other"),
      exclusion(npm.id, "package-lock.json"),
      exclusion(npm.id, "package-lock.json", "decode"),
    ]) {
      await expect(
        run(["record-assessments"], {
          items: [{ id: "unsupported", use }],
        }),
      ).rejects.toThrow("Ruling out a use needs");
    }
    expect((await run(["next"])).coverage.remainingScopes).toEqual([npm.id]);
    const { report } = await run(["draft"]);
    expect(report.vulnerabilities[0]).toMatchObject({
      findings: [{ component: nugetName, verdict: "ruled_out" }],
      result: { verdict: "unknown" },
    });
    expect(lookup).toHaveBeenCalledTimes(1);
  },
);

test.each([
  { catalog: "Sample_Codec", frame: "Sample.Codec" },
  { ecosystem: "npm" },
  { semver: "sink" },
  { semver: "advisory" },
])(
  "checks the PyPI package and version against %j",
  async ({
    ecosystem,
    catalog = "sample-codec",
    frame = "sample-codec",
    semver,
  }) => {
    await using dir = await scopedTemporaryDirectory("hosted-pypi-");
    const path = "app.py";
    const pin = semver ? "4.1.3-rc.1" : "4.1.3rc1";
    const { repo, run } = await fixture(dir.path, {
      [path]:
        "from sample_codec import decode\ndef handler(req): return decode(req.body)\n",
      "requirements.txt": `sample-codec==${pin}\n`,
    });
    // SemVer orders uppercase RC before lowercase rc. PEP 440 treats them as equal.
    const range = { type: "SEMVER", events: [{ introduced: "4.1.3-rc.1" }] };
    const affected = {
      package: { name: "sample-codec", ecosystem: "PyPI" },
      ...(semver === "advisory" ? { ranges: [range] } : { versions: [pin] }),
    };
    using lookup = spyOn(globalThis, "fetch").mockResolvedValue(
      Response.json({ ...advisory, affected: [affected] }),
    );
    const sink = {
      ...decodeSink,
      ecosystem,
      package: catalog,
      versionScheme: semver === "sink" ? "semver" : "pep440",
      affectedVersions: [semver === "sink" ? "<4.1.3-rc.1" : "<4.1.3.post1"],
    };
    await run(["init", cve, "--repo", repo], { sinks: [sink] });
    await run(["record-trigger-analysis"], {
      triggerAnalysis: [{ sinkId: sink.id, conditions: [] }],
    });
    const pkg = {
      name: frame,
      version: semver ? "4.1.3-RC.1" : "4.1.3-rc.1",
      provenance: "stack",
    };
    const frames = [
      { name: sink.function, package: pkg },
      {
        name: "handler",
        location: path,
        line: 2,
        sourceRevision: git(repo, "rev-parse", "HEAD"),
      },
    ];
    await run(["record-observations"], {
      format: "codex-security.stacks/v2",
      captures: [{ stacks: [{ frames }] }],
    });
    const [{ id, receiptId, sinkMatches }] = (await run(["next"])).observations;
    const match = { sinkId: sink.id, rawIndex: 0 };
    expect(sinkMatches).toEqual([{ ...match, caller: { path, line: 2 } }]);
    const receipt = await run(["read-evidence"], { id: receiptId });
    expect(receipt.result.structuredContent.sinkMatches).toEqual([match]);
    expect(receipt.result.structuredContent.stack.frames[0].package).toEqual(
      pkg,
    );
    const use = {
      ...handler,
      evidence: [
        { path, startLine: 1, endLine: 2, supports: ["affected_use"] },
        {
          path: "requirements.txt",
          startLine: 1,
          endLine: 1,
          supports: ["affected_copy"],
        },
      ],
      proof: {
        sink: { function: sink.function, callSite: { path, line: 2 } },
        conditions: [],
      },
      receiptSelections: selectFrames(receiptId),
    };
    const record = (version = pin) =>
      run(["record-assessments"], {
        items: [{ id: "handler", observationId: id, use: { ...use, version } }],
      });
    if (ecosystem === "npm") {
      await expect(record()).rejects.toThrow(
        /expected ecosystem npm, got PyPI/i,
      );
      return;
    }
    if (semver) {
      await expect(record()).rejects.toThrow("version must match");
      return;
    }
    await expect(record("4.1.3rc1+cpu")).rejects.toThrow("version must match");
    await record();
    const { report } = await run(["finalize"]);
    expect(report.vulnerabilities[0].findings).toMatchObject([
      { observationId: id, verdict: handler.verdict, version: pin },
    ]);
    expect(lookup).toHaveBeenCalledTimes(1);
  },
);

const hypothesis = [
  "npm:sample-codec",
  "--vuln-description",
  "Does the decoder consume external bytes?",
];
const window = { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" };

test("session JSON input ignores only leading UTF-8 BOMs", async () => {
  await using dir = await scopedTemporaryDirectory("session-bom-");
  const { run, repo } = await fixture(dir.path);
  await run(["init", ...hypothesis, "--repo", repo]);
  const plan = [{ step: "Trace\uFEFFdecode", status: "in_progress" }];
  const json = JSON.stringify({ plan });
  for (const bom of ["\uFEFF", "\uFEFF\uFEFF"]) {
    const bytes = Buffer.from(bom + json);
    const input = Readable.from([bytes.subarray(0, 1), bytes.subarray(1)]);
    expect(await run(["update-plan"], input)).toEqual({ plan });
  }
  for (const invalid of [" \uFEFF" + json, json + "\uFEFF"])
    await expect(
      run(["update-plan"], Readable.from([invalid])),
    ).rejects.toThrow();
});

test("deprecated exploitability run shares state with validate session and warns on stderr", async () => {
  await using dir = await scopedTemporaryDirectory("hosted-alias-");
  const { repo, run, legacyRun } = await fixture(dir.path);
  await legacyRun(["init", ...hypothesis, "--repo", repo]);
  await run(["record-observations"], document("handler"));
  const { observations } = await legacyRun(["next"]);
  expect(observations).toMatchObject([{ id: "captures/0/stacks/0" }]);
  expect((await run(["next"])).observations).toEqual(observations);
});

test.each([
  [undefined, "ruled_out"],
  [{}, "unknown"],
  [{ coverage: "unknown" }, "unknown"],
  [{ coverage: "partial" }, "unknown"],
  [{ coverage: "complete" }, "ruled_out"],
] as const)(
  "capture query %j yields a consistent %s verdict and display",
  async (query, expected) => {
    await using dir = await scopedTemporaryDirectory("hosted-coverage-");
    const { repo, run } = await fixture(dir.path);
    await run(["init", ...hypothesis, "--repo", repo]);
    const doc = document("handler");
    await run(["record-observations"], {
      ...doc,
      captures: [{ ...doc.captures[0], query }],
    });
    const {
      observations: [{ id, receiptId }],
    } = await run(["next"]);
    const use = {
      ...handler,
      verdict: "ruled_out",
      reason: "The caller supplies a non-vulnerable mode.",
      remainingQuestions: [],
      evidence: [{ path, startLine: 1, endLine: 2, supports: ["exclusion"] }],
      receiptSelections: selectFrames(receiptId),
      proof: {
        ...handler.proof,
        conditions: [
          {
            label: "Affected mode",
            status: "ruled_out",
            explanation: "The affected mode is disabled.",
            citations: [handler.proof.sink.callSite],
          },
        ],
      },
    };
    await run(["record-assessments"], {
      items: [{ id: "handler", observationId: id, use }],
    });
    const { report } = await run(["draft"]);
    expect((await run(["finalize"])).report).toEqual(report);
    const issue = report.vulnerabilities[0];
    expect(issue.result.verdict).toBe(expected);
    const limits = expected === "unknown" ? 1 : 0;
    expect(issue.analyses[0].coverage.limitations).toHaveLength(limits);
    const [section] = prepareDependencyReport(report).sections;
    expect(captureCounts(section!.observations).limits).toHaveLength(limits);
  },
);

test("captured uses stay within the selected labels, query window and workload", async () => {
  await using dir = await scopedTemporaryDirectory("hosted-scope-");
  const { repo, run } = await fixture(dir.path);
  await run(["init", ...hypothesis, "--repo", repo], {
    sinks: [{ ...decodeSink, affectedVersions: ["2.0.0"] }],
  });
  const labels = { service: "api" };
  const staging = { ...labels, environment: "staging" };
  const api = { workload: staging.service, environment: staging.environment };
  const query = { selectors: { labels }, window };
  const frames = [{ name: "decode" }, { name: "handler" }];
  const sample = { frames, labels: staging, observedAt: window.start };
  const stacks = [
    { ...sample, labels: { ...staging, service: "worker" } },
    { ...sample, observedAt: "2026-01-02T00:00:00.000001Z" },
    { ...sample, observedAt: window.end },
    { ...sample, labels: api },
  ];
  await run(["record-observations"], {
    format: "codex-security.stacks/v2",
    captures: [{ query, stacks }, { stacks: [{ frames }, { frames, labels }] }],
  });
  const { observations } = await run(["next"]);
  const worker = { ...api, workload: "worker" };
  function submit(i: number, place = api, verdict = "ruled_out") {
    const { id, receiptId } = observations[i];
    const use = {
      ...handler,
      verdict,
      place,
      evidence: [{ path, startLine: 1, endLine: 2, supports: ["exclusion"] }],
      receiptSelections: selectFrames(receiptId),
    };
    return run(["record-assessments"], {
      items: [{ id: "call-" + i, observationId: id, use }],
    });
  }
  await expect(submit(0, worker)).rejects.toThrow(/label service/i);
  await expect(submit(1)).rejects.toThrow(/query window/i);
  await expect(submit(2, worker)).rejects.toThrow(/workload/i);
  await expect(
    submit(2, { ...api, environment: "production" }),
  ).rejects.toThrow(/environment/i);
  await expect(submit(3)).rejects.toThrow(/label service/i);
  await expect(submit(4)).rejects.toThrow(/workload/i);
  await expect(submit(5)).rejects.toThrow(/environment/i);
  await expect(submit(0, api, "unknown")).rejects.toThrow(/workload/i);
  await submit(0, worker, "unknown");
  for (const index of [1, 3, 4, 5]) await submit(index, api, "unknown");
  await submit(2);
  expect(
    (await run(["finalize"])).report.vulnerabilities[0].result.verdict,
  ).toBe("unknown");
});

test.skipIf(process.platform !== "linux")(
  "init rejects a non-UTF-8 resolved path before binding a sibling checkout",
  async () => {
    await using dir = await scopedTemporaryDirectory("hosted-checkout-");
    const { repo, run } = await fixture(dir.path);
    const sibling = repo + "\uFFFD";
    await rename(repo, sibling);
    const raw = Buffer.concat([Buffer.from(repo), Buffer.from([0xff])]);
    const alias = join(dir.path, "selected");
    await mkdir(raw);
    try {
      await symlink(raw, alias);
      await expect(
        run(["init", ...hypothesis, "--repo", alias]),
      ).rejects.toThrow("Repository path cannot be represented as UTF-8");
      await expect(run(["next"])).rejects.toThrow("Run init first");
      expect(
        await run(["init", ...hypothesis, "--repo", sibling]),
      ).toMatchObject({
        stage: "investigation",
      });
    } finally {
      await rmdir(raw);
    }
  },
);

test("init requires exactly one subject and accepts an initial capture for a package hypothesis", async () => {
  await using dir = await scopedTemporaryDirectory("hosted-hypothesis-");
  const { repo, run } = await fixture(dir.path);
  const path = join(dir.path, "capture.json");
  await writeFile(path, JSON.stringify(document("handler")));
  using lookup = spyOn(globalThis, "fetch").mockRejectedValue(
    new Error("Unexpected lookup"),
  );
  await expect(run(["init", "--repo", repo])).rejects.toThrow(
    /subject|CVE|required|usage/i,
  );
  await expect(
    run(["init", ...hypothesis, "--repo", repo], { cve }),
  ).rejects.toThrow(/cve|unrecognized/i);
  const initial = await run([
    "init",
    ...hypothesis,
    "--repo",
    repo,
    "--analyzer-input",
    "stacks=" + path,
  ]);
  expect(initial).toMatchObject({
    stage: "investigation",
    hypothesis: { package: hypothesis[0], description: hypothesis[2] },
    scopes: [{ component: "sample-codec", ecosystem: "npm" }],
    observations: [{ id: "captures/0/stacks/0" }],
  });
  await expect(run(["init", cve, "--repo", repo])).rejects.toThrow(
    /different subject/,
  );
  expect(lookup).not.toHaveBeenCalled();
});

test("pasted documents and stored receipts append once, preserving existing IDs and original receipts", async () => {
  await using dir = await scopedTemporaryDirectory("hosted-observations-");
  const { repo, run } = await fixture(dir.path);
  await run(["init", ...hypothesis, "--repo", repo]);
  const append = (input: unknown) => run(["record-observations"], input);
  const pasted = document("worker");
  const result = await append(pasted);
  expect(result).toEqual({ observationIds: ["captures/0/stacks/0"] });
  expect(
    await append({ captures: pasted.captures, format: pasted.format }),
  ).toEqual(result);
  const [first] = (await run(["next"])).observations;
  const original = await run(["read-evidence"], { id: first.receiptId });
  await expect(append({ receiptId: "missing" })).rejects.toThrow(
    /unknown receipt/i,
  );
  await expect(
    append({ ...pasted, captures: [...pasted.captures, { stacks: [] }] }),
  ).rejects.toThrow(/empty capture/i);
  const request = {
    server: "debugger",
    tool: "inspect",
    arguments: { process: "job" },
    result: { structuredContent: document("job") },
  };
  const { receiptId } = await run(["record-evidence"], request);
  expect(await run(["record-evidence"], request)).toMatchObject({ receiptId });
  expect(
    await run(["record-evidence"], { ...request, kind: "runtime" }),
  ).toMatchObject({ receiptId });
  const saved = await append({ receiptId });
  expect(saved).toEqual({ observationIds: ["captures/1/stacks/0"] });
  expect(await append({ receiptId })).toEqual(saved);
  const next = await run(["next"]);
  expect(next.observations).toHaveLength(2);
  expect(next.observations[0]).toEqual(first);
  expect(next.graph.witnesses_found).toBe(2);
  expect(await run(["read-evidence"], { id: first.receiptId })).toEqual(
    original,
  );
  expect(
    await run(["read-evidence"], { id: next.observations[1].receiptId }),
  ).toMatchObject({
    arguments: { sourceReceiptId: receiptId },
    result: {
      structuredContent: {
        stack: { frames: [{ name: "decode" }, { name: "job" }] },
      },
    },
  });
  expect(await run(["read-evidence"], { id: receiptId })).toMatchObject({
    server: request.server,
    tool: request.tool,
    result: request.result,
    arguments: {
      arguments: request.arguments,
      verification: "unverified",
      provenance: "caller_imported",
    },
  });
  await expect(run(["draft"])).rejects.toThrow(/missing observations/i);
});

test("a finalized investigation from another report version gives recovery instructions", async () => {
  await using dir = await scopedTemporaryDirectory("hosted-version-");
  const { repo, run, state } = await fixture(dir.path);
  await run(["init", ...hypothesis, "--repo", repo]);
  const prior = { report: { schemaVersion: 3, status: "complete" } };
  const db = openSqliteDatabase(state);
  try {
    const json = JSON.stringify(prior);
    db.prepare(
      "INSERT INTO records(kind,id,value) VALUES('investigation','final',?)",
    ).run(json);
    expect(await run(["query-claims"], {})).toEqual({ claims: [] });
    for (const args of [
      ["next"],
      ["finalize", "--json"],
      ["finalize", "--format", "md", "--report-file", "review.md"],
      ["finalize", "--format", "html", "--report-file", "review.html"],
    ])
      await expect(run(args)).rejects.toThrow(
        /schema version 3.*original.*new --state/u,
      );
    expect(
      db
        .prepare(
          "SELECT value FROM records WHERE kind='investigation' AND id='final'",
        )
        .get()?.["value"],
    ).toBe(json);
  } finally {
    db.close();
  }
});

test("saved reports must match the pinned investigation and their findings", async () => {
  await using dir = await scopedTemporaryDirectory("hosted-final-");
  const { repo, run, state } = await fixture(dir.path);
  await run(["init", ...hypothesis, "--repo", repo]);
  await run(["record-assessments"], {
    items: [{ id: "handler", use: handler }],
  });
  const report = hostedReportSchema.parse((await run(["finalize"])).report);
  const [issue] = report.vulnerabilities;
  const [analysis] = issue.analyses;
  using db = openSqliteDatabase(state);
  const replace = db.prepare(
    "UPDATE records SET value=? WHERE kind='investigation' AND id='final'",
  );
  const current = db.prepare(
    "SELECT value FROM records WHERE kind='investigation' AND id='final'",
  );
  async function reject(changes: object, error: RegExp) {
    const value = JSON.stringify({ report: { ...report, ...changes } });
    replace.run(value);
    await expect(run(["finalize", "--json"])).rejects.toThrow(error);
    expect(current.get()?.["value"]).toBe(value);
  }
  for (const change of [
    { target: { ...report.target, sha: "a".repeat(40) } },
    { target: { ...report.target, repository: "other" } },
    { subject: { kind: "advisory", id: cve } },
    { vulnerabilities: [{ ...issue, description: "Different hypothesis" }] },
  ])
    await reject(change, /does not match the pinned investigation/u);

  const invalid = /Invalid investigation record investigation\/final/u;
  await reject({ target: undefined }, invalid);
  await reject({ vulnerabilities: [] }, invalid);
  await reject({ vulnerabilities: [issue, issue] }, invalid);
  for (const change of [
    { analyses: [] },
    { analyses: [analysis, analysis] },
    { analyses: [{ ...analysis, coverage: undefined }] },
    { analyses: [{ ...analysis, audit: undefined }] },
    { findings: [{ ...issue.findings[0], analyzer: "stacks" }] },
    { findings: [{ ...issue.findings[0], conclusionClaim: undefined }] },
    { result: { ...issue.result, verdict: "ruled_out" } },
    { result: { ...issue.result, verdict: "exploitable" } },
    { result: { ...issue.result, review: { status: "approved" } } },
    ...[[], [0, 0], [9]].map((findingRefs) => ({
      result: { ...issue.result, findingRefs },
    })),
  ])
    await reject({ vulnerabilities: [{ ...issue, ...change }] }, invalid);
  replace.run(JSON.stringify({ report }));
  expect(await run(["finalize", "--json"])).toEqual({ report });
});

test("draft exports stay editable and finalization seals the reviewed revision", async () => {
  await using dir = await scopedTemporaryDirectory("hosted-draft-");
  const { repo, run, state } = await fixture(dir.path);
  const initial = await run(["init", ...hypothesis, "--repo", repo]);
  const capture = document("handler");
  await run(["record-observations"], capture);
  const [sample] = (await run(["next"])).observations;
  const use = { ...handler, receiptSelections: selectFrames(sample.receiptId) };
  const submit = (reason: string, expectedRevision: number) =>
    run(["record-assessments"], {
      items: [
        {
          id: "one",
          observationId: sample.id,
          use: { ...use, reason },
          expectedRevision,
        },
      ],
    });
  await submit(handler.reason, 0);
  const filename = " draft.json";
  const reportPath = join(dir.path, filename);
  const draft = await run(["draft", "--json", "--report-file", filename]);
  expect(JSON.parse(await readFile(reportPath, "utf8"))).toEqual(draft.report);
  const issue = draft.report.vulnerabilities[0];
  // Importing the same capture at initialization must give the same digest.
  const input = join(dir.path, "capture.json");
  await writeFile(input, JSON.stringify(capture));
  const upfront = await prepareStackInput({
    repository: repo,
    hypothesis: initial.hypothesis,
    input,
  });
  expect(issue.analyses[0].audit.inputDigest).toBe(upfront.inputDigest);
  expect(issue.findings[0]).toMatchObject({
    observationId: sample.id,
    conclusionClaim: { id: "one" },
  });
  expect(issue.analyses[0].coverage.observations).toEqual({
    ids: [sample.id],
    observed: 1,
    noMatch: 0,
    noCoverage: 0,
  });
  expect(renderDependencyReport(draft.report)).toContain("decode");
  expect(renderDependencyReportMarkdown(draft.report)).toContain(sample.id);
  const storedFinal = () => {
    const store = new DependencyAttemptStore(state, { create: false });
    try {
      return store.get("investigation", "final");
    } finally {
      store.close();
    }
  };
  expect(storedFinal()).toBeUndefined();
  const reason =
    "The imported decode function accepts bytes from req.body without validation.";
  await submit(reason, 1);
  await expect(submit(handler.reason, 1)).rejects.toThrow(/expected revision/);
  const revised = await run(["draft"]);
  expect(revised.report.vulnerabilities[0].findings[0]).toMatchObject({
    reason,
    conclusionClaim: { id: "one", revision: 2 },
  });
  expect(storedFinal()).toBeUndefined();
  expect(await run(["finalize"])).toEqual(revised);
  expect(storedFinal()).toEqual(revised);
  expect(await run(["finalize"])).toEqual(revised);
  await expect(run(["record-observations"], document("new"))).rejects.toThrow(
    /finalized/,
  );
  await expect(submit(handler.reason, 2)).rejects.toThrow(/finalized/);
  using db = openSqliteDatabase(state);
  db.prepare(
    "UPDATE records SET value = ? WHERE kind = 'investigation' AND id = 'final'",
  ).run(JSON.stringify({ report: null }));
  await expect(run(["finalize", "--json"])).rejects.toThrow(
    /Invalid investigation record investigation\/final/u,
  );
});

test("profiler receipts preserve page coverage and convert root-first frames once", async () => {
  await using dir = await scopedTemporaryDirectory("hosted-profiler-");
  const { repo, run } = await fixture(dir.path);
  await run(["init", ...hypothesis, "--repo", repo], { sinks: [decodeSink] });
  const recordQuery = (result: unknown) =>
    run(["record-evidence"], {
      server: "profiler",
      tool: "inspect",
      result,
    });
  const append = (receiptId: string) =>
    run(["record-observations"], { receiptId });
  const graph = {
    format: "codex-security-graph-evidence/v1",
    frame_order: "root_first",
    metadata: {
      clickhouse_query_id: "query-id",
      scope: {
        service: "sample",
        ...window,
        query: {
          kind: "pair",
          requestTag: "profiler-request-tag",
          sources: [{ name: "request" }],
          sinks: [{ name: "decode" }],
        },
      },
      coverage: { result_complete: false },
      limits: { truncated: false },
    },
    observations: [
      {
        id: "call",
        kind: "sampled_stack",
        scope: { service: "sample", window, stack_key: "opaque-key" },
        frames: ["request", "decode"].map((name) => ({
          kind: "function",
          name,
          attributes: { name, language: "javascript" },
        })),
      },
    ],
  };

  const receipt = await recordQuery(graph);
  await append(receipt.receiptId);
  const [sample] = (await run(["next"])).observations;
  expect(sample).toMatchObject({
    id: "captures/0/stacks/0",
    sinkMatches: [],
    leads: [{ sinkId: "decode", rawIndex: 0 }],
  });
  const evidence = await run(["read-evidence"], { id: sample.receiptId });
  expect(evidence.result.structuredContent).toMatchObject({
    query: { coverage: "partial" },
    stack: { frames: [{ name: "decode" }, { name: "request" }] },
  });
  expect(evidence.result.structuredContent.stack.labels).toEqual({
    service: "sample",
  });
  expect(evidence.result.structuredContent.query.selectors.query).toEqual(
    graph.metadata.scope.query,
  );
  const use = {
    ...handler,
    verdict: "unknown",
    receiptSelections: selectFrames(sample.receiptId),
  };
  await run(["record-assessments"], {
    items: [{ id: "sample", observationId: sample.id, use }],
  });
  const { report } = await run(["draft"]);
  const receipts = report.vulnerabilities[0].analyses[0].evidence.receipts;
  expect(receipts[sample.receiptId].query).toEqual({
    coverage: "partial",
    window,
    selectors: { labels: { service: "sample" } },
  });
  expect(JSON.stringify(report)).not.toContain("profiler-request-tag");
  const empty = {
    ...graph,
    metadata: {
      ...graph.metadata,
      status: "empty_matches",
      coverage: { result_complete: true },
    },
    observations: [],
  };
  for (const [result, status] of [
    [empty, "no_match"],
    [{ ...empty, nextCursor: "more" }, "no_coverage"],
    [{ structuredContent: empty, nextCursor: "more" }, "no_coverage"],
    [{ ...empty, nextCursor: 1 }, "no_coverage"],
    [{ ...empty, metadata: { ...empty.metadata, limits: {} } }, "no_coverage"],
  ] as const) {
    const saved = await recordQuery(result);

    await append(saved.receiptId);
    expect((await run(["next"])).observations.at(-1).status).toBe(status);
  }
  const page = { query: { coverage: "complete" }, stacks: [] };
  const bulk = await recordQuery({
    format: "codex-security.stacks/v2",
    captures: [page, { ...page, origin: "second search" }],
  });
  expect(await append(bulk.receiptId)).toEqual({
    observationIds: ["captures/6", "captures/7"],
  });
  const inferred = await recordQuery({
    ...graph,
    metadata: {
      ...graph.metadata,
      join_basis: "inferred_creator_code",
      instance_correlation_verified: false,
    },
  });

  await expect(append(inferred.receiptId)).rejects.toThrow();
  expect((await run(["next"])).observations).toHaveLength(8);
});

test("empty searches stay in coverage and require current evidence at export", async () => {
  await using dir = await scopedTemporaryDirectory("hosted-empty-");
  const { repo, run } = await fixture(dir.path);
  await run(["init", ...hypothesis, "--repo", repo]);
  await run(["record-observations"], {
    format: "codex-security.stacks/v2",
    captures: [{ query: { coverage: "partial" }, stacks: [] }],
  });
  const [{ id, receiptId }] = (await run(["next"])).observations;
  const receiptSelections = [
    { receiptId, textBlock: null, record: ["status"] },
  ];
  const premise = async (expectedRevision: number, statement: string) =>
    (
      await run(["record-claims"], {
        claims: [
          {
            id: "search",
            scope: "decoder",
            expectedRevision,
            statement,
            sources: [],
            receiptIds: [],
            receiptSelections,
            dependencies: [],
          },
        ],
      })
    ).claims;
  const reason = "The profiler returned only part of the requested window.";
  const assess = (expectedRevision: number, premises: unknown[]) =>
    run(["record-assessments"], {
      items: [
        {
          id: "gap",
          expectedRevision,
          observationId: id,
          disposition: {
            scope: "1.1",
            kind: "unresolved",
            reason,
            locations: [],
            evidence: [],
            observations: [],
            receiptSelections,
            premises,
          },
        },
      ],
    });
  const initial = await premise(0, "The search returned no frames.");
  await assess(0, initial);
  {
    using ledger = spyOn(DependencyAttemptStore.prototype, "claims");
    using individual = spyOn(DependencyAttemptStore.prototype, "claim");
    const draft = await run(["draft"]);
    const { coverage } = draft.report.vulnerabilities[0].analyses[0];
    expect(coverage.dispositions[0].supportingClaims).toEqual(initial);
    expect(ledger).toHaveBeenCalledTimes(1);
    expect(individual).not.toHaveBeenCalled();
  }
  const revised = await premise(1, reason);
  await expect(run(["draft"])).rejects.toThrow(/stale supporting premise/);
  await assess(1, revised);
  const { report } = await run(["finalize"]);
  const [issue] = report.vulnerabilities;
  expect(issue.findings).toEqual([]);
  expect(await run(["finalize"])).toEqual({ report });
  expect(issue.result.verdict).toBe("unknown");
  expect(issue.analyses[0].coverage).toMatchObject({
    observations: { ids: [id], observed: 0, noMatch: 0, noCoverage: 1 },
    dispositions: [
      {
        observationId: id,
        kind: "unresolved",
        reason,
        supportingClaims: revised,
      },
    ],
  });
});

test("export rechecks premise receipts and observations before sealing", async () => {
  await using dir = await scopedTemporaryDirectory("hosted-bindings-");
  const { repo, run, state } = await fixture(dir.path);
  await run(["init", ...hypothesis, "--repo", repo]);
  const tool = { server: "debugger", tool: "inspect" };
  const capture = async (value: string) =>
    (await run(["record-evidence"], { ...tool, result: { value } })).receiptId;
  const selected = await capture("projection");
  const whole = await capture("quote");
  const premise = await capture("premise");
  const { claims } = await run(["record-claims"], {
    claims: [
      {
        id: "scope",
        scope: "decoder",
        expectedRevision: 0,
        statement: "The decoder is in scope.",
        sources: [],
        receiptIds: [premise],
        dependencies: [],
        receiptSelections: [
          { receiptId: selected, textBlock: null, record: ["value"] },
        ],
      },
    ],
  });
  const observation = {
    ...tool,
    sha256: whole,
    supports: ["context"],
    reason: "Observed in the debugger.",
    quote: "quote",
  };
  const use = { ...handler, premises: claims, observations: [observation] };
  await run(["record-assessments"], { items: [{ id: "request", use }] });
  const draft = await run(["draft"]);
  const store = new DependencyAttemptStore(state);
  try {
    const result = { structuredContent: { value: "changed" } };
    for (const [id, change] of [
      [selected, { result }],
      [selected, { arguments: { changed: true } }],
      [whole, { result }],
      [whole, { tool: "other" }],
      [premise, { result }],
    ] as const) {
      const original = store.get("evidence", id)!;
      store.set("evidence", id, { ...original, ...change });
      await expect(run(["finalize"])).rejects.toThrow(
        "Changed cited receipt " + id,
      );
      expect(store.has("investigation", "final")).toBe(false);
      store.set("evidence", id, original);
    }
    const projection = store.get("evidence", selected)!;
    using db = openSqliteDatabase(state);
    db.prepare("DELETE FROM records WHERE kind = 'evidence' AND id = ?").run(
      selected,
    );
    await expect(run(["draft"])).rejects.toThrow(
      "Missing cited receipt " + selected,
    );
    store.set("evidence", selected, projection);
    expect(await run(["finalize"])).toEqual(draft);
  } finally {
    store.close();
  }
});

test("a file receipt must match the supplied digest and cannot impersonate a host capture", async () => {
  await using dir = await scopedTemporaryDirectory("hosted-resource-");
  const { repo, run } = await fixture(dir.path);
  await run(["init", ...hypothesis, "--repo", repo]);
  const path = join(dir.path, "debugger.json");
  const bytes = JSON.stringify(document("handler"));
  await writeFile(path, bytes);
  const request = {
    server: "debugger",
    tool: "inspect",
    resource: { path, sha256: hash("sha256", bytes) },
  };
  const { receiptId } = await run(["record-evidence"], request);
  expect(
    await run(["record-evidence"], { ...request, kind: "runtime" }),
  ).toMatchObject({ receiptId });
  await run(["record-observations"], { receiptId });
  expect((await run(["next"])).observations).toHaveLength(1);
  await writeFile(path, "changed");
  await expect(run(["record-evidence"], request)).rejects.toThrow(/SHA-256/i);
  await expect(
    run(["record-evidence"], { ...request, server: "stack-packet" }),
  ).rejects.toThrow(/host capture server/i);
});
