import { expect, spyOn, test } from "bun:test";
import {
  chmod,
  cp,
  mkdir,
  readFile,
  rename,
  symlink,
  writeFile,
} from "node:fs/promises";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { Readable } from "node:stream";
import { main, runCodexSkillCommand } from "../src/cli.js";
import { parse as parseToml } from "smol-toml";
import { DependencyAttemptStore } from "../src/exploitability/attempt-store.js";
import {
  analyzeAdvisoryTriggers,
  lookupDependencyAdvisory,
} from "../src/exploitability/advisory.js";
import {
  captureWorkItems,
  indexStackPacket,
  prepareStackInput,
  prepareStackPacket,
  readStackPacket,
} from "../src/exploitability/analyzers/stacks/packet.js";
import { resolveSink } from "../src/exploitability/analyzers/stacks/sinks.js";
import type { StackInvestigationReport } from "../src/exploitability/analyzers/stacks/assessment.js";
import {
  dependencyClaimHash,
  type DependencyClaimReference,
} from "../src/exploitability/analyzers/stacks/claims.js";
import {
  executeStackRun,
  readFinalStackReport,
} from "../src/exploitability/analyzers/stacks/run.js";
import { manualStackExploitabilityReport } from "../src/exploitability/check-output.js";
import { prepareDependencyReport } from "../src/exploitability/report/model.js";
import { inspectPath } from "../src/exploitability/report/path.js";
import { capture, dependencies } from "./cli-fixtures.js";
import { git } from "./git-fixture.js";
import { createCliTest } from "./support/cli-run.js";
import { synthesisAnswer } from "./support/dependency-report-fixtures.js";
import { requestMetadata } from "./support/request-metadata.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const cve = "CVE-2099-0001";
const condition = "Caller controls the decoder input.";
const callerEvidence = { path: "app.js", startLine: 1, endLine: 2 };
async function sample(
  root: string,
  bindSource: boolean,
  callerSource = "export function request(bytes) {\n  return decode(bytes);\n}\n",
) {
  const repo = join(root, "target");
  await mkdir(repo);
  git(repo, "init", "--quiet");
  await writeFile(join(repo, "app.js"), callerSource);
  git(repo, "add", "app.js");
  git(
    repo,
    "-c",
    "commit.gpgSign=false",
    "commit",
    "--quiet",
    "-m",
    "Add sample caller",
  );
  const sha = git(repo, "rev-parse", "HEAD");
  const source = {
    id: "input",
    function: "request",
  };
  const sink = {
    id: "decode",
    function: "decode",
    package: "sample-codec",
    versionScheme: "semver",
    affectedVersions: ["<2.0.0"],
    preconditions: [condition],
  };
  const stack = {
    labels: { service: "decoder" },
    frames: [
      {
        name: "decode",
        offset: "9007199254740993",
        package: {
          name: sink.package,
          version: "1.0.0",
          provenance: "sample process",
        },
        ...(bindSource && { sourceRevision: sha }),
      },
      { name: "request", location: "app.js", line: 2 },
    ],
  };
  const documents = {
    sources: { format: "codex-security.sources/v2", sources: [source] },
    sinks: {
      format: "codex-security.sinks/v2",
      cve,
      advisory: {
        url: "https://example.invalid/advisories/decoder",
        summary: "Sample decoder accepts an invalid length.",
      },
      sinks: [sink],
    },
    stacks: {
      format: "codex-security.stacks/v2",
      captures: [
        {
          origin: "debugger backtrace",
          query: {
            selectors: { function: sink.function },
            coverage: "complete",
            window: {
              start: "2026-01-01T00:00:00Z",
              end: "2026-01-02T00:00:00Z",
            },
          },
          stacks: [stack],
        },
      ],
    },
  };
  for (const [role, doc] of Object.entries(documents))
    await writeFile(join(root, role + ".json"), JSON.stringify(doc));
  return {
    repo,
    sourcesPath: join(root, "sources.json"),
    sinksPath: join(root, "sinks.json"),
    stacksPath: join(root, "stacks.json"),
  };
}

type Sample = Awaited<ReturnType<typeof sample>>;

function packetOptions(files: Sample, inputsDir: string) {
  return {
    cve,
    ...files,
    repository: files.repo,
    inputsDir,
    toolRevision: "test",
  };
}

function mockAdvisory() {
  return spyOn(globalThis, "fetch").mockResolvedValue(
    Response.json({ id: cve, details: condition }),
  );
}

async function startPacket(root: string, files: Sample) {
  const inputs = join(root, "packet");
  const state = join(root, "attempt.sqlite");
  const packet = await prepareStackPacket(packetOptions(files, inputs));
  using lookup = mockAdvisory();
  const ready = await executeStackRun("init", {
    state,
    repo: files.repo,
    inputs,
  });
  const call = (command: string, input?: unknown) =>
    executeStackRun(command, { state, input });
  if (packet.manifest.advisoryDetails) expect(lookup).not.toHaveBeenCalled();
  if (packet.sinks.sinks && !packet.manifest.triggerAnalysis)
    await call("record-trigger-analysis", {
      triggerAnalysis: packet.sinks.sinks.map(({ id }) => ({
        sinkId: id,
        conditions: [],
      })),
    });
  return { inputs, state, packet, ready, call };
}

async function startProof(root: string, files: Sample) {
  const { inputs, state } = await startPacket(root, files);
  return { inputs, ...(await capturedProof(state)) };
}
async function capturedProof(
  state: string,
  reason = "The caller supplies bytes to decode.",
) {
  const call = (command: string, input?: unknown) =>
    executeStackRun(command, { state, input });
  const { workItem, receiptId, rootFirstRawIndices } = (await call("next")) as {
    workItem: { id: string; stack: { frames: { package?: unknown }[] } };
    receiptId: string;
    rootFirstRawIndices: number[];
  };
  const capture = { ...workItem, receiptId, rootFirstRawIndices };
  const write = {
    operationId: "proof",
    claims: [
      {
        id: "caller",
        scope: "sample caller",
        payload: reason,
        evidence: [callerEvidence],
        receiptSelections: capture.stack.frames.flatMap((frame, index) =>
          index === 0 || frame.package
            ? [
                {
                  receiptId,
                  textBlock: null,
                  record: ["stack", "frames", index],
                },
              ]
            : [],
        ),
      },
    ],
  };
  const { claims } = (await call("record-claims", write)) as {
    claims: DependencyClaimReference[];
  };
  const row = {
    workItemId: workItem.id,
    reason: "The caller supplies the decoder input.",
    verdict: "exploitable",
    supportingClaims: claims,
    attackerControlClaim: claims[0],
    use: {
      location: "decoder",
      component: "sample-codec",
      version: "1.0.0",
      deployment: "confirmed",
      verdict: "exploitable",
      reason: "The captured build accepts the input.",
      evidence: [
        {
          ...callerEvidence,
          supports: ["affected_copy", "affected_use", "running", "access"],
        },
      ],
      proof: {
        sink: { function: "decode", callSite: { path: "app.js", line: 2 } },
        conditions: [
          {
            label: condition,
            status: "met",
            explanation: "The parameter is passed to decode.",
            citations: [{ path: "app.js", line: 2 }],
          },
        ],
      },
    },
  };
  return { state, call, capture, claims, write, row };
}

test("an investigator can report an unknown trigger for a captured package hypothesis", async () => {
  await using dir = await scopedTemporaryDirectory("stack-reachability-");
  const files = await sample(dir.path, true);
  const state = join(dir.path, "live.sqlite");
  const { sinks } = JSON.parse(await readFile(files.sinksPath, "utf8"));
  const hypothesis = {
    package: "npm:sample-codec",
    description: "Did decode run on version 1.0.0?",
  };
  await executeStackRun("init", {
    state,
    repo: files.repo,
    input: {
      hypothesis,
      sinks: [{ ...sinks[0], preconditions: [], affectedVersions: ["1.0.0"] }],
    },
  });
  await executeStackRun("record-observations", {
    state,
    input: JSON.parse(await readFile(files.stacksPath, "utf8")),
  });
  const { call, row, claims } = await capturedProof(state);
  const question = "What condition would make this call vulnerable?";
  await call("record-assessments", {
    items: [
      {
        workItemId: row.workItemId,
        verdict: "unknown",
        reason: "Observed decode in 1.0.0.",
        supportingClaims: claims,
        remainingQuestions: [question],
        questionChecks: [
          {
            question,
            claims,
            checked: "Matched the captured package and version.",
            missingEvidence: "No vulnerability condition was supplied.",
          },
        ],
      },
    ],
  });
  expect(await call("finalize")).toMatchObject({
    hypothesis,
    verdict: "unknown",
    assessments: [{ sinkMatches: [{ sinkId: sinks[0].id, rawIndex: 0 }] }],
  });
});

test("a PyPI exclusion accounts for every spelling of the captured package", async () => {
  await using dir = await scopedTemporaryDirectory("stack-pypi-copies-");
  const files = await sample(dir.path, true);
  const state = join(dir.path, "live.sqlite");
  const { sinks } = JSON.parse(await readFile(files.sinksPath, "utf8"));
  const hypothesis = {
    package: "PyPI:sample_codec",
    description: "Does caller input reach the affected decoder?",
  };
  await executeStackRun("init", {
    state,
    repo: files.repo,
    input: {
      hypothesis,
      sinks: [
        { ...sinks[0], versionScheme: "pep440", affectedVersions: ["==1.0.0"] },
      ],
    },
  });
  const raw = JSON.parse(await readFile(files.stacksPath, "utf8"));
  const frames = raw.captures[0].stacks[0].frames;
  frames[0].package.version = "2.0.0";
  const affected = structuredClone(frames[0]);
  affected.package.name = "sample_codec";
  affected.package.version = "1.0.0+cpu";
  frames.splice(1, 0, affected);
  await executeStackRun("record-observations", { state, input: raw });
  const { call, capture, row } = await capturedProof(state);
  expect(capture).toMatchObject({
    sinkMatches: [
      { sinkId: "decode", rawIndex: 0 },
      { sinkId: "decode", rawIndex: 1 },
    ],
  });
  await expect(
    call("record-assessments", {
      items: [
        {
          workItemId: row.workItemId,
          verdict: "ruled_out",
          reason: "Only the fixed copy ran.",
          supportingClaims: row.supportingClaims,
          frameIndices: [0],
        },
      ],
    }),
  ).rejects.toThrow();
  const use = { ...row.use, component: "Sample..Codec", version: "1.0.0+cpu" };
  await call("record-assessments", {
    items: [{ ...row, use, frameIndices: [0] }],
  });
  const report = await call("finalize");
  expect(report).toMatchObject({
    verdict: "exploitable",
    sinks: [{ package: "sample-codec" }],
    assessments: [
      {
        stack: {
          frames: [
            { rawIndex: 0, frame: { package: { name: "sample-codec" } } },
            { rawIndex: 1, frame: { package: { name: "sample_codec" } } },
          ],
        },
      },
    ],
  });
  const section = prepareDependencyReport(
    manualStackExploitabilityReport(report),
  ).sections[0]!;
  const finding = section.prepared!.findings[0]!;
  expect(
    inspectPath(finding, section.stack?.target).destination?.rawIndex,
  ).toBe(1);
});

test("a standalone CVE report resolves a PyPI alias without its original catalog", async () => {
  await using dir = await scopedTemporaryDirectory("stack-cve-pypi-");
  const files = await sample(dir.path, true);
  const catalog = JSON.parse(await readFile(files.sinksPath, "utf8"));
  const sink = {
    ...catalog.sinks[0],
    ecosystem: "PyPI",
    package: "Sample_Codec",
  };
  catalog.sinks = [sink, { ...sink, id: "also-decode" }];
  await writeFile(files.sinksPath, JSON.stringify(catalog));
  const { call, row } = await startProof(dir.path, files);
  await call("record-assessments", {
    items: [{ ...row, use: { ...row.use, component: "sample.codec" } }],
  });
  const report = await call("finalize");
  expect(report).not.toHaveProperty("sinks");
  const section = prepareDependencyReport(
    manualStackExploitabilityReport(report),
  ).sections[0]!;
  const finding = section.prepared!.findings[0]!;
  expect(
    inspectPath(finding, section.stack?.target).destination?.rawIndex,
  ).toBe(0);
});

test("only known PyPI sinks normalize package names when matching frames", () => {
  const sink = {
    id: "decode",
    function: "decode",
    package: "sample-codec",
    versionScheme: "pep440",
    affectedVersions: ["==1.0.0"],
    preconditions: [],
  };
  const capture = {
    stacks: [
      {
        frames: [
          {
            name: "decode",
            package: {
              name: "Sample._Codec",
              version: "1.0.0",
              provenance: "loaded module",
            },
          },
        ],
      },
    ],
  };
  const matches = (extra: { ecosystem?: string }) =>
    captureWorkItems(capture, 0, [resolveSink({ ...sink, ...extra })])[0]!
      .sinkMatches;
  expect(matches({ ecosystem: "PyPI" })).toEqual([
    { sinkId: "decode", rawIndex: 0 },
  ]);
  expect(matches({ ecosystem: "npm" })).toEqual([]);
  expect(matches({ ecosystem: " PyPI " })).toEqual([]);
  expect(matches({})).toEqual([]);
});

test("trigger analysis checks quotations and addresses each supplied sink", async () => {
  const quote = "The decoder must accept a caller-supplied length.";
  const { advisories } = await lookupDependencyAdvisory(
    cve,
    undefined,
    async () => Response.json({ id: cve, details: quote }),
  );
  const sink = {
    function: "decode",
    package: "codec",
    versionScheme: "semver",
    affectedVersions: ["<2"],
    preconditions: [],
  };
  const input = {
    cve,
    advisoryDetails: advisories,
    sinks: [
      { ...sink, id: "decode" },
      { ...sink, id: "another" },
    ],
  };
  const condition = {
    label: "Caller controls length.",
    advisoryId: cve,
    quote,
  };
  const first = { sinkId: "decode", conditions: [condition] };
  const second = { sinkId: "another", conditions: [] };
  const analyze = (output: unknown) =>
    analyzeAdvisoryTriggers(input, async () => JSON.stringify(output));
  expect(await analyze([first, second])).toEqual([first, second]);
  await expect(analyze([first])).rejects.toThrow(/Missing trigger analysis/);
  await expect(analyze([first, first])).rejects.toThrow(/repeated sink/);
  for (const changed of [
    { quote: "Only under an invented configuration." },
    { advisoryId: "other" },
  ]) {
    await expect(
      analyze([
        { ...first, conditions: [{ ...condition, ...changed }] },
        second,
      ]),
    ).rejects.toThrow(/exact quote/);
  }
});

test("the CLI prints the bundled investigation skill", async () => {
  const cli = createCliTest(main);
  const deps = dependencies();
  deps.environment["CODEX_SECURITY_ENABLE_DEPENDENCY_EXPLOITABILITY"] = "1";
  expect(
    await cli.runCli(["exploitability", "run", "skill"], deps),
    cli.stderr.text(),
  ).toBe(0);
  expect(cli.stdout.text().trimEnd()).toBe(
    (
      await readFile(
        new URL("../docs/dependency-exploitability/SKILL.md", import.meta.url),
        "utf8",
      )
    ).trimEnd(),
  );
});

test("hosted runs freeze quoted advisory conditions and resume the original worklist offline", async () => {
  await using dir = await scopedTemporaryDirectory("stack-advisory-");
  const files = await sample(dir.path, true);
  const inputs = join(dir.path, "packet");
  const state = join(dir.path, "attempt.sqlite");
  const packet = await prepareStackPacket(packetOptions(files, inputs));
  const options = { inputs, repo: files.repo, state };
  const quote = "The decoder must receive unvalidated bytes.";
  using lookup = spyOn(globalThis, "fetch")
    .mockRejectedValue(new Error("Offline"))
    .mockResolvedValueOnce(Response.json({ id: cve }))
    .mockResolvedValueOnce(Response.json({ id: cve, details: quote }));
  await expect(executeStackRun("init", options)).rejects.toThrow(
    /No advisory text/,
  );
  await executeStackRun("init", options);
  const advisoryDetails = [{ id: cve, body: quote }];
  const call = (command: string, input?: unknown) =>
    executeStackRun(command, { state, input });
  expect(await call("next")).toMatchObject({
    stage: "advisory_analysis",
    coverage: { total: 1, assessed: 0 },
    advisoryDetails,
    sinks: [{ id: "decode" }],
  });
  await expect(call("finalize")).rejects.toThrow(/record-trigger-analysis/);
  const trigger = { label: "Unvalidated bytes.", advisoryId: cve, quote };
  const triggerAnalysis = [{ sinkId: "decode", conditions: [trigger] }];
  await expect(
    call("record-trigger-analysis", {
      triggerAnalysis: [
        { sinkId: "decode", conditions: [{ ...trigger, quote: "Invented." }] },
      ],
    }),
  ).rejects.toThrow(/exact quote/);
  expect(await call("record-trigger-analysis", { triggerAnalysis })).toEqual(
    {},
  );

  await executeStackRun("init", options);
  const { id } = indexStackPacket(packet).items[0]!;
  const next = await call("next");
  expect(next).toMatchObject({
    workItem: { id },
    openQuestions: [condition, trigger.label],
  });
  expect(next).not.toHaveProperty("instructions");
  expect(next).not.toHaveProperty("guidance");
  const { row } = await capturedProof(state);
  row.use.proof.conditions.push({
    ...row.use.proof.conditions[0]!,
    label: trigger.label,
    explanation: "The caller invokes decode without validation.",
  });
  await call("record-assessments", { items: [row] });
  expect(await call("next")).toMatchObject({
    stage: "review",
    workItem: null,
    draft: { assessments: [{ workItemId: id }] },
  });
  const followUp = "Check whether request validates the length.";
  await call("record-follow-up", { workItemId: id, followUp });
  expect(await call("next")).toMatchObject({
    stage: "investigation",
    workItem: { id },
    followUp,
  });
  await expect(call("record-assessments", { items: [row] })).rejects.toThrow(
    /follow-up check/,
  );
  const reason = "app.js:2 passes the bytes directly without a length check.";
  await call("record-assessments", { items: [{ ...row, reason }] });
  const report = await call("finalize");
  expect(report).toMatchObject({
    advisoryDetails,
    triggerAnalysis,
    assessments: [{ workItemId: id, reason }],
    review: null,
    inputDigest: packet.manifest.inputDigest,
    effectiveInputDigest: expect.any(String),
  });
  expect(lookup).toHaveBeenCalledTimes(2);
  expect(report).toEqual(
    await readFinalStackReport(state, { packet, repository: files.repo }),
  );
});

test("a partial trigger proof supports potential risk but cannot establish exploitability", async () => {
  await using dir = await scopedTemporaryDirectory("stack-criteria-");
  const files = await sample(dir.path, true);
  const quote = "The decoder must receive unvalidated bytes.";
  const { advisories: advisoryDetails } = await lookupDependencyAdvisory(
    cve,
    undefined,
    async () => Response.json({ id: cve, details: quote }),
  );
  const triggerAnalysis = [
    {
      sinkId: "decode",
      conditions: [{ label: quote, quote, advisoryId: cve }],
    },
  ];
  const catalog = JSON.parse(await readFile(files.sinksPath, "utf8"));
  await writeFile(
    files.sinksPath,
    JSON.stringify({ ...catalog, advisoryDetails, triggerAnalysis }),
  );
  const { call, row, state } = await startProof(dir.path, files);
  expect(await call("next")).toMatchObject({
    advisoryDetails,
    triggerAnalysis,
    openQuestions: [condition, quote],
    sinks: [{ id: "decode", preconditions: [condition, quote] }],
  });
  await expect(call("record-assessments", { items: [row] })).rejects.toThrow(
    /condition|trigger/i,
  );
  const verdict = "potentially_exploitable";
  await call("record-assessments", {
    items: [
      {
        ...row,
        verdict,
        use: { ...row.use, verdict },
        remainingQuestions: [
          "Does the caller validate the bytes before this call?",
        ],
      },
    ],
  });
  const report = await call("finalize");
  expect(report).toMatchObject({ advisoryDetails, triggerAnalysis, verdict });
  expect(report).toEqual(await readFinalStackReport(state));
});

test("an affected version does not prove deployment or attacker control", async () => {
  await using dir = await scopedTemporaryDirectory("stack-attacker-control-");
  const files = await sample(dir.path, true);
  const { call, row } = await startProof(dir.path, files);
  await expect(
    call("record-assessments", {
      items: [{ ...row, attackerControlClaim: undefined }],
    }),
  ).rejects.toThrow(/attacker|access/i);
  await expect(
    call("record-assessments", {
      items: [{ ...row, use: { ...row.use, deployment: "configured" } }],
    }),
  ).rejects.toThrow(/deployment|running/i);
  const verdict = "potentially_exploitable";
  await expect(
    call("record-assessments", {
      items: [
        {
          ...row,
          verdict,
          use: { ...row.use, verdict, proof: undefined },
          remainingQuestions: ["Who controls the input?"],
        },
      ],
    }),
  ).rejects.toThrow(/proof|sink|call site/i);
});

for (const bindSource of [true, false]) {
  test(
    bindSource
      ? "a captured frame tied to this checkout can support a positive verdict"
      : "a captured version can support an assessment without a frame source revision",
    async () => {
      await using dir = await scopedTemporaryDirectory("stack-proof-");
      const files = await sample(dir.path, bindSource);
      const { inputs, state, call, capture, claims, write, row } =
        await startProof(dir.path, files);
      expect(capture).toMatchObject({
        receiptId: expect.stringMatching(/^capture-/),
        rootFirstRawIndices: [1, 0],
        stack: {
          frames: [
            { name: "decode", offset: "9007199254740993" },
            { name: "request" },
          ],
        },
      });
      expect(await call("record-claims", write)).toEqual({ claims });
      expect(await call("query-claims", { ids: ["caller"] })).toMatchObject({
        claims: [{ ...claims[0], state: "recorded" }],
      });
      await call("record-assessments", {
        items: [{ ...row, frameIndices: [0] }],
      });
      const report = (await call("finalize")) as StackInvestigationReport;
      expect(report).toMatchObject({
        verdict: "exploitable",
        assessments: [
          { stack: { capturedFrameCount: 2, frames: [{ rawIndex: 0 }] } },
        ],
        review: null,
        coverage: { total: 1, assessed: 1 },
      });
      expect(report).toEqual(await readFinalStackReport(state));
      // A report finalized before capture depth was stored keeps its digest on replay.
      delete report.assessments[0]!.stack!.capturedFrameCount;
      const saved = new DependencyAttemptStore(state, { create: false });
      try {
        saved.set("report", "final", report);
      } finally {
        saved.close();
      }
      expect(await readFinalStackReport(state)).toEqual(report);
      await expect(
        call("record-evidence", {
          scope: "caller",
          question: "Who supplies bytes?",
          claim: "Caller supplied bytes.",
          evidence: [callerEvidence],
        }),
      ).rejects.toThrow(/finalized/);
      await chmod(join(inputs, "stacks.json"), 0o600);
      await writeFile(
        join(inputs, "stacks.json"),
        (await readFile(join(inputs, "stacks.json"), "utf8")) + "\n",
      );
      await expect(call("next")).rejects.toThrow();
    },
  );
}

for (const [verdict, version] of [
  ["potentially_exploitable", null],
  ["exploitable", "1.0.0"],
  ["ruled_out", "2.1.0"],
  ["ruled_out", null],
] as const) {
  test(`a researched sink supports ${verdict} with ${version ?? "no known version"}`, async () => {
    await using dir = await scopedTemporaryDirectory("stack-researched-sink-");
    const guarded = verdict === "ruled_out" && version === null;
    const pkg = version ? `npm:sample-codec@${version}` : "sample-codec";
    const source = `import {decode} from "${pkg}";\nexport function request(bytes) { return decode(${guarded ? "[]" : "bytes"}); }\n`;
    const files = await sample(dir.path, false, source);
    const raw = JSON.parse(await readFile(files.stacksPath, "utf8"));
    const frames = raw.captures[0].stacks[0].frames;
    frames[0] = {
      name: "decode",
      location: "node_modules/sample-codec/index.js",
    };
    if (guarded) frames[0].package = { name: "sample-codec" };
    if (verdict === "exploitable")
      frames.splice(1, 0, { name: "decode", location: "other/codec.js" });
    await writeFile(files.stacksPath, JSON.stringify(raw));
    const { state, packet, call } = await startPacket(dir.path, files);
    const reason = guarded
      ? "The caller passes constant input."
      : `The request forwards caller bytes to ${pkg}.`;
    const { row: captured, claims, write } = await capturedProof(state, reason);
    const use = {
      ...captured.use,
      verdict,
      version,
      reason,
      evidence:
        verdict === "exploitable"
          ? [{ ...callerEvidence, supports: ["access"] }]
          : [callerEvidence],
    };
    if (guarded) {
      const guard = use.proof.conditions[0]!;
      guard.status = "ruled_out";
      guard.explanation = reason;
    }
    const row = {
      workItemId: captured.workItemId,
      ...(verdict === "exploitable" && { attackerControlClaim: claims[0] }),
      verdict,
      use,
      reason,
      sinkFrameIndex: 0,
      supportingClaims: claims,
      remainingQuestions:
        verdict === "potentially_exploitable" ? ["Which version ran?"] : [],
    };
    if (guarded) {
      const invented = structuredClone(row);
      invented.use.proof.conditions[0]!.label =
        "Caller must log the decoded bytes.";
      await expect(
        call("record-assessments", { items: [invented] }),
      ).rejects.toThrow(/condition|trigger/i);
    }
    if (verdict === "potentially_exploitable") {
      await expect(
        call("record-assessments", {
          items: [
            {
              ...row,
              verdict: "unknown",
              use: undefined,
              reason: "Version missing.",
            },
          ],
        }),
      ).rejects.toThrow(/attempted check/);
      expect(await call("next")).toMatchObject({
        workItem: { id: row.workItemId },
      });
    }
    if (verdict === "exploitable") {
      const { receiptId } = (await call("record-evidence", {
        kind: "runtime",
        server: "inventory",
        tool: "loaded-modules",
        scope: { workItemId: row.workItemId },
        result: { file: frames[0].location, package: use.component, version },
      })) as { receiptId: string };
      const inventory = (await call("record-claims", {
        claims: [
          {
            id: "loaded",
            scope: "decoder",
            payload: `The running module loads ${pkg}.`,
            receiptIds: [receiptId],
          },
        ],
      })) as { claims: DependencyClaimReference[] };
      row.supportingClaims.push(...inventory.claims);
      await expect(
        call("record-assessments", { items: [{ ...row, sinkFrameIndex: 1 }] }),
      ).rejects.toThrow();
      const onlyCapture = (await call("record-claims", {
        claims: [{ ...write.claims[0], id: "frame", evidence: [] }],
      })) as { claims: DependencyClaimReference[] };
      await expect(
        call("record-assessments", {
          items: [{ ...row, supportingClaims: onlyCapture.claims }],
        }),
      ).rejects.toThrow(/supporting claim/);
    }
    if (version) {
      await expect(
        call("record-assessments", {
          items: [{ ...row, use: { ...use, version: null } }],
        }),
      ).rejects.toThrow();
    }
    await call("record-assessments", { items: [row] });
    const report = await call("finalize");
    expect(report).toMatchObject({
      verdict,
      assessments: [{ sinkFrameIndex: 0, use: { version } }],
    });
    const section = prepareDependencyReport(
      manualStackExploitabilityReport(report),
    ).sections[0]!;
    expect(section.prepared!.findings[0]).toHaveProperty("sinkRawIndex", 0);
    expect(report).toEqual(
      await readFinalStackReport(state, { packet, repository: files.repo }),
    );
  });
}

for (const [secondVersion, expected] of [
  ["2.1.0", true],
  ["1.5.0", false],
  [undefined, false],
] as const) {
  test(
    "version exclusion checks each matching frame, second copy " +
      (secondVersion ?? "unattributed"),
    async () => {
      await using dir = await scopedTemporaryDirectory("stack-copies-");
      const files = await sample(dir.path, true);
      const raw = JSON.parse(await readFile(files.stacksPath, "utf8"));
      const frames = raw.captures[0].stacks[0].frames;
      frames[0].package.version = "2.1.0";
      const sibling = structuredClone(frames[0]);
      if (secondVersion) sibling.package.version = secondVersion;
      else delete sibling.package;
      frames.splice(1, 0, sibling);
      await writeFile(files.stacksPath, JSON.stringify(raw));
      const { call, row } = await startProof(dir.path, files);
      const decision = call("record-assessments", {
        items: [
          {
            workItemId: row.workItemId,
            verdict: "ruled_out",
            reason: "All decoder copies were fixed.",
            supportingClaims: row.supportingClaims,
          },
        ],
      });
      if (expected) {
        await decision;
        expect(await call("finalize")).toMatchObject({ verdict: "ruled_out" });
      } else await expect(decision).rejects.toThrow();
    },
  );
}

for (const [version, affected] of [
  ["1.5.0", true],
  ["2.1.0", false],
] as const) {
  test(
    "potential verdict accounts for a known frame version " + version,
    async () => {
      await using dir = await scopedTemporaryDirectory("stack-configured-");
      const source = `import { decode } from "npm:sample-codec@${version}";\nexport function request(bytes) { return decode(bytes); }\n`;
      const files = await sample(dir.path, false, source);
      const catalog = JSON.parse(await readFile(files.sinksPath, "utf8"));
      const earlier = {
        ...catalog.sinks[0],
        id: "decode-earlier",
        affectedVersions: ["<1.1.0"],
      };
      catalog.sinks.unshift(earlier);
      await writeFile(files.sinksPath, JSON.stringify(catalog));
      const capture = JSON.parse(await readFile(files.stacksPath, "utf8"));
      capture.captures[0].stacks[0].frames[0].package.version = version;
      await writeFile(files.stacksPath, JSON.stringify(capture));
      const { call, row } = await startProof(dir.path, files);
      const verdict = "potentially_exploitable";
      const use = {
        ...row.use,
        version,
        verdict,
        deployment: "configured",
        evidence: row.use.evidence.map((range) => ({
          ...range,
          supports: ["affected_copy", "affected_use"],
        })),
      };
      const item = {
        ...row,
        use,
        verdict,
        remainingQuestions: ["Which build ran?"],
      };
      const result = call("record-assessments", { items: [item] });
      if (affected) {
        await result;
        expect(await call("finalize")).toMatchObject({ verdict });
      } else {
        await expect(result).rejects.toThrow(/affected range/);
        expect(await call("next")).toMatchObject({ coverage: { assessed: 0 } });
      }
    },
  );
}

test("the stack process gets a private Codex home and can write only its workspace", async () => {
  await using dir = await scopedTemporaryDirectory("stack-process-");
  const home = join(dir.path, "user");
  const work = join(dir.path, "work");
  const target = join(dir.path, "target");
  await Promise.all([home, work, target].map((path) => mkdir(path)));
  git(target, "init", "--quiet");
  await writeFile(
    join(home, "config.toml"),
    [
      'model_provider = "sample"',
      "[model_providers.sample]",
      'name = "Sample"',
      'base_url = "https://example.invalid"',
      'env_key = "SAMPLE_PROVIDER_TOKEN"',
      "[mcp_servers.ambient]",
      'command = "unused"',
    ].join("\n"),
  );
  const stdout = capture(),
    stderr = capture();
  const script = `
    const fs = require("node:fs"), path = require("node:path");
    const home = process.env.CODEX_HOME, cfg = path.join(home, "config.toml");
    const result = {
      home, inherited: fs.existsSync(cfg) && fs.readFileSync(cfg, "utf8").includes("mcp_servers.ambient"),
      policy: process.argv.find(a => a.startsWith("permissions.dependency_investigation=")),
    };
    console.log(JSON.stringify({type:"item.completed",item:{id:"r",type:"agent_message",text:JSON.stringify(result)}}));
    console.log(JSON.stringify({type:"turn.completed"}));
  `;
  const status = await runCodexSkillCommand(
    ["-e", script, "--"],
    {
      command: "exploitability",
      auth: "auto",
      stackTarget: target,
      directory: work,
      stdout: stdout.stream,
      stderr: stderr.stream,
    },
    { command: process.execPath },
    {
      PATH: process.env["PATH"],
      CODEX_HOME: home,
      SAMPLE_PROVIDER_TOKEN: "test",
    },
  );
  expect(status, stderr.text()).toBe(0);
  const observed = JSON.parse(stdout.text());
  expect(observed.home).not.toBe(home);
  expect(observed.inherited).toBe(false);
  expect(parseToml(observed.policy)).toMatchObject({
    permissions: {
      dependency_investigation: {
        network: { enabled: false },
        filesystem: {
          ":root": "read",
          [work]: { ".": "write" },
          [home]: { ".": "deny" },
          [observed.home]: { ".": "deny" },
        },
      },
    },
  });
});

test("the gated check preserves configured caller scope through review and two corrections of the challenged path", () =>
  reviewedStackCheck(
    "correct",
    'Assess the "import" worker.\nTreat uploaded records as caller-controlled.',
  ));

test("a glob freezes identical files independently in lexical order and retains their source", () =>
  reviewedStackCheck("glob", "Assess the desktop viewer."));

test("a combined check replays the frozen stack evidence alongside the repository report", () =>
  reviewedStackCheck("combined", "Assess only the decoder service."));

test("a third independent rejection exhausts the one-shot budget without publishing a report", () =>
  reviewedStackCheck("exhausted"));

test("a review that repeats one decision and omits another cannot publish a report", () =>
  reviewedStackCheck("duplicate"));

async function reviewedStackCheck(
  mode: "correct" | "glob" | "combined" | "duplicate" | "exhausted",
  callerScope?: string,
) {
  await using dir = await scopedTemporaryDirectory("stack-cli-");
  const files = await sample(dir.path, false);
  const stacks = JSON.parse(await readFile(files.stacksPath, "utf8"));
  const glob = mode === "glob";
  const raw = mode === "correct" || glob;
  const combined = mode === "combined";
  const observations = stacks.captures[0].stacks;
  const rawDir = join(dir.path, "raw");
  const captured = join(dir.path, "captured");
  const replay = join(dir.path, "replay");
  if (raw) {
    // A debugger snapshot supplies its own frames and nothing else.
    delete stacks.captures[0].query;
    delete observations[0].frames[0].package;
    await mkdir(rawDir);
  }
  if (!glob) observations.push(structuredClone(observations[0]));
  const bytes = JSON.stringify(stacks) + "\n";
  if (glob) {
    for (const name of ["snap-z.json", "snap-a.json"])
      await writeFile(join(rawDir, name), bytes);
    await writeFile(join(rawDir, "unrelated.json"), "not a capture");
  } else if (raw) await writeFile(join(rawDir, "stacks.json"), bytes);
  else {
    await writeFile(files.stacksPath, bytes);
    if (!combined) {
      await mkdir(captured);
      for (const name of ["stacks.json", "sources.json", "sinks.json"])
        await rename(join(dir.path, name), join(captured, name));
    }
  }
  const trigger =
    "The declared length must exceed the number of bytes supplied.";
  using lookup = spyOn(globalThis, "fetch").mockResolvedValue(
    Response.json({ id: cve, details: trigger }),
  );
  const triggerAnalysis = [
    {
      sinkId: "decode",
      conditions: [{ label: trigger, advisoryId: cve, quote: trigger }],
    },
  ];
  const inputs = join(dir.path, "packet");
  const saved = combined
    ? await prepareStackPacket(
        { ...packetOptions(files, inputs), callerScope },
        {
          lookupCve: (id, signal) =>
            lookupDependencyAdvisory(id, signal, async () =>
              Response.json({ id, details: trigger }),
            ),
          analyze: async () => triggerAnalysis,
        },
      )
    : undefined;
  const gate = "CODEX_SECURITY_ENABLE_DEPENDENCY_EXPLOITABILITY";
  const requests = [
    "Inspect the captured frames to see if the argument values are recorded.",
    "Check for a length guard before the call to decode.",
    "Trace the request constructor for upstream validation.",
  ];
  const checks = [
    "Read app.js. The argument is passed directly to decode.",
    "Checked source and captured frames: the caller passes the bytes but the capture records no argument values.",
    "Rechecked the caller: no length guard restricts the bytes, and the frames lack the actual values.",
  ];
  const missingEvidence = "The request payload for this captured call.";
  const destination = join(dir.path, "report.json");
  let calls = 0;
  const drafts: StackInvestigationReport[] = [];
  let originalState: string | undefined;
  const d = dependencies({
    currentDirectory: files.repo,
    async onCodex(argv, out, _env, prompt) {
      const synthesis = synthesisAnswer((prompt ?? out?.appServer?.prompt)!);
      if (synthesis) {
        expect(out?.readOnly).toBe(true);
        out!.stdout.write(JSON.stringify(synthesis));
        return 0;
      }
      if (combined && !out?.stackTarget) {
        const payload = JSON.parse(
          (prompt ?? out?.appServer?.prompt)!.split("\n\n").at(-1)!,
        );
        out!.stdout.write(
          JSON.stringify(
            payload.claims
              ? {
                  decisions: payload.claims.map(
                    ({ id, revision, hash }: DependencyClaimReference) => ({
                      id,
                      revision,
                      hash,
                      approved: true,
                      evidenceKeys: [],
                      reason: "Checked coverage.",
                    }),
                  ),
                }
              : {
                  uses: [],
                  limitations: ["No matching dependency in this checkout."],
                },
          ),
        );
        return 0;
      }
      calls++;
      expect(argv[0]).toBe("exec");
      expect(requestMetadata(argv)).toMatchObject({
        codex_security_surface: "cli",
        codex_security_command: "exploitability",
      });
      expect(argv).toContain("--ignore-user-config");
      expect(argv).toContain("mcp_servers={}");
      expect(out?.investigationServers).toEqual({});
      expect(argv).toContain('model_provider="sample"');
      expect(argv.some((arg) => arg.includes(gate))).toBe(true);
      if (!raw && !combined && calls === 1) {
        expect(prompt).toContain(trigger);
        expect(out?.readOnly).toBe(true);
        out!.stdout.write(JSON.stringify(triggerAnalysis));
        return 0;
      }
      if (out?.readOnly) {
        expect(argv).toContain('model_reasoning_effort="low"');
        expect(out.stackTarget).toBe(files.repo);
        const review = JSON.parse(prompt!.split("\n").at(-1)!);
        expect(review.callerScope).toBe(callerScope);
        const { reportFile, repo, inputs } = review;
        expect(repo).toBe(files.repo);
        const draft: StackInvestigationReport = JSON.parse(
          await readFile(reportFile, "utf8"),
        );
        const manifest = JSON.parse(
          await readFile(join(inputs, "manifest.json"), "utf8"),
        );
        expect(draft.inputDigest).toBe(manifest.inputDigest);
        expect(draft.review).toBeNull();
        expect(draft.assessments).toHaveLength(2);
        const round = drafts.length;
        if (glob && round === 0) await cp(inputs, replay, { recursive: true });
        expect(draft.assessments[0]?.questionChecks?.[0]?.checked).toBe(
          checks[round]!,
        );
        expect(draft.assessments[0]?.supportingClaims).toHaveLength(round + 1);
        if (round) {
          expect(draft.assessments[1]).toEqual(drafts[0]!.assessments[1]);
          expect(draft.assessments[0]!.supportingClaims.slice(0, -1)).toEqual(
            drafts[round - 1]!.assessments[0]!.supportingClaims,
          );
        }
        const challenge =
          mode === "exhausted" || (mode === "correct" && round < 2);
        const decisions = draft.assessments.map(({ workItemId }, index) => ({
          workItemId,
          reason: "Checked the source and captured evidence.",
          followUp: challenge && index === 0 ? requests[round] : null,
        }));
        if (mode === "duplicate") decisions[1] = decisions[0]!;
        drafts.push(draft);
        out.stdout.write(JSON.stringify({ decisions }));
        return 0;
      }
      expect(
        argv.some(
          (arg) => arg.startsWith("tools=") && arg.includes("update_plan"),
        ),
      ).toBe(true);
      const investigation = JSON.parse(
        prompt!.split("\n").find((line) => line.startsWith('{"command":'))!,
      );
      expect(investigation.callerScope).toBe(callerScope);
      const { state, command } = investigation;
      expect(command.slice(-2)).toEqual(["exploitability", "run"]);
      async function child(verb: string, input?: unknown, error?: RegExp) {
        const io = createCliTest(main);
        const deps = dependencies({ currentDirectory: files.repo });
        deps.environment[gate] = "1";
        if (input !== undefined)
          deps.recordsInput = Readable.from([JSON.stringify(input)]);
        const code = await io.runCli(
          [
            "exploitability",
            "run",
            verb,
            "--state",
            state,
            ...(input !== undefined ? ["--json-stdin"] : []),
          ],
          deps,
        );
        if (error) {
          expect(code).not.toBe(0);
          expect(io.stderr.text()).toMatch(error);
          return;
        }
        expect(code, io.stderr.text()).toBe(0);
        return JSON.parse(io.stdout.text());
      }
      const previousDraft = drafts.at(-1);
      if (previousDraft) {
        expect(state).toBe(originalState);
        const rejected = previousDraft.assessments[0]!;
        const { followUps } = JSON.parse(prompt!.split("\n").at(-1)!);
        expect(followUps).toMatchObject([
          {
            workItemId: rejected.workItemId,
            followUp: requests[drafts.length - 1],
          },
        ]);
        expect((await child("next")).coverage.outstanding).toEqual([
          rejected.workItemId,
        ]);
      } else originalState = state;
      const plan = {
        plan: [{ step: "Inspect caller", status: "in_progress" }],
      };
      if (!previousDraft && mode === "correct") {
        await child("update-plan", plan);
        const { commands } = await child("tools");
        expect(commands).toContainEqual(
          expect.objectContaining({ name: "query-graph" }),
        );
        expect((await child("query-graph", {})).witnesses_found).toBe(2);
      }
      const workspace = await child("next");
      if (mode === "correct") expect(workspace.coverage.plan).toEqual(plan);
      const { observations, openQuestions, advisoryDetails } = workspace;
      expect(observations).toHaveLength(2);
      const batch = [];
      for (const i of previousDraft ? [0] : [1, 0]) {
        const previous = previousDraft?.assessments[i];
        const { id, receiptId } = observations[i];
        const workItem = (await child("read-evidence", { id: receiptId }))
          .result.structuredContent;
        expect(workItem.id).toBe(id);
        if (previous) expect(workItem.id).toBe(previous.workItemId);
        if (!raw) {
          expect(openQuestions).toContain(condition);
          expect(openQuestions).toContain(trigger);
        }
        expect(advisoryDetails[0].body).toBe(trigger);
        const question = "Which bytes did the request supply?";
        const row = {
          workItemId: workItem.id,
          verdict: "unknown",
          reason: previous
            ? "Neither the source nor the captured frames reveal the request bytes."
            : "The caller forwards bytes whose runtime values are unknown.",
          remainingQuestions: [question],
        };
        if (!raw && !previous && i === 0) {
          await child(
            "record-assessments",
            { items: [row] },
            /attempted check for each deciding question/,
          );
          expect((await child("next")).coverage.outstanding).toContain(
            workItem.id,
          );
        }
        const claim =
          drafts.length === 2
            ? {
                id: "length-guard",
                payload: "The caller has no length guard before decode.",
                evidence: [callerEvidence],
              }
            : previous
              ? {
                  id: "captured-arguments",
                  payload:
                    "The captured frames list locations, not argument values.",
                  receiptIds: [receiptId],
                }
              : {
                  id: "caller-input-" + i,
                  payload:
                    "The caller forwards request bytes directly to decode.",
                  evidence: [callerEvidence],
                };
        const { claims } = await child("record-claims", {
          claims: [{ ...claim, scope: "sample caller" }],
        });
        const supportingClaims = [
          ...(previous?.supportingClaims ?? []),
          ...claims,
        ];
        const check = {
          question,
          checked: checks[drafts.length],
          missingEvidence,
          claims: supportingClaims,
        };
        if (!raw && !previous && i === 0) {
          await child(
            "record-assessments",
            { items: [{ ...row, questionChecks: [check] }] },
            /supporting claim/,
          );
        }
        const item = { ...row, supportingClaims, questionChecks: [check] };
        if (mode === "correct") batch.push(item);
        else await child("record-assessments", { items: [item] });
      }
      if (batch.length) {
        if (!previousDraft) {
          await child(
            "record-assessments",
            { items: [batch[0], batch[0]] },
            /duplicate/,
          );
          expect((await child("next")).coverage.assessed).toBe(0);
        }
        // Reuse the ID across rounds so the first receipt cannot shadow the correction.
        await child("record-assessments", {
          operationId: "assess",
          items: batch,
        });
      }
      expect((await child("next")).coverage.outstanding).toEqual([]);
      await child("finalize");
      out!.stdout.write("Investigation complete.\n");
      return 0;
    },
  });
  const configHome = join(dir.path, "user-config");
  await mkdir(configHome);
  await writeFile(
    join(configHome, "config.toml"),
    'model_provider="sample"\n[model_providers.sample]\nname="Sample"\nbase_url="https://example.invalid"\nwire_api="responses"\n[mcp_servers.ambient]\ncommand="unused"\n',
  );
  d.environment["CODEX_HOME"] = configHome;
  d.environment[gate] = "1";
  const configPath = join(dir.path, "project.json");
  const progress = join(dir.path, "progress.jsonl");
  const configure = (scope?: string) =>
    writeFile(
      configPath,
      JSON.stringify({
        exploitability: {
          analyzers: combined
            ? undefined
            : { stacks: { input: raw ? "./raw/stacks.json" : "./unused" } },
          ...(scope && { scope: { instructions: scope } }),
        },
      }),
    );
  if (!combined) await configure(callerScope);
  const check = ["exploitability", "check", cve];
  if (!combined) check.push("--config", configPath);
  if (mode === "correct")
    check.push("--sources", "request", "--sinks", "decode");
  if (mode !== "correct")
    check.push(
      "--analyzer-input",
      combined
        ? "stacks=../packet"
        : glob
          ? "stacks=../raw/snap-*.json"
          : "stacks=../captured",
    );
  const io = createCliTest(main);
  const code = await io.runCli(
    [
      ...check,
      ...(combined ? ["--progress-events", progress] : []),
      "--report-file",
      destination,
      "--json",
    ],
    d,
  );
  // A combined check only looks up the repository advisory. Stack review reuses its snapshot.
  expect(lookup).toHaveBeenCalledTimes(1);
  expect(drafts, io.stderr.text() + io.stdout.text()).toHaveLength(
    mode === "correct" || mode === "exhausted" ? 3 : 1,
  );
  if (mode === "exhausted" || mode === "duplicate") {
    expect(code).toBe(2);
    const blocked = JSON.parse(io.stdout.text());
    expect(blocked.vulnerabilities[0]).toMatchObject({
      status: "blocked",
      result: null,
    });
    if (mode === "exhausted") {
      expect(blocked.reason).toContain(drafts[2]!.assessments[0]!.workItemId);
      expect(blocked.reason).toContain(requests[2]!);
    } else
      expect(blocked.reason).toContain("decide each work item exactly once");
    await expect(readFile(destination)).rejects.toMatchObject({
      code: "ENOENT",
    });
    return;
  }
  expect(code, io.stderr.text()).toBe(0);
  const output = JSON.parse(io.stdout.text());
  expect(JSON.parse(await readFile(destination, "utf8"))).toEqual(output);
  expect(output).toMatchObject({
    schemaVersion: 3,
    subject: { kind: "advisory", id: cve },
    status: "complete",
  });
  expect(output.vulnerabilities).toHaveLength(1);
  const [vulnerability] = output.vulnerabilities;
  expect(vulnerability).toMatchObject({
    kind: "advisory",
    id: cve,
    result: {
      verdict: "unknown",
      review: { status: "approved" },
      findingRefs: [0, 1],
    },
  });
  const stackAnalysis = vulnerability.analyses.find(
    (a: { analyzer: string }) => a.analyzer === "stacks",
  );
  const assessments = vulnerability.findings.filter(
    (item: { analyzer: string }) => item.analyzer === "stacks",
  );
  expect(assessments).toHaveLength(2);
  const audit = stackAnalysis.audit;
  if (mode === "correct") {
    expect(audit.endpointScope).toEqual({
      sources: ["request"],
      sinks: ["decode"],
    });
    expect(assessments[0]).toMatchObject({
      verdict: "unknown",
      sinkMatches: [],
      leads: [{ sinkId: "decode", rawIndex: 0 }],
    });
  }
  if (glob) {
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    const names = ["snap-a.json", "snap-z.json"];
    const frozen = await readStackPacket(replay, files.repo);
    expect(frozen.manifest.files.stacks.parts).toEqual(
      names.map((name) => ({
        name,
        captureCount: 1,
        sha256,
        byteLength: Buffer.byteLength(bytes),
      })),
    );
    for (const [index, name] of names.entries()) {
      expect(assessments[index]).toMatchObject({
        workItemId: `captures/${index}/stacks/0`,
        sourceFile: { index, name, captureIndex: 0, sha256 },
      });
      expect(await readFile(join(replay, `stacks-${index}.json`), "utf8")).toBe(
        bytes,
      );
    }
    const changed = join(replay, "stacks-1.json");
    await chmod(changed, 0o600);
    await writeFile(changed, bytes + " ");
    await expect(readStackPacket(replay, files.repo)).rejects.toThrow();
  }
  if (saved) {
    expect(vulnerability.analyses).toMatchObject([
      { analyzer: "repository", status: "complete" },
      { analyzer: "stacks", status: "complete" },
    ]);
    expect(audit.inputDigest).toBe(saved.manifest.inputDigest);
    const events = (await readFile(progress, "utf8"))
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line));
    for (const analyzer of ["repository", "stacks"]) {
      expect(events).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ analyzer, type: "investigation" }),
          expect.objectContaining({
            analyzer,
            type: "stage",
            stage: "investigate",
          }),
        ]),
      );
    }
    async function expectRejected(message: RegExp) {
      const retry = createCliTest(main);
      expect(
        await retry.runCli([...check, "--config", configPath], d),
      ).not.toBe(0);
      expect(retry.stderr.text()).toMatch(message);
      expect(lookup).toHaveBeenCalledTimes(1);
    }
    await configure("A different scope.");
    await expectRejected(/scope conflicts/i);
    await configure();
    const manifest = join(inputs, "manifest.json");
    await chmod(manifest, 0o600);
    await writeFile(
      manifest,
      JSON.stringify({ ...saved.manifest, inputDigest: "f".repeat(64) }),
    );
    await expectRejected(/manifest/i);
    // Selecting raw files must not bypass the stored manifest and frozen scope.
    check[check.length - 1] = "stacks=../packet/stacks.json";
    await expectRejected(/replay the manifest/i);
  }
  const approvedDraft = drafts.at(-1)!;
  expect(stackAnalysis.coverage.assessed).toBe(2);
  expect(audit).toMatchObject({
    callerScope,
    verdict: "unknown",
    review: {
      draftDigest: dependencyClaimHash(approvedDraft),
      decisions: approvedDraft.assessments.map(({ workItemId }) => ({
        workItemId,
        followUp: null,
      })),
    },
    ...(!raw && { triggerAnalysis }),
    advisoryDetails: [{ id: cve, body: trigger }],
  });
  for (const [index, assessment] of assessments.entries()) {
    expect(assessment.questionChecks).toEqual([
      {
        question: assessment.remainingQuestions[0],
        checked: index === 0 ? checks[drafts.length - 1] : checks[0],
        missingEvidence,
        claims: assessment.supportingClaims,
      },
    ]);
  }
}

test("invalid captures and catalogs fail before either analyzer starts", async () => {
  await using dir = await scopedTemporaryDirectory("stack-glob-");
  const { repo, stacksPath, sinksPath } = await sample(dir.path, false);
  await writeFile(
    sinksPath,
    JSON.stringify({ format: "codex-security.sinks/v2", cve, sinks: [] }),
  );
  const folder = join(dir.path, "captures");
  await mkdir(folder);
  await writeFile(join(folder, "batch-a.json"), await readFile(stacksPath));
  await writeFile(join(folder, "batch-broken.json"), "{");
  await writeFile(
    join(folder, "legacy.json"),
    JSON.stringify({ format: "codex-security.sampled-stacks/v1", queries: [] }),
  );
  await writeFile(
    join(folder, "empty.json"),
    JSON.stringify({
      format: "codex-security.stacks/v2",
      captures: [{ stacks: [] }],
    }),
  );
  await symlink(stacksPath, join(folder, "link.json"));
  using lookup = spyOn(globalThis, "fetch").mockRejectedValue(
    new Error("unexpected network access"),
  );
  let calls = 0;
  const d = dependencies({
    currentDirectory: repo,
    async onCodex() {
      calls++;
      return 1;
    },
  });
  d.environment["CODEX_SECURITY_ENABLE_DEPENDENCY_EXPLOITABILITY"] = "1";
  for (const [pattern, message] of [
    ["no-such-*.json", /no stack capture files/i],
    ["batch-*.json", /batch-broken.json/],
    ["legacy.json", /stacks\/v2|unsupported/i],
    ["empty.json", /query|empty/i],
    ["link.json", /symlink|symbolic link|regular file/i],
    ["../", /Supply at least one sink/],
  ] as const) {
    const io = createCliTest(main);
    const code = await io.runCli(
      [
        "exploitability",
        "check",
        cve,
        "--analyzer-input",
        "stacks=../captures/" + pattern,
      ],
      d,
    );
    expect(code).not.toBe(0);
    expect(io.stderr.text()).toMatch(message);
  }
  expect(calls).toBe(0);
  expect(lookup).not.toHaveBeenCalled();
});

test("offline finalize preserves exact evidence, renders unreviewed findings and protects existing output", async () => {
  await using dir = await scopedTemporaryDirectory("stack-render-");
  const files = await sample(dir.path, false);
  const { call, state } = await startPacket(dir.path, files);
  const { workItem, receiptId } = (await call("next")) as {
    workItem: { id: string };
    receiptId: string;
  };
  const payload = JSON.parse('{"sample":{"__proto__":{"enabled":true}}}');
  const record = (value: unknown) =>
    call("record-claims", {
      claims: [
        {
          id: "input",
          scope: "sample",
          payload: value,
          evidence: [callerEvidence],
          receiptIds: [receiptId],
        },
      ],
    });
  const { claims } = (await record(payload)) as {
    claims: DependencyClaimReference[];
  };
  await expect(record({ sample: {} })).rejects.toThrow();
  const question = "Which source commit ran?";
  await call("record-assessments", {
    items: [
      {
        workItemId: workItem.id,
        verdict: "unknown",
        reason: "Source identity is missing.",
        remainingQuestions: [question],
        supportingClaims: claims,
        questionChecks: [
          {
            question,
            checked: "Checked the captured package and caller.",
            missingEvidence:
              "The source revision used to build the captured image.",
            claims,
          },
        ],
      },
    ],
  });
  const frozen = (await call("finalize")) as { claims: { payload: unknown }[] };
  expect(JSON.stringify(frozen.claims[0]!.payload)).toEqual(
    JSON.stringify(payload),
  );
  const readDeps = dependencies({ currentDirectory: files.repo });
  readDeps.environment["CODEX_SECURITY_ENABLE_DEPENDENCY_EXPLOITABILITY"] = "1";
  const args = ["exploitability", "run", "finalize", "--state", state];
  const offline = createCliTest(main);
  expect(
    await offline.runCli([...args, "--json"], readDeps),
    offline.stderr.text(),
  ).toBe(0);
  const manual = JSON.parse(offline.stdout.text());
  expect(manual.vulnerabilities[0]).toMatchObject({
    kind: "advisory",
    id: cve,
    result: { verdict: "unknown", review: { status: "not_reviewed" } },
    findings: [{ analyzer: "stacks", reason: "Source identity is missing." }],
  });
  const markdown = createCliTest(main);
  expect(
    await markdown.runCli([...args, "--format", "md"], readDeps),
    markdown.stderr.text(),
  ).toBe(0);
  expect(markdown.stdout.text()).toContain(cve);
  expect(markdown.stdout.text()).toContain("Source identity is missing.");
  expect(markdown.stdout.text()).not.toContain("[object Object]");
  const saved = createCliTest(main);
  const htmlPath = join(dir.path, "saved.html");
  expect(
    await saved.runCli(
      [...args, "--format=html", "--report-file", htmlPath],
      readDeps,
    ),
  ).toBe(0);
  expect(saved.stdout.text().trimEnd()).toEndWith(htmlPath);
  expect(saved.stdout.text()).not.toContain("<!doctype html>");
  expect(saved.stdout.text()).toContain("Next: Which source commit ran?");
  const html = await readFile(htmlPath, "utf8");
  expect(html).toStartWith("<!doctype html>");
  expect(html).toContain("Source identity is missing.");
  const duplicate = createCliTest(main);
  expect(
    await duplicate.runCli(
      [...args, "--format", "html", "--report-file", htmlPath],
      readDeps,
    ),
  ).not.toBe(0);
  expect(duplicate.stdout.text()).toBe("");
  expect(await readFile(htmlPath, "utf8")).toBe(html);
});

test("offline finalize rejects a stored unknown without question checks", async () => {
  await using dir = await scopedTemporaryDirectory("stack-finalize-question-");
  const files = await sample(dir.path, true);
  const { state, row, call } = await startProof(dir.path, files);
  const unknown = {
    workItemId: row.workItemId,
    verdict: "unknown",
    reason: "Missing input provenance.",
    remainingQuestions: ["Who supplies these bytes?"],
    supportingClaims: row.supportingClaims,
  };
  const error = /attempted check for each deciding question/;
  await expect(
    call("record-assessments", { items: [unknown] }),
  ).rejects.toThrow(error);
  // Finalization must verify even an assessment written outside the CLI.
  const store = new DependencyAttemptStore(state, { create: false });
  try {
    store.set("stack-assessment", row.workItemId, unknown);
    await expect(call("finalize")).rejects.toThrow(error);
    expect(store.get("report", "final")).toBeUndefined();
  } finally {
    store.close();
  }
});

test("an explicitly dated observation outside the requested window stays an unresolved scope conflict", async () => {
  await using dir = await scopedTemporaryDirectory("stack-window-");
  const files = await sample(dir.path, true);
  const original = JSON.parse(await readFile(files.stacksPath, "utf8"));
  original.captures[0].stacks[0].observedAt = "2026-01-02T00:00:00.000001Z";
  await writeFile(files.stacksPath, JSON.stringify(original));
  const { packet, call } = await startPacket(dir.path, files);
  const [work] = indexStackPacket(packet).items;
  expect(work!.scopeConflicts.join(" ")).toContain("outside the query window");
  await expect(
    call("record-assessments", {
      items: [
        {
          workItemId: work!.id,
          verdict: "exploitable",
          reason: "Observed caller.",
        },
      ],
    }),
  ).rejects.toThrow(/Conflicting capture scope/);
  await call("record-assessments", {
    items: [
      {
        workItemId: work!.id,
        verdict: "unknown",
        reason: "Observation fell outside the requested time.",
        remainingQuestions: ["Did this caller run in the requested window?"],
      },
    ],
  });
  expect(await call("finalize")).toMatchObject({
    verdict: "unknown",
    coverage: { scopeConflicts: [work!.id] },
  });
});

async function recordUnattributed(
  call: (command: string, input?: unknown) => Promise<unknown>,
  workItemId: string,
) {
  const { receiptId } = (await call("next")) as { receiptId: string };
  const reason = "The frame does not identify a package.";
  const { claims } = (await call("record-claims", {
    claims: [
      {
        id: workItemId,
        scope: "decoder",
        payload: reason,
        receiptIds: [receiptId],
      },
    ],
  })) as { claims: DependencyClaimReference[] };
  const question = "Which package supplied this function?";
  const row = {
    workItemId,
    reason,
    verdict: "unknown",
    supportingClaims: claims,
    remainingQuestions: [question],
  };
  await expect(call("record-assessments", { items: [row] })).rejects.toThrow(
    /attempted check/,
  );
  const check = {
    question,
    claims,
    checked: "Read the captured frame.",
    missingEvidence: "Loaded package metadata.",
  };
  await expect(
    call("record-assessments", {
      items: [{ ...row, questionChecks: [check] }],
    }),
  ).rejects.toThrow(/source|runtime/i);
  expect(await call("next")).toMatchObject({ workItem: { id: workItemId } });
  const lookup = (await call("record-evidence", {
    kind: "runtime",
    scope: { workItemId },
    server: "inventory",
    tool: "loaded-modules",
    result: { error: "No inventory for this sample." },
  })) as { receiptId: string };
  const inventory = (await call("record-claims", {
    claims: [
      {
        id: workItemId + "-lookup",
        scope: "decoder",
        payload: "No inventory was available.",
        receiptIds: [lookup.receiptId],
      },
    ],
  })) as { claims: DependencyClaimReference[] };
  const supportingClaims = [...claims, ...inventory.claims];
  await call("record-assessments", {
    items: [
      {
        ...row,
        supportingClaims,
        questionChecks: [
          {
            ...check,
            claims: supportingClaims,
            checked: "Looked up the loaded module inventory for this sample.",
          },
        ],
      },
    ],
  });
}

test("two searches and a raw stack keep their own coverage and positions", async () => {
  await using dir = await scopedTemporaryDirectory("stack-multiple-");
  const files = await sample(dir.path, true);
  const doc = {
    format: "codex-security.stacks/v2",
    captures: [
      {
        query: { selectors: { function: "decode" }, coverage: "partial" },
        stacks: [{ frames: [{ name: "decode" }, { name: "open_file" }] }],
      },
      {
        query: { selectors: { function: "unpack" }, coverage: "complete" },
        stacks: [],
      },
      {
        origin: "crash dump",
        stacks: [{ frames: [{ name: "parse_header" }] }],
      },
    ],
  };
  await writeFile(files.stacksPath, JSON.stringify(doc));
  const { packet, call } = await startPacket(dir.path, files);
  const items = indexStackPacket(packet).items;
  expect(items.map(({ id, status }) => [id, status])).toEqual([
    ["captures/0/stacks/0", "observed"],
    ["captures/1", "no_match"],
    ["captures/2/stacks/0", "observed"],
  ]);
  expect(items[0]).toMatchObject({
    sinkMatches: [],
    leads: [{ sinkId: "decode", rawIndex: 0 }],
  });
  expect(items[2]).not.toHaveProperty("query");
  for (const work of items) {
    if (work.status === "observed") {
      await recordUnattributed(call, work.id);
      continue;
    }
    await expect(
      call("record-assessments", {
        items: [
          {
            workItemId: work.id,
            verdict: "ruled_out",
            reason: "No stacks returned.",
          },
        ],
      }),
    ).rejects.toThrow(/requires a scoped unknown assessment/);
    await call("record-assessments", {
      items: [
        {
          workItemId: work.id,
          verdict: "unknown",
          reason: "The capture cannot identify an affected copy.",
          remainingQuestions: ["Which build ran?"],
        },
      ],
    });
  }
  expect(await call("finalize")).toMatchObject({
    verdict: "unknown",
    coverage: {
      assessed: 3,
      observed: 2,
      noMatch: [items[1]!.id],
      incompleteSearch: [items[0]!.id],
    },
  });
});

test("without a catalog, frozen OSV ranges can exclude an attributed copy, but a name alone stays a lead", async () => {
  await using dir = await scopedTemporaryDirectory("stack-implicit-osv-");
  const { repo, stacksPath } = await sample(dir.path, false);
  const frame = {
    name: "decode",
    package: {
      name: "sample-codec",
      version: "2.1.0",
      provenance: "loaded module",
    },
  };
  await writeFile(
    stacksPath,
    JSON.stringify({
      format: "codex-security.stacks/v2",
      captures: [
        {
          stacks: [
            { frames: [frame, { ...frame, name: "unselected" }] },
            { frames: [{ name: "decode" }, { ...frame, name: "manual" }] },
          ],
        },
      ],
    }),
  );
  const options = { cve, repository: repo, toolRevision: "test" };
  const requested = { sources: ["request"], sinks: ["decode", "manual"] };
  const freeze = (
    inputsDir: string,
    ecosystems: string[],
    endpointScope?: typeof requested,
  ) =>
    prepareStackPacket(
      { ...options, stacksPath, inputsDir, endpointScope },
      {
        lookupCve: (id, signal) =>
          lookupDependencyAdvisory(id, signal, async () =>
            Response.json({
              id,
              details: "The example calls `other`.",
              affected: ecosystems.map((ecosystem) => ({
                package: { name: "sample-codec", ecosystem },
                ecosystem_specific: {
                  affects: { functions: ["decode", "unselected"] },
                },
                ranges: [
                  {
                    type: "SEMVER",
                    events: [{ introduced: "0" }, { fixed: "2.0.0" }],
                  },
                ],
              })),
            }),
          ),
        analyze: async () => {
          throw new Error("No supplied catalog needs trigger analysis.");
        },
      },
    );
  const ambiguous = await freeze(join(dir.path, "ambiguous"), [
    "crates.io",
    "npm",
  ]);
  for (const item of indexStackPacket(ambiguous).items)
    expect(item).toMatchObject({ sinkMatches: [], leads: [] });
  const frozen = join(dir.path, "frozen");
  const original = await freeze(frozen, ["crates.io"], requested);
  await expect(
    prepareStackInput({
      ...options,
      input: frozen,
      endpointScope: { sinks: ["unselected"] },
    }),
  ).rejects.toThrow(/--sinks conflicts/);
  expect(original.sinks).toEqual({ format: "codex-security.sinks/v2", cve });
  const replay = await prepareStackInput({ ...options, input: frozen });
  const inputs = join(dir.path, "replay");
  expect((await replay(inputs)).manifest.inputDigest).toBe(
    original.manifest.inputDigest,
  );
  const state = join(dir.path, "run.sqlite");
  await executeStackRun("init", { state, inputs, repo });
  const call = (command: string, input?: unknown) =>
    executeStackRun(command, { state, input });
  const first = (await call("next")) as {
    workItem: { id: string };
    receiptId: string;
  };
  expect(first).toMatchObject({
    workItem: { sinkMatches: [{ sinkId: "decode", rawIndex: 0 }], leads: [] },
    endpointScope: requested,
    sinks: [{ function: "decode", affectedVersions: [] }],
    advisoryDetails: [{ vulnerableFunctions: ["decode", "unselected"] }],
  });
  const { claims } = (await call("record-claims", {
    claims: [
      {
        id: "running",
        scope: "decoder",
        payload: "The frame is from 2.1.0.",
        receiptSelections: [
          {
            receiptId: first.receiptId,
            textBlock: null,
            record: ["stack", "frames", 0, "package"],
          },
        ],
      },
    ],
  })) as { claims: DependencyClaimReference[] };
  await call("record-assessments", {
    items: [
      {
        workItemId: first.workItem.id,
        verdict: "ruled_out",
        reason: "OSV fixes the package at 2.0.0.",
        supportingClaims: claims,
      },
    ],
  });
  const second = (await call("next")) as { workItem: { id: string } };
  expect(second).toMatchObject({
    workItem: {
      sinkMatches: [],
      leads: [
        { sinkId: "decode", rawIndex: 0 },
        { sinkId: "manual", rawIndex: 1 },
      ],
    },
  });
  await expect(
    call("record-assessments", {
      items: [
        {
          workItemId: second.workItem.id,
          verdict: "ruled_out",
          reason: "The function has the same name.",
          supportingClaims: claims,
        },
      ],
    }),
  ).rejects.toThrow(/outside work item/);
  await recordUnattributed(call, second.workItem.id);
  expect(await call("finalize")).toMatchObject({
    endpointScope: requested,
    assessments: [{ verdict: "ruled_out" }, { verdict: "unknown" }],
  });
});

test("a caller scope is frozen separately from imported endpoint metadata", async () => {
  await using dir = await scopedTemporaryDirectory("stack-caller-scope-");
  const files = await sample(dir.path, true);
  const catalog = JSON.parse(await readFile(files.sinksPath, "utf8"));
  catalog.sinks[0].callerScope = "An endpoint annotation.";
  await writeFile(files.sinksPath, JSON.stringify(catalog));
  const original = join(dir.path, "original");
  const options = {
    ...packetOptions(files, original),
    runId: "run",
    attemptId: "attempt",
  };
  await expect(
    prepareStackPacket({ ...options, endpointScope: { sinks: ["other"] } }),
  ).rejects.toThrow(/--sinks requested other/);
  const { manifest } = await prepareStackPacket(options);
  expect(manifest).not.toHaveProperty("callerScope");

  const callerScope = "Assess ordinary accounts.\nInclude delegated jobs.";
  const inputs = join(dir.path, "scoped");
  const scoped = await prepareStackPacket({
    ...options,
    inputsDir: inputs,
    callerScope,
  });
  expect(scoped.manifest.inputDigest).not.toBe(manifest.inputDigest);
  expect(scoped.manifest.files).toEqual(manifest.files);
  const state = join(dir.path, "run.sqlite");
  using _lookup = mockAdvisory();
  await executeStackRun("init", { inputs, repo: files.repo, state });
  await executeStackRun("record-trigger-analysis", {
    state,
    input: { triggerAnalysis: [{ sinkId: "decode", conditions: [] }] },
  });
  expect(await executeStackRun("next", { state })).toMatchObject({
    callerScope,
    sinks: [{ callerScope: catalog.sinks[0].callerScope }],
  });
  await expect(
    executeStackRun("init", { inputs: original, repo: files.repo, state }),
  ).rejects.toThrow(/different investigation attempt/);
});

test("packet preparation and reopen preserve opaque endpoint and query metadata", async () => {
  await using dir = await scopedTemporaryDirectory("stack-metadata-");
  const files = await sample(dir.path, true);
  const labels = JSON.parse(
    '{"__proto__":{"enabled":true},"options":[null,false,{"weight":2}]}',
  );
  for (const [kind, path] of [
    ["sources", files.sourcesPath],
    ["sinks", files.sinksPath],
  ] as const) {
    const doc = JSON.parse(await readFile(path, "utf8"));
    doc[kind][0] = { ...doc[kind][0], ...labels };
    await writeFile(path, JSON.stringify(doc));
  }
  const capture = JSON.parse(await readFile(files.stacksPath, "utf8"));
  capture.captures[0].query.selectors = {
    sources: [labels, "example input"],
    sinks: [{ match: labels }, 17],
  };
  await writeFile(files.stacksPath, JSON.stringify(capture));
  const { inputs, packet, ready, call } = await startPacket(dir.path, files);
  expect(ready).toMatchObject({ inputDigest: packet.manifest.inputDigest });
  expect(await readFile(join(inputs, "stacks.json"))).toEqual(
    await readFile(files.stacksPath),
  );
  const next = (await call("next")) as {
    workItem: { query: { selectors: unknown } };
    sources: unknown[];
    sinks: unknown[];
  };
  expect(JSON.stringify(next.workItem.query.selectors)).toBe(
    JSON.stringify(capture.captures[0].query.selectors),
  );
  const source = JSON.parse(await readFile(files.sourcesPath, "utf8")),
    sink = JSON.parse(await readFile(files.sinksPath, "utf8"));
  expect(JSON.stringify(next.sources)).toBe(JSON.stringify(source.sources));
  expect(JSON.stringify(next.sinks)).toBe(JSON.stringify(sink.sinks));
});

test("a check freezes advisory evidence without rewriting the catalog and can replay it offline", async () => {
  await using dir = await scopedTemporaryDirectory("stack-advisory-");
  const files = await sample(dir.path, true);
  const original = await readFile(files.sinksPath, "utf8");
  const catalog = JSON.parse(original);
  const options = packetOptions(files, join(dir.path, "first"));
  const quote = "An invalid length must reach the decoder.";
  const id = "SAMPLE-1";
  const triggerAnalysis = [
    {
      sinkId: "decode",
      conditions: [{ label: quote, advisoryId: id, quote }],
    },
  ];
  let lookups = 0,
    analyses = 0;
  const host = {
    async lookupCve(subject: string, signal?: AbortSignal) {
      lookups++;
      expect(subject).toBe(cve);
      return lookupDependencyAdvisory(subject, signal, async (url) =>
        url.endsWith(cve)
          ? Response.json({
              id: cve,
              aliases: [id],
              affected: [{ versions: ["1.0.0"] }],
            })
          : Response.json({ id, aliases: [cve], details: quote }),
      );
    },
    async analyze() {
      analyses++;
      return triggerAnalysis;
    },
  };
  const { manifest } = await prepareStackPacket(options, host);
  expect(manifest.advisory).toEqual(catalog.advisory);
  expect(await readFile(join(options.inputsDir, "sinks.json"), "utf8")).toBe(
    original,
  );
  const { advisoryDetails } = manifest;
  expect(advisoryDetails?.[1]).toMatchObject({ id, body: quote });
  expect(
    (await readStackPacket(options.inputsDir, files.repo)).manifest,
  ).toEqual(manifest);
  // Changing even a well-quoted condition invalidates the frozen input identity.
  const manifestPath = join(options.inputsDir, "manifest.json");
  const edited = JSON.parse(await readFile(manifestPath, "utf8"));
  edited.triggerAnalysis[0].conditions[0].label = "A different condition.";
  await chmod(manifestPath, 0o600);
  await writeFile(manifestPath, JSON.stringify(edited));
  await expect(readStackPacket(options.inputsDir, files.repo)).rejects.toThrow(
    /Manifest does not match/,
  );
  const replay = { ...catalog, advisoryDetails, triggerAnalysis };
  await writeFile(files.sinksPath, JSON.stringify(replay));
  const second = await prepareStackPacket(
    { ...options, inputsDir: join(dir.path, "second") },
    host,
  );
  expect(second.manifest).toMatchObject({ advisoryDetails, triggerAnalysis });
  const invalid = { ...options, inputsDir: join(dir.path, "invalid") };
  await writeFile(
    files.sinksPath,
    JSON.stringify({ ...replay, cve: "CVE-2099-0002" }),
  );
  await expect(
    prepareStackPacket({ ...invalid, cve: "CVE-2099-0002" }, host),
  ).rejects.toThrow(/does not identify/);
  const modified = structuredClone(advisoryDetails!);
  Object.assign(modified[0]!.affected[0]!, { extra: true });
  await writeFile(
    files.sinksPath,
    JSON.stringify({ ...catalog, advisoryDetails: modified }),
  );
  await expect(prepareStackPacket(invalid, host)).rejects.toThrow(
    /Frozen advisoryDetails does not match/,
  );
  advisoryDetails![1]!.body = "Changed since lookup.";
  await writeFile(files.sinksPath, JSON.stringify(replay));
  await expect(prepareStackPacket(invalid, host)).rejects.toThrow(
    /Frozen advisory SHA-256 mismatch/,
  );
  expect({ lookups, analyses }).toEqual({ lookups: 1, analyses: 1 });
});

test("unavailable public advisories retain a visible catalog fallback, but cancellation is not a fallback", async () => {
  await using dir = await scopedTemporaryDirectory("stack-advisory-offline-");
  const files = await sample(dir.path, true);
  const options = packetOptions(files, join(dir.path, "inputs"));
  const events: string[] = [];
  const host = {
    async lookupCve(): Promise<never> {
      throw new Error("registry unavailable");
    },
    async analyze(): Promise<never> {
      throw new Error("unexpected model call");
    },
    emit: (type: string) => {
      events.push(type);
    },
  };
  const { manifest } = await prepareStackPacket(options, host);
  expect(manifest.advisoryLookupError).toBe("registry unavailable");
  expect(manifest.triggerAnalysis).toBeUndefined();
  expect(events).toContain("advisory_lookup_failed");
  const controller = new AbortController();
  await expect(
    prepareStackPacket(
      {
        ...options,
        inputsDir: join(dir.path, "abort"),
        signal: controller.signal,
      },
      {
        ...host,
        async lookupCve(): Promise<never> {
          controller.abort(new Error("cancelled"));
          throw new Error("registry unavailable");
        },
      },
    ),
  ).rejects.toThrow("cancelled");
});
