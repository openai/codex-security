import { approvedReview } from "./support/dependency-review-fixture.js";
import { expect, mock, spyOn, test } from "bun:test";
import { existsSync } from "node:fs";
import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { Readable } from "node:stream";
import { main, runCodexSkillCommand } from "../src/cli.js";
import { parse as parseToml } from "smol-toml";
import { investigationServer } from "../src/validation/evidence-sources.js";
import { readRuntimeStackCaptures } from "../src/validation/analyzers/stacks/runtime-receipts.js";
import {
  DependencyAttemptStore,
  dependencyRecordHash,
} from "../src/validation/attempt-store.js";
import {
  validateTriggerAnalysis,
  lookupDependencyAdvisory,
} from "../src/validation/advisory.js";
import {
  captureObservations,
  indexStackPacket,
  prepareStackInput,
} from "../src/validation/analyzers/stacks/packet.js";
import { firstPinnedCaller } from "../src/validation/analyzers/stacks/observations.js";
import { prepareStackAnalyzer } from "../src/validation/analyzers/stacks/launcher.js";
import { resolveSink } from "../src/validation/analyzers/stacks/sinks.js";
import { capture, dependencies } from "./cli-fixtures.js";
import { git, initGitFixture } from "./git-fixture.js";
import { createCliTest } from "./support/cli-run.js";
import {
  synthesisAnswer,
  submitDependencyAnswer,
  checkReportSchema,
} from "./support/dependency-report-fixtures.js";
import { readJsonLines, writeCompactJson, writeJson } from "./support/json.js";
import { requestMetadata } from "./support/request-metadata.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { windowsCredentialDenials } from "./support/windows-acl.js";

const cve = "CVE-2099-0001";
const condition = "Caller controls the decoder input.";

test("stored runtime receipts still validate the nested stack payload", () => {
  const store = new DependencyAttemptStore(":memory:");
  const read = (result: Record<string, unknown>) => {
    const data = { server: "trace", tool: "read", arguments: {}, result };
    const sha256 = dependencyRecordHash(data);
    store.set("evidence", sha256, { ...data, sha256 });
    return readRuntimeStackCaptures(store, sha256);
  };
  try {
    const captures = [{ query: {}, stacks: [] }];
    const packet = { format: "codex-security.stacks/v2", captures };
    expect(read(packet)).toEqual(captures);
    expect(read({ structuredContent: packet })).toEqual(captures);
    expect(() => read({ structuredContent: null })).toThrow();
  } finally {
    store.close();
  }
});

test("pinned callers resolve only the main Bazel runfiles tree at the selected revision", () => {
  const sourceRevision = "a".repeat(40);
  const frame = { name: "request", sourceRevision };
  const caller = (location: string, line?: number, revision = sourceRevision) =>
    firstPinnedCaller(
      { frames: [{ name: "decode" }, { ...frame, location, line }] },
      0,
      revision,
    );
  const main = "/build/app.runfiles/_main/src/app.js";
  const expected = { path: "src/app.js", line: 2 };
  expect(caller(main, 2)).toEqual(expected);
  expect(caller(main + ":2")).toEqual(expected);
  expect(caller("C:" + main.replaceAll("/", "\\") + ":2")).toEqual(expected);
  expect(caller(main, 2, "b".repeat(40))).toBeUndefined();
  expect(caller("/build/app.runfiles/other/src/app.js:2")).toBeUndefined();
  expect(caller("/build/src/app.js", 2)).toBeUndefined();
});

async function sample(root: string, bindSource = false) {
  const repo = join(root, "target");
  await mkdir(repo);
  initGitFixture(repo, {
    "app.js": "export function request(bytes) {\n  return decode(bytes);\n}\n",
  });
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
        ...(bindSource && { sourceRevision: git(repo, "rev-parse", "HEAD") }),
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
    await writeCompactJson(join(root, role + ".json"), doc);
  return {
    repo,
    sourcesPath: join(root, "sources.json"),
    sinksPath: join(root, "sinks.json"),
    stacksPath: join(root, "stacks.json"),
  };
}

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
    captureObservations(capture, 0, [resolveSink({ ...sink, ...extra })])[0]!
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
  const analyze = async (output: (typeof first)[]) =>
    validateTriggerAnalysis(input, output);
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

test.each(["nested", "sibling", "symlink"] as const)(
  "the stack process protects credential homes with a %s state directory",
  checkStackProcess,
);

async function checkStackProcess(layout: "nested" | "sibling" | "symlink") {
  await using dir = await scopedTemporaryDirectory("stack-process-");
  const home = join(dir.path, "user");
  const work = join(dir.path, "work");
  const target = join(dir.path, "target");
  await Promise.all([home, work, target].map((path) => mkdir(path)));
  // A sibling sharing the home's name prefix still needs its own deny rule.
  const state =
    layout === "nested"
      ? join(home, "state", "plugins", "codex-security")
      : join(dir.path, "user-state");
  await mkdir(join(state, "codex-home"), { recursive: true, mode: 0o700 });
  let stateDirectory = layout === "nested" ? undefined : state;
  if (layout === "symlink") {
    stateDirectory = join(home, "linked-state");
    await symlink(state, stateDirectory, "junction");
  }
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
      ...(stateDirectory && { CODEX_SECURITY_STATE_DIR: stateDirectory }),
      SAMPLE_PROVIDER_TOKEN: "test",
    },
  );
  expect(status, stderr.text()).toBe(0);
  const observed = JSON.parse(stdout.text());
  expect(observed.home).not.toBe(home);
  expect(observed.inherited).toBe(false);
  expect(parseToml(observed.policy)).toEqual({
    permissions: {
      dependency_investigation: {
        network: { enabled: false },
        filesystem: {
          ":root": "read",
          [work]: { ".": "write" },
          [home]: { ".": "deny" },
          ...((layout !== "nested" || process.platform === "win32") && {
            [join(state, "codex-home")]: { ".": "deny" },
          }),
          ...(process.platform === "win32" && {
            [join(home, "config.toml")]: { ".": "deny" },
          }),
          ...windowsCredentialDenials(),
          [dirname(observed.home)]: { ".": "deny" },
        },
      },
    },
  });
}

test("invalid captures and catalogs fail before either analyzer starts", async () => {
  await using dir = await scopedTemporaryDirectory("stack-glob-");
  const { repo, stacksPath, sinksPath } = await sample(dir.path);
  await writeCompactJson(sinksPath, {
    format: "codex-security.sinks/v2",
    cve,
    sinks: [],
  });
  const folder = join(dir.path, "captures");
  await mkdir(folder);
  await writeFile(join(folder, "batch-a.json"), await readFile(stacksPath));
  await writeFile(join(folder, "batch-broken.json"), "{");
  await writeCompactJson(join(folder, "legacy.json"), {
    format: "codex-security.sampled-stacks/v1",
    queries: [],
  });
  await writeCompactJson(join(folder, "empty.json"), {
    format: "codex-security.stacks/v2",
    captures: [{ stacks: [] }],
  });
  await symlink(stacksPath, join(folder, "link.json"));
  using lookup = spyOn(globalThis, "fetch").mockRejectedValue(
    new Error("unexpected network access"),
  );
  const onCodex = mock(() => 1);
  const deps = dependencies({ currentDirectory: repo, onCodex });
  for (const [pattern, message] of [
    ["no-such-*.json", /no stack capture files/i],
    ["batch-*.json", /batch-broken.json/],
    ["legacy.json", /stacks\/v2|unsupported/i],
    ["empty.json", /query|empty/i],
    ["link.json", /symlink|symbolic link|regular file/i],
    ["link*.json", /symlink|symbolic link|regular file/i],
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
      deps,
    );
    expect(code).not.toBe(0);
    expect(io.stderr.text()).toMatch(message);
  }
  expect(onCodex).not.toHaveBeenCalled();
  expect(lookup).not.toHaveBeenCalled();
});

test("capture parsing preserves input positions, empty searches, and opaque catalog metadata", async () => {
  await using dir = await scopedTemporaryDirectory("stack-inputs-");
  const files = await sample(dir.path, true);
  const load = (path: string) => readFile(path, "utf8").then(JSON.parse);
  const docs = await load(files.stacksPath);
  const [capture] = docs.captures;
  capture.stacks[0].observedAt = "2026-01-02T00:00:00.000001Z";
  capture.query.selectors.labels = { service: "different" };
  capture.query.selectors.extra = JSON.parse('{"__proto__":{"value":true}}');
  docs.captures.push(
    { query: { coverage: "complete" }, stacks: [] },
    { query: { coverage: "partial" }, stacks: [] },
    { query: {}, stacks: [] },
  );
  await writeCompactJson(files.stacksPath, docs);
  const options = { repository: files.repo, input: dir.path, cve };
  const packet = await prepareStackInput(options);
  expect(packet.stacks).toEqual(docs);
  expect(packet.inputDigest).toMatch(/^[a-f0-9]{64}$/);
  const { items } = indexStackPacket(packet);
  expect(items.map((i) => [i.id, i.status])).toEqual([
    ["captures/0/stacks/0", "observed"],
    ["captures/1", "no_match"],
    ["captures/2", "no_coverage"],
    ["captures/3", "no_coverage"],
  ]);
  await expect(
    prepareStackInput({ ...options, endpointScope: { sinks: ["other"] } }),
  ).rejects.toThrow(/absent/);
  const sources = await load(files.sourcesPath);
  sources.sources[0].id = "decode";
  await writeCompactJson(files.sourcesPath, sources);
  await expect(prepareStackInput(options)).rejects.toThrow(
    /duplicate|repeated/i,
  );
});

test.skipIf(process.platform !== "linux")(
  "directory and glob inputs catch invalid UTF-8 in capture names and subdirectories",
  async () => {
    await using dir = await scopedTemporaryDirectory("stack-filenames-");
    const { repo, stacksPath } = await sample(dir.path);
    const folder = join(dir.path, "captures");
    await mkdir(folder);
    const document = await readFile(stacksPath);
    await writeFile(join(folder, "\ufffd.json"), document);
    const load = (input: string) =>
      prepareStackInput({ repository: repo, input, cve });
    const inputs = [folder, join(folder, "*.json")];
    for (const input of inputs)
      expect((await load(input)).stacks.captures).toHaveLength(1);

    const raw = (parent: string, suffix = "") =>
      Buffer.concat([
        Buffer.from(parent + "/"),
        Buffer.from([0xff]),
        Buffer.from(suffix),
      ]);
    const recursive = join(folder, "**/*.json");
    await writeFile(raw(folder, ".txt"), "ignored");
    expect((await load(recursive)).stacks.captures).toHaveLength(1);
    await mkdir(raw(folder));
    await writeFile(raw(folder, "/valid.json"), document);
    await expect(load(recursive)).rejects.toThrow(/UTF-8/u);

    const part = join(folder, "part");
    await mkdir(part);
    await writeFile(raw(part), "ignored");
    await writeFile(join(part, "valid.json"), document);
    for (const pattern of ["*/valid.json", "{*/valid.json,part/valid.json}"])
      await expect(load(join(folder, pattern))).rejects.toThrow(/UTF-8/u);
    const subset = await load(join(folder, "part*/**/*.json"));
    expect(subset.stacks.captures).toHaveLength(1);

    await writeFile(raw(folder, ".json"), document);
    for (const input of inputs)
      await expect(load(input)).rejects.toThrow(/UTF-8/u);
  },
);

test("a glob preserves identical captures from separate files in lexical order", async () => {
  await using dir = await scopedTemporaryDirectory("stack-glob-order-");
  const { repo, stacksPath } = await sample(dir.path);
  const batch = JSON.parse(await readFile(stacksPath, "utf8"));
  for (const name of ["z", "a", "b"]) {
    batch.captures[0].origin = name === "z" ? "later" : "first";
    await writeCompactJson(join(dir.path, "sample-" + name + ".json"), batch);
  }
  const packet = await prepareStackInput({
    repository: repo,
    cve,
    input: join(dir.path, "sample-*.json"),
  });
  expect(packet.stacks.captures.map((c) => c.origin)).toEqual([
    "first",
    "first",
    "later",
  ]);
  expect(indexStackPacket(packet).items.map((i) => i.id)).toEqual([
    "captures/0/stacks/0",
    "captures/1/stacks/0",
    "captures/2/stacks/0",
  ]);
});

test("invalid evidence sources block both analyzer orders before launch", async () => {
  await using dir = await scopedTemporaryDirectory("evidence-source-order-");
  const { repo } = await sample(dir.path);
  const config = join(dir.path, "project.json");
  const stacks = { input: "./stacks.json" };
  const repository = {};
  const servers = {
    disabled: { command: "fixture", enabled: false },
    [investigationServer]: { command: "fixture" },
  };
  const onCodex = mock(() => 1);
  const deps = dependencies({ currentDirectory: repo, onCodex });
  const args = ["validate", "--package", "npm:sample-codec", condition];
  for (const [server, reason] of [
    ["missing", "codex.mcp_servers"],
    ["disabled", "codex.mcp_servers"],
    [investigationServer, "built-in investigation tools"],
  ] as const) {
    const source = { server, instructions: "Check builds." };
    for (const analyzers of [
      { stacks, repository },
      { repository, stacks },
    ]) {
      await writeJson(config, {
        codex: { mcp_servers: servers },
        validation: { analyzers, evidence_sources: [source] },
      });
      const { stdout, stderr, runCli } = createCliTest(main);
      const code = await runCli([...args, "-c", config, "--json"], deps);
      expect(onCodex).not.toHaveBeenCalled();
      expect(code, server + " " + stderr.text()).toBe(2);
      expect(JSON.parse(stdout.text())).toMatchObject({
        status: "blocked",
        reason: expect.stringContaining(reason),
      });
    }
  }
});

test("SQLite sidecars block investigation review", async () => {
  await using dir = await scopedTemporaryDirectory("stack-review-");
  const { repo, stacksPath } = await sample(dir.path);
  for (const suffix of ["-journal", "-wal", "-shm"]) {
    const run = await prepareStackAnalyzer({
      repository: repo,
      input: stacksPath,
      subject: "npm:sample-codec",
      vulnDescription: "Which inputs reach decode?",
      signal: new AbortController().signal,
      async runAgent({ prompt, readOnly }) {
        expect(readOnly).not.toBe(true);
        const { state } = JSON.parse(prompt.split("\n").at(-1)!);
        await writeFile(state + suffix, "pending");
        return "Done";
      },
    });
    await expect(
      run(() => undefined),
      suffix,
    ).rejects.toThrow(/SQLite sidecar/);
  }
});

for (const mode of [
  "correct",
  "duplicate",
  "exhausted",
  "unchanged",
  "hypothesis",
  "combined",
] as const)
  test("check reviews the hosted investigation · " + mode, async () => {
    await using dir = await scopedTemporaryDirectory("captured-check-");
    const { repo, stacksPath } = await sample(dir.path);
    const raw = JSON.parse(await readFile(stacksPath, "utf8"));
    const capture = raw.captures[0];
    capture.stacks.push(structuredClone(capture.stacks[0]));
    await writeCompactJson(stacksPath, raw);
    const scope = "Check external upload requests.";
    const configPath = join(dir.path, "project.json");
    await writeCompactJson(configPath, {
      codex: { mcp_servers: { inventory: { command: "fixture" } } },
      validation: {
        analyzers:
          mode === "combined"
            ? undefined
            : { stacks: { input: "./stacks.json" } },
        scope: { instructions: scope },
        evidence_sources: [
          { server: "inventory", instructions: "Check builds." },
        ],
      },
    });
    const destination = join(dir.path, "report.json");
    const progress = join(dir.path, "events.jsonl");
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
    using lookup = spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(Response.json(advisory))
      .mockResolvedValue(Response.json(advisory));
    let originalState: string | undefined;
    let snapshot: string | undefined;
    let reviews = 0;
    let investigations = 0;
    const deps = dependencies({
      currentDirectory: repo,
      async onCodex(argv, out, _env, prompt) {
        const message = (prompt ?? out?.appServer?.prompt)!;
        const synthesis = synthesisAnswer(message);
        if (synthesis) {
          expect(out?.readOnly).toBe(true);
          out!.stdout.write(JSON.stringify(synthesis));
          return 0;
        }
        if (!out?.stackTarget && mode === "combined") {
          expect(out?.investigationServers?.["inventory"] !== undefined).toBe(
            Boolean(out?.appServer),
          );
          const { claims } = JSON.parse(message.split("\n\n").at(-1)!);
          await submitDependencyAnswer(
            out,
            claims
              ? approvedReview(claims)
              : JSON.stringify({
                  uses: [],
                  limitations: ["No additional source callers."],
                  outOfScope: [
                    { scope: "1.1", reason: "No additional callers." },
                  ],
                }),
          );
          return 0;
        }
        expect(out?.stackTarget).toBe(repo);
        expect(requestMetadata(argv)).toMatchObject({
          codex_security_surface: "cli",
          codex_security_command: "exploitability",
        });
        expect(argv).toContain("--ignore-user-config");
        expect(argv).toContain("mcp_servers={}");
        expect(out?.investigationServers).toEqual({});
        const session = JSON.parse(message.split("\n").at(-1)!);
        const { state, command } = session;
        expect(command.slice(-2)).toEqual(["validate", "session"]);
        expect(session.repo).toBe(repo);
        originalState ??= state;
        if (out?.readOnly) {
          snapshot = state;
          expect(state).not.toBe(originalState);
          if (mode === "hypothesis")
            // Finalization must use the independently reviewed snapshot.
            await writeFile(originalState!, "changed after draft");
        } else {
          expect(state).toBe(originalState);
          if (snapshot) expect(existsSync(snapshot)).toBe(false);
        }
        const db = new DependencyAttemptStore(state, { create: false });
        try {
          expect(db.get("investigation", "final")).toBeUndefined();
        } finally {
          db.close();
        }
        if (out?.readOnly) {
          const { report } = JSON.parse(
            await readFile(session.reportFile, "utf8"),
          );
          const [issue] = report.vulnerabilities;
          if (mode === "hypothesis")
            expect(
              await child("query-graph", { search: "decode" }),
            ).toMatchObject({ matches_found: expect.any(Number) });
          expect(issue.findings).toHaveLength(2);
          expect(issue.findings[0].conclusionClaim.revision).toBe(reviews + 1);
          expect(issue.findings[1].conclusionClaim.revision).toBe(1);
          expect(session.assessmentIds).toEqual(["sample-0", "sample-1"]);
          reviews++;
          const challenge =
            mode === "exhausted" ||
            mode === "unchanged" ||
            (mode === "correct" && reviews < 3);
          const decisions = session.assessmentIds.map(
            (assessmentId: string, i: number) => ({
              assessmentId: mode === "duplicate" ? "sample-0" : assessmentId,
              reason: `Reviewed ${assessmentId}.`,
              followUp:
                !i && challenge ? "Check the decoder guard again." : null,
            }),
          );
          out.stdout.write(JSON.stringify({ decisions: decisions.reverse() }));
          return 0;
        }
        investigations++;
        async function child(verb: string, input?: unknown) {
          const io = createCliTest(main);
          const deps = dependencies({ currentDirectory: repo });
          if (input !== undefined)
            deps.recordsInput = Readable.from([JSON.stringify(input)]);
          const code = await io.runCli(
            [
              ...command.slice(-2),
              verb,
              "--state",
              state,
              ...(input !== undefined ? ["--json-stdin"] : []),
            ],
            deps,
          );
          expect(code, io.stderr.text()).toBe(0);
          return JSON.parse(io.stdout.text());
        }
        const next = await child("next");
        expect(next.callerScope).toBe(scope);
        expect(next.observations).toHaveLength(2);
        if (!reviews) {
          await writeFile(stacksPath, "input changed after initialization");
          expect(next.assessments).toEqual([]);
          expect(session.followUps).toEqual([]);
        } else {
          expect(session.followUps).toEqual([
            {
              assessmentId: "sample-0",
              expectedRevision: reviews,
              followUp: "Check the decoder guard again.",
            },
          ]);
        }
        out!.stdout.write("Assessment recorded.");
        if (mode === "unchanged" && reviews) return 0;
        const items = next.observations
          .slice(0, reviews ? 1 : 2)
          .map(
            (
              { id, receiptId }: { id: string; receiptId: string },
              i: number,
            ) => ({
              id: "sample-" + i,
              observationId: id,
              expectedRevision: reviews,
              use: {
                scope: "1.1",
                location: "request",
                verdict: "unknown",
                version: "1.0.0",
                reason:
                  "The caller passes bytes to decode. The request origin is unresolved after source check " +
                  investigations +
                  ".",
                evidence: [
                  {
                    path: "app.js",
                    startLine: 1,
                    endLine: 2,
                    supports: ["context"],
                  },
                ],
                observations: [],
                remainingQuestions: ["Which inputs reach this caller?"],
                receiptSelections: [
                  {
                    receiptId,
                    textBlock: null,
                    record: ["stack", "frames", 0],
                  },
                ],
                proof: {
                  sink: {
                    function: "decode",
                    callSite: { path: "app.js", line: 2 },
                  },
                  conditions: [],
                },
              },
            }),
          );
        await child("record-assessments", { items });
        return 0;
      },
    });
    const io = createCliTest(main);
    const check = [
      "exploitability",
      "check",
      ...(mode === "hypothesis"
        ? [
            "npm:sample-codec",
            "--vuln-description",
            "Which inputs reach decode?",
          ]
        : [cve]),
      "--config",
      configPath,
      "--report-file",
      destination,
      "--progress-events",
      progress,
      "--json",
    ];
    if (mode === "combined" || mode === "correct")
      check.push("--sources", "request", "--sinks", "decode");
    if (mode === "combined")
      check.push("--analyzer-input", "stacks=" + stacksPath);
    const code = await io.runCli(check, deps);
    const diagnostics = io.stderr.text() + io.stdout.text();
    expect(reviews, diagnostics).toBe(
      mode === "correct" || mode === "exhausted" ? 3 : 1,
    );
    expect(investigations).toBe(reviews + (mode === "unchanged" ? 1 : 0));
    const output = JSON.parse(io.stdout.text());
    if (mode === "duplicate" || mode === "exhausted" || mode === "unchanged") {
      expect(code, diagnostics).toBe(2);
      expect(output.status).toBe("blocked");
      expect(output.reason).toMatch(
        mode === "duplicate"
          ? /exactly once/
          : mode === "unchanged"
            ? /did not document/
            : /further investigation/,
      );
      await expect(readFile(destination)).rejects.toMatchObject({
        code: "ENOENT",
      });
    } else {
      expect(code, diagnostics).toBe(0);
      expect(JSON.parse(await readFile(destination, "utf8"))).toEqual(output);
      if (mode === "combined") await checkReportSchema(output);
      const [issue] = output.vulnerabilities;
      expect(issue.result.review.status).toBe("approved");
      expect(
        issue.findings.map(
          (f: { conclusionClaim: { revision: number } }) =>
            f.conclusionClaim.revision,
        ),
      ).toEqual([reviews, 1]);
      expect(
        issue.analyses.map((a: { analyzer: string }) => a.analyzer),
      ).toEqual(mode === "combined" ? ["repository", "stacks"] : ["stacks"]);
      if (mode === "combined" || mode === "correct") {
        for (const analysis of issue.analyses) {
          const [assumptions] = analysis.coverage.assumptions;
          expect(assumptions).toContain(scope);
          expect(assumptions).toContain(
            'source boundary: [{"function":"request"}]',
          );
          expect(assumptions).toContain(
            'sink boundary: [{"function":"decode"}]',
          );
        }
      }
      expect(issue.analyses.at(-1).audit.reviews).toHaveLength(2);
      const reviewed = (await readJsonLines(progress)).filter(
        (event) => event.type === "reviewed" && event.analyzer === "stacks",
      );
      expect(reviewed.map((event) => event.reason)).toEqual([
        "Reviewed sample-0.",
        "Reviewed sample-1.",
      ]);
      if (mode === "hypothesis") expect(lookup).not.toHaveBeenCalled();
      else expect(lookup).toHaveBeenCalled();
    }
    await expect(readFile(originalState!)).rejects.toMatchObject({
      code: "ENOENT",
    });
  });
