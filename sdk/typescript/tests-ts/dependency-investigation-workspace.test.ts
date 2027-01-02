import { hostedReportSchema } from "../src/validation/report/schema.js";
import {
  report,
  repositoryReport,
} from "./support/dependency-report-fixtures.js";
import { expect, test } from "bun:test";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { canonicalJson } from "../src/record.js";
import { DependencyAttemptStore } from "../src/validation/attempt-store.js";
import {
  openInvestigationGraph,
  toolRegistry,
} from "../src/validation/investigation-session.js";
import { createInvestigationWorkspace } from "../src/validation/investigation-workspace.js";
import { git } from "./git-fixture.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";

const bundledSearch =
  "the investigation graph can search with only bundled ripgrep";
test(bundledSearch, async () => {
  if (runTestInSubprocess(import.meta.filename, bundledSearch)) return;
  await using tmp = await scopedTemporaryDirectory("trace-tools-");
  const repository = tmp.path;
  await mkdir(join(repository, "app"));
  await mkdir(join(repository, "requirements"));
  await writeFile(join(repository, "app/package.json"), '{"name":"codec"}');
  await writeFile(join(repository, "requirements/base.txt"), "codec==1");
  await writeFile(join(repository, "build.yml"), "project: app");
  // The SDK must use its own installation, even with a custom Codex launcher.
  process.env["CODEX_CLI_PATH"] = join(repository, "bin", "codex");
  process.env["PATH"] = "";
  const graph = await openInvestigationGraph(
    { repository, revision: "HEAD" },
    false,
    { productionDiscovery: false },
  );
  try {
    // A zero-hop directory lookup defers the package.json analyzer.
    const result = await graph.call("trace-code", {
      package: "codec",
      max_hops: 0,
      time_budget_ms: 10000,
    });
    expect(result).toMatchObject({
      coverage: { limits: ["hop limit"], partial: [] },
      textMatches: expect.arrayContaining([
        expect.objectContaining({ source: "requirements/base.txt" }),
        expect.objectContaining({ source: "app/package.json" }),
      ]),
    });
    expect(
      await graph.call("resolve-services", { project: "app" }),
    ).toMatchObject({
      complete: true,
      references: [{ path: "build.yml", line: 1 }],
    });
    expect(process.env["PATH"]).toBe("");
  } finally {
    await graph.close();
  }
});

test("tools must advertise object inputs and retain their full schema", () => {
  const tool = { name: "example", description: "", run() {} };
  expect(() =>
    toolRegistry([{ ...tool, inputSchema: { type: "array" } }]),
  ).toThrow("object input schema");
  const inputSchema = { type: "object" as const, required: ["path"] };
  expect(
    toolRegistry([{ ...tool, inputSchema }]).definitions[0]?.inputSchema,
  ).toBe(inputSchema);
});

test("graph replay preserves the serialized order used for receipt selections", () => {
  const store = new DependencyAttemptStore(":memory:");
  const answer = {
    path: "app/package.json",
    services: [],
    complete: true,
    receiptSelections: [
      { receiptId: "receipt", textBlock: null, record: ["services"] },
    ],
    source: "catalog",
  };
  try {
    store.set("graph-change", "0", { answer });
    expect(JSON.stringify(store.get("graph-change", "0"))).toBe(
      canonicalJson({ answer }),
    );
  } finally {
    store.close();
  }
});

const sharedWorkspace =
  "independent workspace connections retain source work and the original graph inputs";
test(sharedWorkspace, async () => {
  if (runTestInSubprocess(import.meta.filename, sharedWorkspace)) return;
  await using tmp = await scopedTemporaryDirectory("investigation-workspace-");
  const repository = join(tmp.path, "repo");
  await mkdir(repository);
  const file = "package.json",
    paths = [file];
  const manifest =
    '{"name":"example-app","dependencies":{"example-codec":"1.2.3"}}';
  await writeFile(join(repository, file), manifest);
  git(repository, "init", "--quiet");
  git(repository, "add", file);
  git(
    repository,
    "-c",
    "commit.gpgSign=false",
    "commit",
    "--quiet",
    "-m",
    "Fixture",
  );
  const revision = git(repository, "rev-parse", "HEAD");
  const receipt = {
    sha256: "receipt",
    server: "example",
    tool: "sample",
    arguments: {},
    result: {
      structuredContent: {
        format: "codex-security-graph-evidence/v1",
        frame_order: "root_first",
        observations: [
          {
            id: "sample",
            kind: "sampled_stack",
            scope: {},
            frames: [
              { kind: "symbol", name: "caller" },
              { kind: "symbol", name: "decode" },
            ],
          },
        ],
      },
    },
  };
  function connect() {
    const store = new DependencyAttemptStore(join(tmp.path, "state.sqlite"));
    store.bindIdentity({ repo: repository, sha: revision });
    const workspace = createInvestigationWorkspace({
      store,
      repository,
      revision,
      getRecord: () => receipt,
    });
    return {
      ...workspace,
      store,
      async [Symbol.asyncDispose]() {
        await workspace.close();
        store.close();
      },
    };
  }
  await using a = connect();
  await using b = connect();
  const { call: write } = await a.tools(),
    { call: read } = await b.tools();
  const update = "update-graph",
    query = "query-graph";
  const plan = { plan: [{ step: "Check caller", status: "in_progress" }] };
  await write("update-plan", plan);
  const roster = {
    operation: "append_roster_page",
    id: "apps",
    owner: "one",
    paths,
    search: "manifests",
    sourceRefs: [],
    gaps: [],
    declaredComplete: true,
  };
  await write(update, { sourceWork: roster });
  const assign = {
    operation: "assign_partition",
    id: "app",
    rosterId: "apps",
    owner: "one",
    paths,
  };
  await write(update, { sourceWork: assign });
  expect(b.coverage()).toMatchObject({
    plan,
    sourceWork: { remainingFileCount: 1 },
  });
  await expect(
    read(update, { sourceWork: { ...assign, id: "duplicate" } }),
  ).rejects.toThrow(/owner/);
  await read(update, {
    sourceWork: { operation: "record_examined", partitionId: "app", paths },
  });
  expect(a.coverage().limitations).toEqual([]);
  // Reading a file for one question must not close a separate search.
  await read(update, {
    sourceWork: { ...roster, id: "versions", search: "selected versions" },
  });
  await write(update, {
    sourceWork: { ...assign, id: "pins", rosterId: "versions" },
  });
  expect(
    await read(query, {
      sourceWork: {
        partitionId: "pins",
        page: { view: "remaining", limit: 1 },
      },
    }),
  ).toMatchObject({ source_work: { page: { items: paths } } });
  const note = {
    claim: "App declares codec",
    question: "Which build?",
    scope: "app",
    evidence: [{ path: file, startLine: 1, endLine: 1 }],
  };
  const saved = (await write(update, { note })) as { note: { id: string } };
  expect(await read(query, { note: saved.note })).toMatchObject({
    note: { value: { kind: "note", sources: [{ excerpt: manifest }] } },
  });

  const trace = {
    package: "example-codec",
    files: paths,
    max_hops: 0,
    time_budget_ms: 25_000,
  };
  await write("trace-code", trace);
  await write("ingest-graph-evidence", {
    receiptId: receipt.sha256,
    textBlock: null,
  });
  const graph = await write(query, {});
  expect(graph).toMatchObject({ witnesses_found: 1, observed_calls_found: 1 });
  const facts = await write(query, { search: "example-codec" });
  expect(facts).toMatchObject({ matches_found: 1 });
  // The next connection recovers static facts without rescanning changed files.
  await writeFile(join(repository, file), "{}");
  expect(await read(query, {})).toEqual(graph);
  // A fresh search reads the edited manifest without removing the earlier match.
  expect(await read("trace-code", trace)).toMatchObject({
    trace: [],
  });
  expect(await read(query, { search: "example-codec" })).toEqual(facts);
  // Hosted graph queries are read-only. The trace itself records the history note.
  expect(b.store.values("search").at(-1)).toMatchObject({
    tool: "trace-code",
    details: expect.arrayContaining([
      expect.stringContaining("working tree"),
      expect.stringContaining("earlier"),
    ]),
  });

  // Seal from the other connection after admission, during the citation and trace reads.
  await writeFile(join(repository, file), manifest);
  const snapshot = () => ({
    claims: b.store.claims(),
    changes: b.store.size("graph-change"),
    searches: b.store.size("search"),
  });
  const completed = repositoryReport({
    ...report([]),
    target: { repository, sha: revision },
  });
  completed.vulnerabilities[0]!.result!.review.status = "not_reviewed";
  const final = { report: hostedReportSchema.parse(completed) };
  const before = snapshot();
  const pending = [
    write(update, { note: { ...note, claim: "New claim" } }),
    write("trace-code", trace),
  ];
  b.store.set("investigation", "final", final);
  for (const result of await Promise.allSettled(pending))
    expect(result).toMatchObject({
      status: "rejected",
      reason: { message: "This investigation is finalized." },
    });
  expect(snapshot()).toEqual(before);
  expect(await write(query, { note: saved.note })).toMatchObject({
    note: { value: { sources: [{ excerpt: manifest }] } },
  });
});
