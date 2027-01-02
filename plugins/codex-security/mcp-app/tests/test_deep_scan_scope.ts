import assert from "node:assert/strict";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { importSource } from "./import-module.ts";
import { finding } from "./scan-draft-fixture.ts";
import { fixture } from "./scan-draft-recovery-fixture.ts";
import { readJson } from "./support/json.ts";

const { createCodexSecurityArtifactWriterServer } = await importSource(
  "artifact-writer-main.ts",
);
const mixed = finding("mixed", "api/ignored/source.py");
mixed.locations.push({
  path: "background jobs/source.py",
  startLine: 1,
  endLine: 2,
});
const findings = [
  finding("api", "api/source.py"),
  finding("jobs", "background jobs/source.py"),
  finding("descendant", "background jobs/source.py/generated"),
  finding("prefix", "api-other/source.py"),
  finding("ignored", "api/ignored/source.py"),
  mixed,
];

function anchors(result: { findings: { identity: { anchor: string } }[] }) {
  return result.findings.map((row) => row.identity.anchor);
}

test("narrowing a worker scope filters inherited findings without rewriting its original checkpoint", async (t) => {
  const f = await fixture(t, "worker");
  await f.writeFindings(findings, { complete: true });
  const head = await readJson(f.root, "checkpoint-head.json");
  const checkpoint = join(f.root, "checkpoints", head.checkpoint);
  const original = await readFile(checkpoint);
  assert.deepEqual(anchors(JSON.parse(original.toString())), [
    "api",
    "jobs",
    "descendant",
    "prefix",
    "ignored",
    "mixed",
  ]);
  Object.assign(f.context, {
    includePaths: ["./api/", "background jobs/source.py"],
    filePaths: ["background jobs/source.py/"],
    excludePaths: ["api/ignored"],
  });
  await f.writeFindings([], { complete: true });
  const result = await readJson(f.findingsPath);
  assert.deepEqual(anchors(result), ["api", "jobs", "mixed"]);
  assert.deepEqual(result.findings.at(-1).locations, mixed.locations);
  const next = await readJson(f.root, "checkpoint-head.json");
  assert.deepEqual(
    anchors(await readJson(f.root, "checkpoints", next.checkpoint)),
    ["api", "jobs", "mixed"],
  );
  assert.deepEqual(await readFile(checkpoint), original);
});

for (const layout of ["worker", "deep"] as const) {
  test(`${layout} keeps the original file and directory scope after checkout changes`, async (t) => {
    const f = await fixture(t, layout);
    const directory = join(f.root, "api");
    const file = join(f.root, "background jobs/source.py");
    await mkdir(directory);
    await mkdir(join(f.root, "background jobs"));
    await writeFile(file, "source");
    const includePaths = ["./api/", "./background jobs/source.py"];
    const filePaths = ["background jobs/source.py"];
    if (layout === "worker")
      Object.assign(f.context, { includePaths, filePaths });
    else
      f.context.targetContract = {
        ...f.context.targetContract,
        scope: {
          requiredIncludePaths: includePaths,
          requiredExcludePaths: [],
          filePaths,
        },
      };
    const expected = ["api", "jobs", "ignored", "mixed"];
    await f.writeFindings(findings, { complete: true });
    assert.deepEqual(anchors(await readJson(f.findingsPath)), expected);
    await rm(file);
    await mkdir(file);
    await rm(directory, { recursive: true });
    await writeFile(directory, "new checkout");
    await f.writeFindings(layout === "worker" ? [] : findings, {
      complete: true,
    });
    assert.deepEqual(anchors(await readJson(f.findingsPath)), expected);
  });
}

for (const mode of ["deep", "standard"] as const) {
  test(`${mode} parent excludes locations under api but keeps findings with another location`, async (t) => {
    const f = await fixture(t, mode);
    f.context.targetContract = {
      ...f.context.targetContract,
      scope: { requiredIncludePaths: ["."], requiredExcludePaths: ["api"] },
    };
    await f.writeFindings(findings, { complete: true });
    assert.deepEqual(anchors(await readJson(f.findingsPath)), [
      "jobs",
      "descendant",
      "prefix",
      "mixed",
    ]);
    const manifest = await readJson(f.root, "scan-manifest.json");
    assert.deepEqual(manifest.scan.scope.excludePaths, ["api"]);
  });
}

test("standard parent retains findings outside include paths when no exclusions apply", async (t) => {
  const f = await fixture(t, "standard");
  f.context.targetContract = {
    ...f.context.targetContract,
    scope: { requiredIncludePaths: ["api"], requiredExcludePaths: [] },
  };
  await f.writeFindings([finding("other", "elsewhere.py")], { complete: true });
  assert.deepEqual(anchors(await readJson(f.findingsPath)), ["other"]);
});

const paths = ["api", "background jobs/source.py"];
for (const [label, binding, expected] of [
  ["single path in environment", undefined, ["api", "ignored", "mixed"]],
  [
    "legacy path list",
    paths,
    ["api", "jobs", "descendant", "ignored", "mixed"],
  ],
  [
    "file and exclusion metadata",
    {
      paths,
      filePaths: ["./background jobs/source.py"],
      excludePaths: ["api/ignored"],
    },
    ["api", "jobs", "mixed"],
  ],
] as const) {
  test(`artifact MCP binds ${label} to the worker's findings`, async (t) => {
    const f = await fixture(t, "worker");
    const scopeFile = join(f.root, "../scope café.json");
    if (binding) await writeFile(scopeFile, JSON.stringify(binding));
    const server = await createCodexSecurityArtifactWriterServer({
      CODEX_SECURITY_ARTIFACT_ROOT: f.root,
      CODEX_SECURITY_REPO_ROOT: f.root,
      CODEX_SECURITY_SCAN_ID: f.context.scanId,
      CODEX_SECURITY_SCOPE: "api",
      CODEX_SECURITY_INCLUDE_PATHS_FILE: binding && scopeFile,
    });
    const client = new Client({ name: "scope-fixture", version: "1.0.0" });
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    t.after(async () => {
      await client.close();
      await server.close();
    });
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    assert.equal(
      client.getServerVersion()?.version,
      (await readJson(import.meta.dirname, "../package.json")).version,
    );
    const response = await client.callTool({
      name: "record_codex_security_scan_draft",
      arguments: f.findingsDraft(findings, { complete: true }),
    });
    assert.equal(response.isError, undefined);
    assert.deepEqual(anchors(await readJson(f.findingsPath)), expected);
    const head = await readJson(f.root, "checkpoint-head.json");
    assert.deepEqual(
      anchors(await readJson(f.root, "checkpoints", head.checkpoint)),
      expected,
    );
  });
}

test("a supplied scope file must name its paths before the worker can accept drafts", async (t) => {
  const f = await fixture(t, "worker");
  const scopeFile = join(f.root, "../missing-paths.json");
  await writeFile(scopeFile, JSON.stringify({ filePaths: ["api/source.py"] }));
  await assert.rejects(
    createCodexSecurityArtifactWriterServer({
      CODEX_SECURITY_ARTIFACT_ROOT: f.root,
      CODEX_SECURITY_REPO_ROOT: f.root,
      CODEX_SECURITY_INCLUDE_PATHS_FILE: scopeFile,
    }),
    /coordinator-bound include paths/,
  );
});
