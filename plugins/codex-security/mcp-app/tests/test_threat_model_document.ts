import { testDirectories } from "./support/temporary-directories.ts";
import { readJson } from "./support/json.ts";
import assert from "node:assert/strict";
import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import { promises as fs } from "node:fs";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { importSource } from "./import-module.ts";
import {
  draftFixture,
  saveThreatModelDocument,
  scanId,
} from "./scan-draft-recovery-fixture.ts";

const pluginRoot = join(import.meta.dirname, "../../");
// Read the fixture's saved model in a separate module, as after a restart.
const {
  recordCodexSecurityScanDraftViaWorkbench,
  recordCodexSecurityWorkerScanDraft,
  scanDraftInputSchema,
} = await importSource("src/artifact-scan-draft.ts");
const reviewState = {
  surfaces: [],
  explicitExclusions: [],
  deferred: [],
};
const markdown =
  "# Example model\n\n| Boundary | Control |\n| --- | --- |\n| API | Login |\n\n```text\nexact  spacing\n```\n";
const threatModel = {
  format: "markdown",
  content: markdown,
  origin: "provided",
  scope: { includePaths: ["services/api"] },
};

async function modelFixture(t: TestContext, layout: "deep" | "diff") {
  const root = await testDirectories(t, false).create("threatmodel-");
  const fixture = draftFixture(root, layout);
  fixture.context.pluginRoot = pluginRoot;
  return fixture;
}

test("terminal Deep drafts inherit an omitted model and honor an explicit replacement", async (t) => {
  const { root, context, draft, write, checkpoints } = await modelFixture(
    t,
    "deep",
  );
  const target = context.targetContract!.target as Record<string, unknown>;
  await write({
    ...draft({ deferred: [{ reason: "Earlier unfinished review." }] }),
    threatModel,
  });
  assert.ok(
    (await readFile(join(root, "threatmodel.md"), "utf8")).includes(
      `Snapshot: ${target.requiredSnapshotDigest}`,
    ),
  );
  // A final Deep result replaces old review documents without parsing them.
  await writeFile(join(root, "findings.json"), "unfinished findings");
  await writeFile(join(root, "coverage.json"), "unfinished reviewState");
  const replacement = {
    format: "markdown",
    content: "# Replacement model\n",
  };
  for (const model of [undefined, replacement]) {
    const terminal = draft({}, true);
    if (model === undefined) delete terminal.complete;
    if (model !== undefined) terminal.threatModel = model;
    const expectedModel = model ?? threatModel;
    const before = new Set(await readdir(checkpoints));
    await write(terminal);
    const manifest = await readJson(root, "scan-manifest.json");
    assert.deepEqual(manifest.scan.threatModel, expectedModel);
    const added = (await readdir(checkpoints)).filter(
      (name) => !before.has(name),
    );
    assert.ok(added.length > 0);
    for (const name of added) {
      const checkpoint = await readJson(checkpoints, name);
      assert.notEqual(checkpoint.complete, false);
      assert.deepEqual(checkpoint.threatModel, expectedModel);
      assert.deepEqual(checkpoint.reviewState.deferred, []);
    }
    const savedCoverage = await readJson(root, "coverage.json");
    assert.deepEqual(savedCoverage.deferred, []);
    assert.ok(
      (await readFile(join(root, "threatmodel.md"), "utf8")).startsWith(
        expectedModel.content,
      ),
    );
    assert.deepEqual((await readJson(root, "findings.json")).findings, []);
    assert.equal(terminal.threatModel, model);
  }
});

for (const kind of ["working_tree", "commit"]) {
  test(`diff threat model includes its saved ${kind} snapshot`, async (t) => {
    const { root, context, draft, write } = await modelFixture(t, "diff");
    const target = context.targetContract!.target as Record<string, unknown>;
    const diffTarget = context.targetContract!.diffTarget as Record<
      string,
      unknown
    >;
    delete target.requiredSnapshotDigest;
    diffTarget.kind = kind;
    if (kind === "working_tree")
      diffTarget.contentDigest =
        "codex-security-snapshot/v1:sha256:" + "c".repeat(64);
    await write({ ...draft(), threatModel });
    const manifest = await readJson(root, "scan-manifest.json");
    const digest = manifest.scan.target.snapshotDigest;
    assert.match(digest, /^codex-security-snapshot\/v1:sha256:[a-f0-9]{64}$/u);
    const document = await readFile(join(root, "threatmodel.md"), "utf8");
    assert.ok(document.includes(`Snapshot: ${digest}`), document);
  });
}

test("terminal Deep model inheritance retries a changed canonical draft", async (t) => {
  const { root, context, draft, write } = await modelFixture(t, "deep");
  await write({ ...draft(), threatModel });
  const replacement = { format: "markdown", content: "# Concurrent model\n" };
  const digests: (string | undefined)[] = [];
  await recordCodexSecurityScanDraftViaWorkbench(
    context,
    draft({}, true),
    async (args: string[]) => {
      const staged = await readJson(args[args.indexOf("--draft-path") + 1]);
      assert.ok(args.includes("--expected-draft-digest"));
      digests.push(args[args.indexOf("--expected-draft-digest") + 1]);
      if (digests.length === 1) {
        assert.deepEqual(staged.manifest.scan.threatModel, threatModel);
        const manifestPath = join(root, "scan-manifest.json");
        const manifest = await readJson(manifestPath);
        manifest.scan.threatModel = replacement;
        await writeFile(manifestPath, JSON.stringify(manifest));
        throw new Error("scan_draft_conflict: canonical scan results changed");
      }
      assert.deepEqual(staged.manifest.scan.threatModel, replacement);
    },
  );
  assert.equal(digests.length, 2);
  assert.notEqual(digests[0], digests[1]);
});

test("draft schema accepts legacy summary fields and rejects blank authored Markdown", () => {
  const checkpoint = {
    scanId,
    complete: false,
    threatModel,
    findings: [],
    reviewState,
  };
  assert.deepEqual(
    scanDraftInputSchema.parse(checkpoint).threatModel,
    threatModel,
  );
  for (const content of ["\u0085", "\u001c", "\ufeff# Authored"]) {
    const model = { ...threatModel, content };
    assert.deepEqual(
      scanDraftInputSchema.parse({ ...checkpoint, threatModel: model })
        .threatModel,
      model,
    );
  }
  for (const content of ["", " \n\t", "\ufeff"]) {
    assert.equal(
      scanDraftInputSchema.safeParse({
        ...checkpoint,
        threatModel: { format: "markdown", content },
      }).success,
      false,
    );
  }
  const legacyModel = {
    summary: "Existing structured model.",
    format: "markdown",
    content: " \n",
  };
  assert.deepEqual(
    scanDraftInputSchema.parse({ ...checkpoint, threatModel: legacyModel })
      .threatModel,
    legacyModel,
  );
});

test("a convenience-document failure preserves the worker result and reports a warning", async (t) => {
  const root = await testDirectories(t, false).create(
    "threatmodel-write-failure-",
  );
  await mkdir(join(root, "threatmodel.md"));
  const result = await recordCodexSecurityWorkerScanDraft(
    { root, repoRoot: root, layout: "worker", scanId, pluginRoot },
    { scanId, complete: false, threatModel, findings: [], reviewState },
  );
  assert.match(result.warnings[0], /threatmodel\.md could not be written/);
  assert.deepEqual(
    (await readJson(root, "result.json")).threatModel,
    threatModel,
  );
});

test("a stale caller reports malformed saved content and projects the repaired model", async (t) => {
  const root = await testDirectories(t).create("threatmodel-render-failure-");
  const resultPath = join(root, "result.json");
  const canonical = Buffer.from('{ "threatModel": { "summary": "" } }\n');
  await writeFile(resultPath, canonical);
  const context = {
    root,
    repoRoot: root,
    layout: "worker",
    scanId,
    pluginRoot,
    targetRevision: "example-revision",
    targetContract: { target: { requiredSnapshotDigest: "example-snapshot" } },
  };
  const warning = await saveThreatModelDocument(context, threatModel);
  assert.match(warning, /threatmodel\.md/);
  assert.match(warning, /threatModel\.summary/);
  assert.deepEqual(await readFile(resultPath), canonical);
  await assert.rejects(readFile(join(root, "threatmodel.md")), {
    code: "ENOENT",
  });

  const latest = { format: "markdown", content: "# Latest model\n" };
  await writeFile(resultPath, JSON.stringify({ threatModel: latest }));
  assert.equal(await saveThreatModelDocument(context, threatModel), undefined);
  const document = await readFile(join(root, "threatmodel.md"), "utf8");
  assert.ok(document.startsWith(latest.content));
  assert.match(document, /Revision: example-revision/);
  assert.match(document, /Snapshot: example-snapshot/);
});

test(
  "queued model projections reread committed bytes and cannot overwrite a later model",
  { timeout: 5000 },
  async (t) => {
    const root = await testDirectories(t).create("threatmodel-concurrent-");
    const context = {
      root,
      repoRoot: root,
      layout: "worker",
      scanId,
      pluginRoot,
      targetRevision: "example-revision",
      targetContract: {
        target: { requiredSnapshotDigest: "example-snapshot" },
      },
    };
    const save = (model: object, dir = root) =>
      writeFile(
        join(dir, "result.json"),
        JSON.stringify({ threatModel: model }),
      );
    const latest = { format: "markdown", content: "# Latest model\n" };
    const path = join(root, "threatmodel.md");
    const other = join(root, "independent");
    await mkdir(other);
    await save(threatModel);
    await save(threatModel, other);
    const started = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    const original = fs.rename;
    let blocked = false;
    t.mock.method(
      fs,
      "rename",
      async (...[source, dest]: Parameters<typeof fs.rename>) => {
        if (dest === path && !blocked) {
          blocked = true;
          started.resolve();
          await release.promise;
        }
        return original(source, dest);
      },
    );
    const first = saveThreatModelDocument(context, threatModel);
    try {
      await started.promise;
      // A stale caller is queued while the first projection is blocked before publication.
      const second = saveThreatModelDocument(context, threatModel);
      // Other workers publish independently. A new commit arrives before our queue drains.
      assert.equal(
        await saveThreatModelDocument({ ...context, root: other }, threatModel),
        undefined,
      );
      await save(latest);
      release.resolve();
      assert.deepEqual(await Promise.all([first, second]), [
        undefined,
        undefined,
      ]);
      const document = await readFile(path, "utf8");
      assert.ok(document.startsWith(latest.content));
      assert.match(document, /Revision: example-revision/);
      assert.match(document, /Snapshot: example-snapshot/);
    } finally {
      release.resolve();
      await first;
    }
  },
);
