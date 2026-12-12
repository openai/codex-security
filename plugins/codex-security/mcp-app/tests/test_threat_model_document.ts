import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { importSource } from "./import-module.ts";
import { draftApi, fixture } from "./scan-draft-recovery-fixture.ts";
import { readJson } from "./support/json.ts";

const { saveThreatModelDocument } = await importSource(
  "src/threat-model-document.ts",
);
const model = {
  format: "markdown",
  content:
    "# Example\n\n| Boundary | Control |\n| --- | --- |\n| API | Login |\n\n```text\nexact  spacing\n```\n",
  origin: "provided",
  scope: { includePaths: ["services/api"] },
};
const nextModel = { format: "markdown", content: "# Next model\n" };
const prefix = "codex-security-snapshot/v1:sha256:";

async function setup(t: TestContext, layout: "worker" | "deep" | "diff") {
  const f = await fixture(t, layout);
  f.context.pluginRoot = join(import.meta.dirname, "../../");
  const path = join(f.root, "threatmodel.md");
  return { ...f, path, text: () => fs.readFile(path, "utf8") };
}

test("terminal Deep drafts retain an omitted model and replace unfinished review documents", async (t) => {
  const { draft, root, write, text } = await setup(t, "deep");
  await write({
    ...draft({ deferred: [{ reason: "Unfinished review." }] }),
    threatModel: model,
  });
  for (const [complete, submitted, expected] of [
    [true, undefined, model],
    [true, nextModel, nextModel],
    [undefined, undefined, nextModel],
  ] as const) {
    await fs.writeFile(join(root, "findings.json"), "unfinished findings");
    await fs.writeFile(join(root, "coverage.json"), "unfinished coverage");
    const input = draft({}, true);
    if (complete === undefined) delete input.complete;
    if (submitted) input.threatModel = submitted;
    await write(input);
    assert.equal(input.threatModel, submitted);
    assert.deepEqual(
      (await readJson(root, "scan-manifest.json")).scan.threatModel,
      expected,
    );
    assert.deepEqual((await readJson(root, "coverage.json")).deferred, []);
    assert.deepEqual((await readJson(root, "findings.json")).findings, []);
    const { checkpoint, inputCheckpoint } = await readJson(
      root,
      "checkpoint-head.json",
    );
    for (const file of [checkpoint, inputCheckpoint]) {
      const saved = await readJson(root, "checkpoints", file);
      assert.notEqual(saved.complete, false);
      assert.deepEqual(saved.threatModel, expected);
      assert.deepEqual(saved.reviewState.deferred, []);
    }
    const markdown = await text();
    assert.ok(markdown.startsWith(expected.content));
    assert.ok(
      markdown.includes("- Snapshot: " + prefix + "a".repeat(64) + "\n"),
    );
  }
});

test("diff manifests and model footers identify the reviewed snapshot", async (t) => {
  // SHA-256 vectors for base a×40 and head b×40 with the v1 diff identity.
  const local = "c".repeat(64);
  for (const [kind, mode, hash] of [
    ["working_tree", "working_tree", local],
    [
      "commit",
      "commit",
      "c5f9f975160d952f5fbca84bde9f60e402d52499832fd428252a59d6e9d3371a",
    ],
    [
      "range",
      "branch_diff",
      "8b2a38e42c9104d3709294642a199ffa919284624d5b9c547c49cdb214451b6f",
    ],
  ]) {
    const { context, root, write, draft, text } = await setup(t, "diff");
    const target = context.targetContract!.target as Record<string, unknown>;
    const diff = context.targetContract!.diffTarget as Record<string, unknown>;
    if (kind !== "commit") delete target.requiredSnapshotDigest;
    diff.kind = kind;
    if (kind === "working_tree") diff.contentDigest = prefix + local;
    await write({ ...draft(), threatModel: model });
    assert.deepEqual((await readJson(root, "scan-manifest.json")).scan.target, {
      kind: "git_diff",
      targetId: "target_example",
      displayName: "example",
      baseRevision: "a".repeat(40),
      headRevision: "b".repeat(40),
      snapshotDigest: prefix + hash,
    });
    const coverage = await readJson(root, "coverage.json");
    assert.equal(coverage.mode, mode);
    assert.equal(coverage.inventoryStrategy, "diff");
    assert.ok((await text()).includes("- Snapshot: " + prefix + hash + "\n"));
  }
});

test("terminal model inheritance retries a changed canonical draft with its new digest", async (t) => {
  const { context, draft, root, write } = await setup(t, "deep");
  await write({ ...draft(), threatModel: model });
  const digests: string[] = [];
  const models: unknown[] = [];
  await draftApi.recordCodexSecurityScanDraftViaWorkbench(
    context,
    draft({}, true),
    async (args: string[]) => {
      const i = args.indexOf("--expected-draft-digest");
      digests.push(i === -1 ? "" : args[i + 1]!);
      const staged = await readJson(args[args.indexOf("--draft-path") + 1]!);
      models.push(staged.manifest.scan.threatModel);
      if (models.length === 1) {
        const file = join(root, "scan-manifest.json");
        const manifest = await readJson(file);
        manifest.scan.threatModel = nextModel;
        await fs.writeFile(file, JSON.stringify(manifest));
        throw new Error("scan_draft_conflict: canonical scan results changed");
      }
    },
  );
  assert.deepEqual(models, [model, nextModel]);
  assert.ok(digests[0] && digests[1]);
  assert.notEqual(digests[0], digests[1]);
});

test("a blocked document path produces a warning while the worker checkpoint remains usable", async (t) => {
  const { context, root, path, draft, write, text } = await setup(t, "worker");
  delete context.status;
  delete context.targetContract;
  await fs.mkdir(path);
  const result = await write({ ...draft(), threatModel: model });
  assert.match(result.warnings[0], /threatmodel\.md could not be written/);
  assert.deepEqual((await readJson(root, "result.json")).threatModel, model);
  await fs.rmdir(path);
  assert.equal((await write(draft())).warnings, undefined);
  const saved = await text();
  assert.ok(saved.startsWith(model.content));
  assert.match(saved, /- Result status: running/);
  assert.doesNotMatch(saved, /- Snapshot:/);
});

test("a malformed saved model preserves canonical bytes and reports the rendering diagnostic", async (t) => {
  const { root, path, context } = await setup(t, "worker");
  const file = join(root, "result.json");
  const bytes = '{ "threatModel": {"summary": ""} }\n';
  await fs.writeFile(file, bytes);
  assert.match(
    await saveThreatModelDocument(context, model),
    /threatmodel\.md could not be written: threatModel\.summary: expected a non-empty string/,
  );
  assert.equal(await fs.readFile(file, "utf8"), bytes);
  await assert.rejects(fs.readFile(path), { code: "ENOENT" });
});

test(
  "a stalled projection permits new checkpoints and independent workers, then publishes the latest model",
  { timeout: 30_000 },
  async (t) => {
    const { context, root, path, write, draft, text } = await setup(
      t,
      "worker",
    );
    delete context.scope;
    const other = await setup(t, "worker");
    const ready = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    t.signal.addEventListener("abort", () => release.resolve());
    const committed = Promise.withResolvers<void>();
    const result = join(root, "result.json");
    let paused = false;
    const rename = fs.rename;
    t.mock.method(fs, "rename", async (...args: Parameters<typeof rename>) => {
      if (args[1] === path && !paused) {
        paused = true;
        ready.resolve();
        await release.promise;
      }
      await rename(...args);
      if (args[1] === result && paused) committed.resolve();
    });

    const first = write({ ...draft(), threatModel: model });
    await ready.promise;
    const latest = write({ ...draft(), threatModel: nextModel });
    try {
      await committed.promise;
      assert.deepEqual((await readJson(result)).threatModel, nextModel);
      const parallel = await other.write({
        ...other.draft(),
        threatModel: model,
      });
      assert.equal(parallel.warnings, undefined);
      assert.ok((await other.text()).startsWith(model.content));
    } finally {
      release.resolve();
      await Promise.allSettled([first, latest]);
    }
    assert.equal((await first).warnings, undefined);
    assert.equal((await latest).warnings, undefined);
    const saved = await text();
    assert.ok(saved.startsWith(nextModel.content));
    assert.doesNotMatch(saved, /- Scan scope:/);
    assert.ok(saved.includes("- Revision: 1234567890abcdef\n"));
    assert.ok(saved.includes("- Snapshot: " + prefix + "a".repeat(64) + "\n"));
    assert.equal(await saveThreatModelDocument(context, model), undefined);
    assert.equal(await text(), saved);
  },
);

test("draft schema preserves a legacy summary and rejects empty authored Markdown", async (t) => {
  const { draft } = await fixture(t, "worker");
  const legacy = { summary: "Saved model", format: "markdown", content: " \n" };
  const parse = (threatModel: object) =>
    draftApi.scanDraftInputSchema.parse({ ...draft(), threatModel })
      .threatModel;
  assert.deepEqual(parse(legacy), legacy);
  assert.deepEqual(parse(model), model);
  for (const content of ["\u0085", "\u001c", "\ufeff# Authored"]) {
    const authored = { ...model, content };
    assert.deepEqual(parse(authored), authored);
  }
  for (const content of ["", " \n\t", "\ufeff"])
    assert.throws(() => parse({ format: "markdown", content }));
});
