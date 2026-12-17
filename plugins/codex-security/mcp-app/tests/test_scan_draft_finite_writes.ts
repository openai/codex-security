import assert from "node:assert/strict";
import { readFile, readdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { finding } from "./scan-draft-fixture.ts";
import {
  draftApi,
  fixture,
  interruptDraftWrite,
} from "./scan-draft-recovery-fixture.ts";
import { readJson } from "./support/json.ts";

const overflow = JSON.parse("1e400");
function measuredFinding(repositoryPath: string) {
  return {
    ...finding("overflow", repositoryPath),
    extensions: { audit: { measurement: overflow } },
  };
}

async function checkpoints(root: string) {
  const names = await readdir(join(root, "checkpoints"));
  assert.ok(names.length > 0);
  return Promise.all(names.map((name) => readJson(root, "checkpoints", name)));
}

for (const layout of ["standard", "deep"] as const) {
  test(`${layout} progress rejects overflow even outside scope before saving the authored checkpoint`, async (t) => {
    const f = await fixture(t, layout);
    Object.assign(f.context.targetContract!.scope as object, {
      requiredExcludePaths: ["outside"],
    });
    await assert.rejects(
      f.writeFindings([measuredFinding("outside/source.py")]),
      /non-finite/,
    );
    assert.deepEqual(await readdir(f.root), []);
  });
}

for (const layout of ["standard", "diff"] as const) {
  test(`${layout} rejects a terminal finding with nested overflow before publishing it`, async (t) => {
    const f = await fixture(t, layout);
    await assert.rejects(
      f.writeFindings([measuredFinding("api/source.py")], { complete: true }),
      /non-finite/,
    );
    assert.deepEqual(await readdir(f.root), []);
  });
}

for (const layout of ["worker", "deep"] as const) {
  test(`${layout} terminal drafts reject overflow precisely when the finding survives scoping`, async (t) => {
    const f = await fixture(t, layout);
    f.context.scope = "api";
    Object.assign(f.context.targetContract!.scope as object, {
      requiredIncludePaths: ["api"],
    });
    const outside = measuredFinding("outside/source.py");
    const mixed = structuredClone(outside);
    mixed.locations.push({ path: "api/source.py", startLine: 3, endLine: 4 });
    await assert.rejects(
      f.writeFindings([mixed], { complete: true }),
      /non-finite/,
    );
    assert.deepEqual(await readdir(f.root), []);
    const kept = finding("kept", "api/source.py");
    await f.write({
      ...f.draft({ completeness: overflow }, true),
      findings: [kept, outside],
    });
    assert.deepEqual((await readJson(f.findingsPath)).findings, [kept]);
    assert.equal("completeness" in (await f.read()), false);
    for (const checkpoint of await checkpoints(f.root)) {
      assert.deepEqual(checkpoint.findings, [kept]);
      assert.equal("completeness" in checkpoint.reviewState, false);
    }
  });
  test(`${layout} rejects retained metadata overflow outside the findings array`, async (t) => {
    const f = await fixture(t, layout);
    await assert.rejects(
      f.write({
        ...f.draft({}, true),
        threatModel: { summary: "Model", audit: { measurement: overflow } },
      }),
      /non-finite/,
    );
    await assert.rejects(
      f.writeReviewState(
        { deferred: [{ reason: "Inspect", audit: { measurement: overflow } }] },
        true,
      ),
      /non-finite/,
    );
    assert.deepEqual(await readdir(f.root), []);
  });
}

test("Deep retains historical threat-model reader behavior", async (t) => {
  const f = await fixture(t, "deep");
  const manifest =
    '{"scan":{"threatModel":{"summary":"Earlier model","audit":{"measurement":1e400}}}}\n';
  await writeFile(join(f.root, "scan-manifest.json"), manifest, "utf8");
  const input = f.draft({}, true);
  let calls = 0;
  await draftApi.recordCodexSecurityScanDraftViaWorkbench(
    f.context,
    input,
    async (args: string[]) => {
      calls++;
      const draft = await readJson(args[args.indexOf("--draft-path") + 1]);
      const checkpoint = await readJson(
        args[args.indexOf("--checkpoint-path") + 1],
      );
      assert.equal(draft.manifest.scan.threatModel.audit.measurement, null);
      assert.equal(checkpoint.threatModel.audit.measurement, null);
      return {};
    },
  );
  assert.equal(calls, 1);
  assert.equal(
    await readFile(join(f.root, "scan-manifest.json"), "utf8"),
    manifest,
  );
  assert.deepEqual(await readdir(join(f.root, "drafts")), []);
  assert.equal(Object.hasOwn(input, "threatModel"), false);
});

test("worker recovers finite nested values after an interrupted result write", async (t) => {
  const f = await fixture(t, "worker");
  let nested: unknown = 1.25e-300;
  for (let depth = 0; depth < 300; depth++) nested = [nested];
  const kept = {
    ...finding("finite", "api/source.py"),
    extensions: {
      values: [
        null,
        true,
        false,
        0,
        Number.MIN_SAFE_INTEGER,
        "Infinity",
        "λ 🧪",
      ],
      nested,
    },
  };
  const input = f.findingsDraft([kept]);
  await interruptDraftWrite(join(f.root, "result.json"), () => f.write(input));
  assert.deepEqual((await checkpoints(f.root))[0].findings, [kept]);
  await f.write(f.draft());
  assert.deepEqual((await readJson(f.root, "result.json")).findings, [kept]);
});
