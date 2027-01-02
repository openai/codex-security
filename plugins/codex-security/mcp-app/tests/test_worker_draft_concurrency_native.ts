import assert from "node:assert/strict";
import { existsSync, promises as fs } from "node:fs";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { readJson } from "./support/json.ts";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { importSource } from "./import-module.ts";
import { finding, scanId, workerDraft } from "./scan-draft-fixture.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

const { createCodexSecurityArtifactWriterServer } = await importSource(
  "artifact-writer-main.ts",
);

async function worker(
  t: TestContext,
  root: string,
  label = "discovery-0001",
  attempt?: string,
) {
  const output = path.join(
    root,
    "artifacts/deep_discovery/workers",
    label,
    "output",
  );
  await fs.mkdir(output, { recursive: true });
  const server = await createCodexSecurityArtifactWriterServer({
    CODEX_SECURITY_ARTIFACT_ROOT: output,
    CODEX_SECURITY_DRAFT_ATTEMPT: attempt,
    CODEX_SECURITY_PLUGIN_ROOT: root,
    CODEX_SECURITY_REPO_ROOT: root,
    CODEX_SECURITY_SCAN_ID: scanId,
  });
  const client = new Client({ name: "worker-draft-fixture", version: "1.0.0" });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  t.after(async () => {
    await client.close();
    await server.close();
  });
  return {
    output,
    draft: (id: string, extra = {}) =>
      client.callTool({
        name: "record_codex_security_scan_draft",
        arguments: workerDraft([finding(id, `src/${id}.ts`)], {
          threatModel: { format: "markdown", content: `# ${id}\n` },
          ...extra,
        }),
      }),
    async findings() {
      const result = await readJson(output, "result.json");
      return result.findings
        .map((row: { identity: { anchor: string } }) => row.identity.anchor)
        .sort();
    },
  };
}

async function scan(t: TestContext) {
  const root = await temporaryDirectory("worker-draft-", true);
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  return root;
}

function pauseRename(t: TestContext, destination: string) {
  const blocked = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  const rename = fs.rename;
  let paused = false;
  t.mock.method(fs, "rename", async (...args: Parameters<typeof rename>) => {
    if (!paused && String(args[1]).startsWith(destination)) {
      paused = true;
      blocked.resolve();
      await release.promise;
    }
    return rename(...args);
  });
  return { blocked, release };
}

for (const destination of ["checkpoints" + path.sep, "threatmodel.md"]) {
  test(
    `a blocked ${destination} write queues newer drafts while another worker publishes`,
    { timeout: 10_000 },
    async (t) => {
      const root = await scan(t);
      const first = await worker(t, root);
      const other = await worker(t, root, "discovery-0002");
      const { blocked, release } = pauseRename(
        t,
        path.join(first.output, destination),
      );
      const pending = first.draft("first");
      try {
        await blocked.promise;
        const next = first.draft("second");
        const reply = await other.draft("other");
        assert.equal(reply.isError, undefined);
        assert.deepEqual(await other.findings(), ["other"]);
        assert.match(
          await fs.readFile(path.join(other.output, "threatmodel.md"), "utf8"),
          /^# other\n/,
        );
        release.resolve();
        assert.equal((await pending).isError, undefined);
        assert.equal((await next).isError, undefined);
        assert.deepEqual(await first.findings(), ["first", "second"]);
        assert.match(
          await fs.readFile(path.join(first.output, "threatmodel.md"), "utf8"),
          /^# second\n/,
        );
      } finally {
        release.resolve();
        await pending;
      }
    },
  );
}

test("a failed worker write releases the next registered draft", async (t) => {
  const w = await worker(t, await scan(t));
  const rename = fs.rename;
  let failed = false;
  t.mock.method(fs, "rename", async (...args: Parameters<typeof rename>) => {
    if (
      !failed &&
      String(args[1]).startsWith(path.join(w.output, "checkpoints") + path.sep)
    ) {
      failed = true;
      throw new Error("Injected checkpoint write failure");
    }
    return rename(...args);
  });
  const ids = ["first", "second"];
  const replies = await Promise.all(ids.map((id) => w.draft(id)));
  const failures = replies.filter((reply) => reply.isError);
  assert.equal(failures.length, 1);
  assert.equal(failures[0].structuredContent, undefined);
  const resolvedDeferred = [{ id: "unknown", reason: "Resolved" }];
  for (const fields of [
    { scanId: "11111111-1111-4111-8111-111111111111" },
    {
      complete: true,
      reviewState: { ...workerDraft([]).reviewState, resolvedDeferred },
    },
  ]) {
    const reply = await w.draft("invalid", fields);
    assert.equal(reply.isError, true);
    assert.deepEqual(reply.structuredContent, { code: "invalid_worker_draft" });
  }
  const accepted = replies.findIndex((reply) => !reply.isError);
  assert.deepEqual(await w.findings(), [ids[accepted]]);
});

for (const file of ["result.json", "threatmodel.md"]) {
  test(`ending an attempt drains ${file} and rejects queued and late drafts`, async (t) => {
    const { finishWorkerDrafts } = await importSource(
      "src/deep-scan/artifacts.ts",
    );
    const root = await scan(t);
    const token = path.join(root, "limits.toml");
    const rm = fs.rm;
    t.mock.method(fs, "rm", async (...args: Parameters<typeof rm>) => {
      if (args[0] === token + ".sqlite")
        throw Object.assign(new Error("SQLite waiter still connected"), {
          code: file === "result.json" ? "EBUSY" : "EPERM",
        });
      return rm(...args);
    });
    await fs.writeFile(token, "");
    const first = await worker(t, root, "discovery-0001", token);
    const destination = path.join(first.output, file);
    const { blocked, release } = pauseRename(t, destination);
    const draft = first.draft("first");
    try {
      await blocked.promise;
      const queued = first.draft("queued");
      const published = finishWorkerDrafts(token).then(() =>
        existsSync(destination),
      );
      // The attempt marker is revoked even while the active write is blocked.
      await t.waitFor(() => assert.equal(existsSync(token), false));
      release.resolve();
      assert.equal(await published, true);
      assert.equal((await queued).isError, true);
      const retry = path.join(root, "retry.toml");
      await fs.writeFile(retry, "");
      const next = await worker(t, root, "discovery-0001", retry);
      assert.equal((await next.draft("second")).isError, undefined);
      assert.equal((await first.draft("late")).isError, true);
      await finishWorkerDrafts(retry);
      assert.deepEqual(await next.findings(), ["first", "second"]);
      assert.equal(existsSync(token + ".sqlite"), true);
      assert.equal(existsSync(retry + ".sqlite"), false);
    } finally {
      release.resolve();
      await draft;
    }
  });
}
