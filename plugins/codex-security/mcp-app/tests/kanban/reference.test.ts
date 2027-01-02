import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { gunzipSync } from "node:zlib";
import { Artifacts } from "../../src/kanban/artifacts.ts";
import { Store } from "../../src/kanban/store.ts";
import { importBoard } from "../../src/kanban/transfer.ts";
import { KanbanError } from "../../src/kanban/types.ts";

type Step = {
  label: string;
  now_us?: number;
  op: string;
  raw: string;
} & ({ reply: unknown } | { error: unknown });

test("continue a reference export and match its recorded replies", async (t) => {
  const fixtures = new URL("./fixtures/", import.meta.url);
  const bytes = await readFile(new URL("bounds.kanban.gz", fixtures));
  const steps: Step[] = JSON.parse(
    await readFile(new URL("bounds-rpc.json", fixtures), "utf8"),
  );
  assert.ok(Number.isSafeInteger(steps[0]?.now_us));

  const dir = await mkdtemp(join(tmpdir(), "kanban-reference-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const archive = join(dir, "bounds.kanban");
  const data = join(dir, "data");
  await writeFile(archive, gunzipSync(bytes));
  await mkdir(data);
  await importBoard(data, archive);

  const files = new Artifacts(join(data, "files"));
  const store = new Store(data, (digest) => files.published(digest));
  try {
    for (const step of steps) {
      const at = step.now_us;
      if (at !== undefined) store.now = () => at;
      const call = () => store.dispatch(step.op, Buffer.from(step.raw));
      if ("reply" in step) {
        assert.deepEqual(call(), step.reply, step.label);
      } else {
        assert.throws(
          call,
          (error: unknown) => {
            if (!(error instanceof KanbanError)) throw error;
            const wireError = JSON.parse(JSON.stringify(error));
            assert.deepEqual(wireError, step.error, step.label);
            return true;
          },
          step.label,
        );
      }
    }
  } finally {
    store.close();
  }
});
