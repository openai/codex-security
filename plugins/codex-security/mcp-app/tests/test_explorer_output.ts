import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";

const { buildExplorerCommand } = await importSource(
  "src/helpers/build-explorer.ts",
);
const plugin = join(import.meta.dirname, "../..");

for (const existing of [true, false]) {
  test(`preserves a racing writer's ${existing ? "replacement" : "new"} explorer`, (t) => {
    const dir = fs.mkdtempSync(join(fs.realpathSync(tmpdir()), "explorer-"));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const model = join(dir, "model.json");
    const assessment = join(dir, "assessment.md");
    const output = join(dir, "output.html");
    const replacement = join(dir, "replacement.html");
    fs.writeFileSync(
      model,
      JSON.stringify({
        canvas: { width: 100, height: 100 },
        nodes: [{ id: "a", title: "A", x: 0, y: 0, w: 10, h: 10 }],
        edges: [],
        scenarios: [],
        evidence: [],
      }),
    );
    fs.writeFileSync(assessment, "Overview");
    fs.writeFileSync(replacement, "Keep this");
    if (existing) fs.writeFileSync(output, "Old");
    const open = fs.openSync;
    t.mock.method(fs, "openSync", (...args: Parameters<typeof open>) => {
      if (String(args[0]) === output && fs.existsSync(replacement))
        fs.renameSync(replacement, output);
      return open(...args);
    });
    syncBuiltinESMExports();
    t.after(() => {
      t.mock.restoreAll();
      syncBuiltinESMExports();
    });
    assert.equal(
      buildExplorerCommand(
        [model, "--assessment", assessment, "--output", output],
        plugin,
      ),
      2,
    );
    assert.equal(fs.existsSync(replacement), false);
    assert.equal(fs.readFileSync(output, "utf8"), "Keep this");
  });
}
