import { Database } from "bun:sqlite";
import { expect, test } from "bun:test";
import { build } from "esbuild";
import { fileURLToPath, pathToFileURL } from "node:url";
import { mkdir, writeFile } from "node:fs/promises";
import { join, relative } from "node:path";
import { listRepositoryFindings } from "../src/api.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { seedAliasFindings } from "./support/workbench-command.js";

test("a severity edit between workbench calls cannot displace a finding from the SDK result", async () => {
  await using dir = await scopedTemporaryDirectory("history-pages-");
  const repository = join(dir.path, "repository");
  const other = join(dir.path, "other");
  const state = join(dir.path, "state");
  await mkdir(repository);
  await mkdir(other);
  const read = seedAliasFindings(state, repository, other);
  using db = new Database(join(state, "workbench.sqlite3"));
  const ids = Array.from({ length: 40 }, (_, i) => `row-${100 + i}`);
  db.transaction(() => {
    for (const id of ids) {
      db.run(
        `INSERT INTO findings (id, fingerprint, rule_id, identity_anchor, created_at, updated_at)
        SELECT ?, ?, rule_id, ?, created_at, updated_at FROM findings WHERE id = 'canonical'`,
        [id, id, id],
      );
      db.run(
        `INSERT INTO finding_occurrences (id, finding_id, scan_id, title, summary, severity, confidence, remediation, details_json, created_at)
        SELECT ?, ?, scan_id, title, summary, severity, confidence, remediation, details_json, created_at
        FROM finding_occurrences WHERE id = 'canonical'`,
        [id, id],
      );
    }
  })();
  const target = { repository };
  const changed = ids.pop()!;
  const result = await listRepositoryFindings(async (...args) => {
    expect(args[0].slice(0, 2)).toEqual([
      "list-global-findings",
      "--all-pages",
    ]);
    expect(args).toHaveLength(1);
    const response = await read(...args);
    // Move the last finding ahead of the first page after the first read.
    db.run(
      "UPDATE finding_occurrences SET severity = 'critical' WHERE id = ?",
      [changed],
    );
    return response;
  }, target);
  expect(result?.map((row) => row["findingId"])).toEqual([
    "canonical",
    ...ids,
    changed,
  ]);
  // Streaming reads must apply the same repository filters as single pages.
  const refreshed = await listRepositoryFindings(read, {
    repository: relative(process.cwd(), repository),
  });
  expect(refreshed?.map((row) => row["findingId"])).toEqual([
    changed,
    "canonical",
    ...ids,
  ]);
});

test("external workbenches can page without a bundled plugin", async () => {
  await using dir = await scopedTemporaryDirectory("external-pages-");
  const runtime = join(dir.path, "runtime.cjs");
  await build({
    entryPoints: [fileURLToPath(new URL("../src/runtime.ts", import.meta.url))],
    outfile: runtime,
    bundle: true,
    platform: "node",
    format: "cjs",
    define: { "import.meta.url": JSON.stringify(pathToFileURL(runtime).href) },
  });
  const { runWorkbench } = (await import(
    pathToFileURL(runtime).href
  )) as typeof import("../src/runtime.js");
  const scripts = join(dir.path, "mcp");
  await mkdir(scripts);
  await writeFile(
    join(scripts, "helpers.mjs"),
    `import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const {args, streamFindingPages} = JSON.parse(readFileSync(0, "utf8"));
assert.equal(streamFindingPages, undefined);
assert.deepEqual(args.slice(0,5), ["list-global-findings", "--target-id", "target", "--status", "open"]);
const offset = args.includes("--offset") ? Number(args.at(-1)) : 0;
console.log(JSON.stringify({findings: [{id: offset}], nextOffset: offset ? null : 1}));
`,
  );
  const rows = await listRepositoryFindings(
    (args) =>
      runWorkbench(
        {
          pluginRoot: dir.path,
          environment: { PATH: process.env["PATH"] },
        },
        args,
      ),
    "target",
  );
  expect(rows).toEqual([{ id: 0 }, { id: 1 }]);
});

test("repository snapshots reject a repeated external page offset", async () => {
  const calls: (readonly string[])[] = [];
  const result = listRepositoryFindings(async (args) => {
    calls.push(args);
    return { findings: [], nextOffset: calls.length <= 2 ? 5 : null };
  }, "target");
  await expect(result).rejects.toThrow("invalid page offset");
  const filters = ["--target-id", "target", "--status", "open"];
  expect(calls).toEqual([
    ["list-global-findings", "--all-pages", ...filters],
    ["list-global-findings", ...filters, "--offset", "5"],
  ]);
});
