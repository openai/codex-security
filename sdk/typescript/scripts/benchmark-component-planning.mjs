// Run with bun scripts/benchmark-component-planning.mjs from sdk/typescript.
// Compare complete prompts on the same batches without running a model.
import assert from "node:assert/strict";
import { posix } from "node:path";
import { Tiktoken } from "js-tiktoken/lite";
import o200kBase from "js-tiktoken/ranks/o200k_base";
import { componentPlanningBatches } from "../src/component-plan.ts";

const tokenizer = new Tiktoken(o200kBase);
const legend =
  "Each directory is [name, recursive file count, manifest filenames, child directories]. Join names with / and return repository-relative paths.\n";

function encode({ directories, manifests, ...rest }) {
  const nodes = new Map(
    directories.map(({ path, fileCount }) => [
      path,
      [posix.basename(path), fileCount, [], []],
    ]),
  );
  for (const [path, node] of nodes) {
    if (path !== ".") nodes.get(posix.dirname(path))[3].push(node);
  }
  for (const path of manifests) {
    nodes.get(posix.dirname(path))[2].push(posix.basename(path));
  }
  return { ...rest, tree: nodes.get(".") };
}

function decode({ tree, ...rest }) {
  const directories = new Map();
  const manifests = [];
  function visit(parent, [name, count, names, children]) {
    const path = posix.join(parent, name);
    directories.set(path, count);
    for (const file of names) manifests.push(posix.join(path, file));
    for (const child of children) visit(path, child);
  }
  visit(".", tree);
  return { ...rest, directories, manifests };
}

function measure(workload, files) {
  const rows = {
    workload,
    files: files.length,
    batches: 0,
    originalTokens: 0,
    treeTokens: 0,
  };
  let offset = 0;
  for (const batch of componentPlanningBatches(files)) {
    const { prompt } = batch;
    const start = prompt.lastIndexOf("\n") + 1;
    const inventory = JSON.parse(prompt.slice(start));
    const encoded = JSON.stringify(encode(inventory));
    const decoded = decode(JSON.parse(encoded));
    assert.deepEqual(decoded.directories, batch.directories);
    assert.deepEqual(decoded.manifests.sort(), inventory.manifests.sort());
    assert.deepEqual(decoded.rootFiles, inventory.rootFiles);
    assert.deepEqual(decoded.scopes, inventory.scopes);
    assert.deepEqual(
      batch.files,
      files.slice(offset, offset + batch.files.length),
    );
    offset += batch.files.length;
    rows.batches++;
    const candidate = prompt.slice(0, start) + legend + encoded;
    assert.ok(candidate.length <= 1_048_576);
    rows.originalTokens += tokenizer.encode(prompt).length;
    rows.treeTokens += tokenizer.encode(candidate).length;
  }
  assert.equal(offset, files.length);
  return rows;
}

const ids = Array.from({ length: 8000 }, (_, i) => String(i).padStart(5, "0"));
const packages = ids.map((id) => `workspace/shared/services/service-${id}`);
console.table([
  measure(
    "flat",
    ids.map((id) => `module-${id}.ts`),
  ),
  measure("packages", [
    "package.json",
    ...packages.flatMap((base) => [
      `${base}/package.json`,
      `${base}/src/index.ts`,
      `${base}/src/lib/雪 "quoted".ts`,
      `${base}/tests/lib.test.ts`,
    ]),
  ]),
  measure(
    "many manifests",
    ids.map((id) => `projects/雪 "quoted"/project-${id}.csproj`),
  ),
]);
