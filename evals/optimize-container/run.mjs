// Run only on a disposable local Docker daemon. Keep plans and probes outside
// the application context and use the real CLI entrypoint for every verdict.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import {
  docker,
  remove,
  runOnce,
  withCleanup,
  withDocker,
} from "../../sdk/typescript/bin/optimize-container/scripts/compare.mjs";
import { buildImage } from "../../sdk/typescript/bin/optimize-container/demo/run.mjs";
import { formatSecurityPolicyText as display } from "../../sdk/typescript/dist/security-policy.js";
import { runPlan } from "./run-plan.mjs";

const repo = resolve(import.meta.dirname, "../..");
const [output, ...requests] = process.argv.slice(2);
const quick = ["translation", "orders", "shared", "releases"];
const cases = requests.length ? requests : quick;
assert(
  output &&
    cases.every((name) => [...quick, "scanner", "proposal"].includes(name)),
  "Usage: node evals/optimize-container/run.mjs NEW_DIRECTORY [translation orders shared releases scanner proposal]",
);
if (cases.includes("proposal"))
  assert(
    process.env.LAYOUT_FILE,
    "Set LAYOUT_FILE to the proposed JSON layout",
  );
const root = resolve(output);
const scanner = process.env.SCANNER_IMAGE;
if (cases.includes("scanner"))
  assert(
    /^sha256:[0-9a-f]{64}$/.test(scanner ?? ""),
    "Set SCANNER_IMAGE to a full local scanner image ID",
  );
await mkdir(root, { mode: 0o700 });
const summary = {};
for (const name of cases) {
  const { run } = await import("./fixtures/" + name + "/index.mjs");
  const dir = join(root, name);
  await mkdir(dir);
  const tags = [];
  const save = (key, object) =>
    writeFile(join(dir, key + ".json"), JSON.stringify(object, null, 2) + "\n");
  const ctx = {
    dir,
    repo,
    scanner,
    save,
    async tag(id) {
      // Removing the last tag can delete the caller's original image.
      const tagsBefore = JSON.parse(
        await docker("image", "inspect", "--format", "{{json .RepoTags}}", id),
      );
      assert(
        tagsBefore?.length,
        "The input scanner must already have a local tag",
      );
      const tag = "optimizer-eval:" + randomUUID();
      await docker("tag", id, tag);
      tags.push(tag);
      return tag;
    },
    build: (target, context, options) =>
      buildImage(tags, target, context, options),
    command(id, ...args) {
      return this.execute(id, args);
    },
    execute(id, args, entrypoint) {
      return runOnce(
        ["--network=none", ...(entrypoint ? ["--entrypoint", entrypoint] : [])],
        [id, ...args],
      );
    },
    compare(label, plan) {
      console.log(name, label);
      return runPlan(dir, label, plan);
    },
  };
  const start = Date.now();
  try {
    const result = await withDocker(undefined, () =>
      withCleanup(
        () => run(ctx),
        () => remove("image", tags),
      ),
    );
    summary[name] = { pass: true, result };
  } catch (error) {
    summary[name] = { pass: false, error: error.message };
    console.error(name, display(error.stack ?? error.message, true));
    process.exitCode = 1;
  }
  summary[name].elapsedMs = Date.now() - start;
  await writeFile(
    join(root, "summary.json"),
    JSON.stringify(summary, null, 2) + "\n",
  );
  console.log(name, summary[name].pass ? "passed" : "failed");
}
