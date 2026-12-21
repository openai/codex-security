// Run only on a disposable local Docker daemon. Keep plans and probes outside
// the application context and use the real CLI entrypoint for every verdict.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdir, open, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import {
  docker,
  remove,
  withCleanup,
  withDocker,
} from "../../sdk/typescript/bin/optimize-container/scripts/compare.mjs";

const repo = resolve(import.meta.dirname, "../..");
const cli = join(repo, "sdk/typescript/bin/codex-security.mjs");
const [output, ...requests] = process.argv.slice(2);
const quick = ["translation", "orders", "shared"];
const cases = requests.length ? requests : quick;
assert(
  output &&
    cases.every((name) => [...quick, "scanner", "proposal"].includes(name)),
  "Usage: node evals/optimize-container/run.mjs NEW_DIRECTORY [translation orders shared scanner proposal]",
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
  const localTag = () => "optimizer-eval:" + randomUUID();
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
      const tag = localTag();
      await docker("tag", id, tag);
      tags.push(tag);
      return tag;
    },
    async build(target, context, { dockerfile, args = {} } = {}) {
      const tag = localTag();
      await docker(
        "build",
        "--network=none",
        "-q",
        "-t",
        tag,
        "--target",
        target,
        ...(dockerfile ? ["-f", dockerfile] : []),
        ...Object.entries(args).flatMap(([key, value]) => [
          "--build-arg",
          key + "=" + value,
        ]),
        context,
      );
      tags.push(tag);
      return docker("image", "inspect", "--format", "{{.Id}}", tag);
    },
    command(id, ...args) {
      return this.execute(id, args);
    },
    async execute(id, args, entrypoint) {
      const cid = await docker(
        "create",
        "--pull=never",
        "--network=none",
        ...(entrypoint ? ["--entrypoint", entrypoint] : []),
        id,
        ...args,
      );
      return withCleanup(
        async () => {
          const stdout = await docker("start", "-a", cid);
          assert.equal(
            await docker(
              "container",
              "inspect",
              "-f",
              "{{.State.ExitCode}} {{.State.OOMKilled}}",
              cid,
            ),
            "0 false",
          );
          return stdout;
        },
        () => remove("container", [cid]),
      );
    },
    async compare(label, plan) {
      console.log(name, label);
      await save(label + "-plan", plan);
      const path = join(dir, label + "-report.json");
      const file = await open(path, "wx");
      try {
        const child = spawn(
          process.execPath,
          [
            cli,
            "optimize-container",
            "--plan",
            join(dir, label + "-plan.json"),
          ],
          { cwd: dir, stdio: ["ignore", file.fd, "inherit"] },
        );
        const [code] = await once(child, "close");
        assert(code === 0 || code === 1, "CLI failed with status " + code);
        const report = JSON.parse(await readFile(path, "utf8"));
        assert.equal(code, report.selected ? 0 : 1);
        return report;
      } finally {
        await file.close();
      }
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
    console.error(name, error);
    process.exitCode = 1;
  }
  summary[name].elapsedMs = Date.now() - start;
  await writeFile(
    join(root, "summary.json"),
    JSON.stringify(summary, null, 2) + "\n",
  );
  console.log(name, summary[name].pass ? "passed" : "failed");
}
