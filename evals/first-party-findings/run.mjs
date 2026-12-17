// Observe native completion events from both CLI paths without changing their prompts.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cp, mkdtemp, rename, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Writable } from "node:stream";
import { pathToFileURL } from "node:url";
import * as current from "../../sdk/typescript/dist/cli.js";

const { BASELINE_SDK, MODEL, EFFORT } = process.env;
assert(
  BASELINE_SDK,
  "Set BASELINE_SDK to the previous build's sdk/typescript directory",
);
const previous = await import(
  pathToFileURL(resolve(BASELINE_SDK, "dist/cli.js"))
);
assert.notEqual(previous.main, current.main, "Use a separate baseline build");
assert(MODEL && EFFORT, "Set MODEL and EFFORT for both commands");
const options = ["--model", MODEL, "--effort", EFFORT];

async function measure({ main, runCodexSkillCommand }, directory, argv) {
  let response = "";
  let input = 0;
  let cached = 0;
  let output = 0;
  const stdout = new Writable({
    write(chunk, _encoding, done) {
      response += chunk.toString();
      done();
    },
  });
  const code = await main([...argv, ...options], stdout, process.stderr, {
    environment: process.env,
    currentDirectory: () => directory,
    now: Date.now,
    setInterval,
    clearInterval,
    addSignalListener: (s, fn) => process.on(s, fn),
    removeSignalListener: (s, fn) => process.off(s, fn),
    writeSynchronously: (stream, str) => stream.write(str),
    checkForUpdate: async () => undefined,
    async runCodex(args, io, env, prompt) {
      const before = input;
      const code = await runCodexSkillCommand(
        args,
        {
          ...io,
          onExecEvent(event) {
            io.onExecEvent?.(event);
            if (event.type !== "turn.completed") return;
            input += event.usage.input_tokens;
            cached += event.usage.cached_input_tokens ?? 0;
            output += event.usage.output_tokens;
          },
        },
        undefined,
        env,
        prompt,
      );
      assert(input > before, "Missing model usage");
      return code;
    },
  });
  assert.equal(code, 0, response);
  assert(input > 0 && output > 0);
  return {
    response,
    tokens: {
      input,
      cached,
      output,
      total: input + output,
      uncachedPlusOutput: input - cached + output,
    },
  };
}

for (const [name, expected] of Object.entries({
  "read-doc": ["potentially_exploitable"],
  "safe-sort": ["ruled_out"],
  mixed: ["potentially_exploitable", "ruled_out"],
  unresolved: ["unknown"],
})) {
  const repo = await mkdtemp(join(tmpdir(), "finding-check-"));
  try {
    await cp(new URL("./fixtures/" + name + "/", import.meta.url), repo, {
      recursive: true,
    });
    // Materialize the intentionally vulnerable Flask app only in the disposable checkout.
    if (name === "mixed")
      await rename(join(repo, "preview.py.txt"), join(repo, "preview.py"));
    const git = (...args) =>
      execFileSync("git", args, { cwd: repo, encoding: "utf8" });
    git("init", "-q");
    git("add", ".");
    git(
      "-c",
      "user.name=Synthetic Fixture",
      "-c",
      "user.email=fixture@example.invalid",
      "commit",
      "-qm",
      "Add example",
    );
    const args = ["validate", "findings.json"];
    const baseline = await measure(previous, repo, args);
    assert.equal(git("status", "--porcelain"), "");
    const candidate = await measure(current, repo, [
      ...args,
      "--format",
      "json",
    ]);
    console.log(name, baseline.response, candidate.response);
    console.table({ baseline: baseline.tokens, candidate: candidate.tokens });
    const { vulnerabilities, usage } = JSON.parse(candidate.response);
    assert.deepEqual(
      vulnerabilities.map((v) => v.result.verdict),
      expected,
    );
    for (const item of vulnerabilities) {
      assert(item.coverage.length > 0);
      assert(
        item.result.verdict === "unknown"
          ? item.result.questions.length > 0
          : item.evidence.length > 0,
      );
    }
    assert.equal(
      usage.input_tokens + usage.output_tokens,
      candidate.tokens.total,
    );
    assert.equal(git("status", "--porcelain"), "");
    if (candidate.tokens.total >= 2 * baseline.tokens.total) {
      console.error(name, "reached 2x the baseline tokens");
      process.exitCode = 1;
    }
  } finally {
    await rm(repo, { recursive: true, force: true });
  }
}
