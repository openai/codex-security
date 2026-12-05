import assert from "node:assert/strict";
import cp from "node:child_process";
import { once } from "node:events";
import fs from "node:fs";
import path from "node:path";
import { createInterface } from "node:readline";
import test from "node:test";
import { runPromptfoo, stageSkillRuntime } from "./run-promptfoo.mts";

test("the skill runtime includes the current instructions, policy launcher and fixtures without labels", (t) => {
  const root = stageSkillRuntime();
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const skill = "plugins/codex-security/skills/triage-finding/SKILL.md";
  assert.equal(
    fs.readFileSync(path.join(root, skill), "utf8"),
    fs.readFileSync(
      path.resolve(import.meta.dirname, "../../..", skill),
      "utf8",
    ),
  );
  const suite = path.join(root, "evals/triage-finding");
  assert.deepEqual(fs.readdirSync(suite), ["fixtures"]);
  assert.ok(fs.existsSync(path.join(suite, "fixtures/repo/src/server.js")));
  const policy = cp.execFileSync(
    process.execPath,
    ["plugins/codex-security/scripts/skill_runtime.mjs", "policy-resolve"],
    { cwd: root, encoding: "utf8" },
  );
  assert.match(policy, /--helper resolve-security-md/);
});

test("initialization stays local to the Promptfoo process", async (t) => {
  const spawn = cp.spawn;
  const calls: string[][] = [];
  t.mock.method(
    cp,
    "spawn",
    (command: string, args: string[], options: cp.SpawnOptions) => {
      // NODE_OPTIONS would also preload the adapter in grandchildren.
      assert.equal(options.env!.NODE_OPTIONS, "--no-warnings");
      assert.equal(
        options.env!.TRIAGE_CALIBRATION_ROOT,
        process.env.TRIAGE_CALIBRATION_ROOT ??
          path.resolve(import.meta.dirname, "../artifacts/calibration-repos"),
      );

      calls.push(args);
      return spawn(command, ["--eval", ""], options);
    },
  );
  assert.equal(
    await runPromptfoo(["view", "--no"], { NODE_OPTIONS: "--no-warnings" }),
    0,
  );
  const [build, view] = calls;
  assert.ok(!build!.includes("--import"));
  assert.ok(
    view!.includes(new URL("./initialize-provider.mts", import.meta.url).href),
  );
  assert.deepEqual(view!.slice(-2), ["view", "--no"]);
});

// The child advertises readiness, then needs time to save before it exits.
// On Windows IPC simulates console Ctrl+C reaching both parent and child.
const worker = `
let received = 0;
process.on(process.env.SIGNAL, () => {
  if (++received > 1) process.exit(99);
  setTimeout(() => {
    if (require("node:fs").existsSync(process.env.TRIAGE_RUNTIME_ROOT)) console.log("saved");
    process.exit(0);
  }, 150);
});
process.on("message", () => process.emit("SIGINT"));
console.log(JSON.stringify(process.env.TRIAGE_RUNTIME_ROOT));
setTimeout(() => process.exit(98), 10000);
`;
const driver = `
import cp from "node:child_process";
import os from "node:os";
import { runPromptfoo } from ${JSON.stringify(new URL("./run-promptfoo.mts", import.meta.url))};
const consoleEvent = process.env.DELIVERY === "windows";
if (consoleEvent) {
  process.env.TEMP = os.tmpdir();
  Object.defineProperty(process, "platform", { value: "win32" });
}
const spawn = cp.spawn;
cp.spawn = (command, args, options) => {
  const child = spawn(command, ["--eval", ${JSON.stringify(worker)}], {
    ...options, stdio: ["inherit", "inherit", "inherit", "ipc"],
  });
  if (consoleEvent) {
    const kill = child.kill.bind(child);
    child.kill = () => kill("SIGKILL");
    process.once("message", () => {
      child.send("interrupt");
      process.emit("SIGINT");
    });
  }
  return child;
};
process.exitCode = await runPromptfoo([], {}, ${JSON.stringify(path.join(import.meta.dirname, "../fixtures"))});
process.disconnect();
`;

for (const [signal, delivery, exit] of [
  ["SIGINT", "windows", 130],
  ["SIGINT", "group", 130],
  ["SIGTERM", "pid", 143],
] as const) {
  test(
    `${signal} via ${delivery} saves once before runtime removal`,
    {
      skip: delivery !== "windows" && process.platform === "win32",
      timeout: 15000,
    },
    async (t) => {
      const child = cp.spawn(
        process.execPath,
        ["--experimental-strip-types", "--input-type=module", "--eval", driver],
        {
          env: { ...process.env, SIGNAL: signal, DELIVERY: delivery },
          detached: delivery === "group",
          stdio: ["ignore", "pipe", "inherit", "ipc"],
        },
      );
      t.after(() => {
        if (child.exitCode === null) child.kill("SIGKILL");
      });
      const closed = once(child, "close");
      const lines = createInterface({ input: child.stdout! })[
        Symbol.asyncIterator
      ]();
      const ready = (await lines.next()).value;
      assert.ok(ready, "runner exited before the worker was ready");
      const root = JSON.parse(ready);
      t.after(() => fs.rmSync(root, { recursive: true, force: true }));
      assert.ok(fs.existsSync(root));
      if (delivery === "windows") child.send("interrupt");
      else if (delivery === "group") process.kill(-child.pid!, signal);
      else child.kill(signal);
      assert.equal((await lines.next()).value, "saved");
      assert.deepEqual(await closed, [exit, null]);
      assert.equal(fs.existsSync(root), false);
    },
  );
}
