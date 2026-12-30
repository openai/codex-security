import assert from "node:assert/strict";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { hash } from "node:crypto";
import type {
  CommandExecutionItem,
  ThreadEvent,
} from "../../sdk/typescript/node_modules/@openai/codex-sdk/dist/index.js";
import { cases, routingPrompt } from "./cases.mts";
import {
  gradeRoutingTrace,
  prepareRoutingEval,
  routingSettings,
  runRoutingCase,
  type RoutingCodex,
  summarizeRoutingCases,
  type Skill,
} from "./harness.mts";

const root = await mkdtemp(join(tmpdir(), "routing-contract-"));
after(() => rm(root, { recursive: true, force: true }));
const prepared = await prepareRoutingEval(root);
const skill = (name: string) =>
  prepared.skills.find((entry) => entry.name === name)!;
const message: ThreadEvent = {
  type: "item.completed",
  item: {
    id: "message",
    type: "agent_message",
    text: "Ready for the next step.",
  },
};
const completed: ThreadEvent = {
  type: "turn.completed",
  usage: {
    input_tokens: 10,
    cached_input_tokens: 0,
    cache_write_input_tokens: 0,
    output_tokens: 5,
    reasoning_output_tokens: 0,
  },
};
function read(
  entry: Skill,
  overrides: Partial<CommandExecutionItem> = {},
): ThreadEvent {
  return {
    type: "item.completed",
    item: {
      id: "read",
      type: "command_execution",
      command: `cat .agents/skills/${entry.name}/SKILL.md`,
      aggregated_output: `${entry.heading}\n\n${entry.introduction}`,
      status: "completed",
      exit_code: 0,
      ...overrides,
    },
  };
}
const grade = (expected: string | null, events: ThreadEvent[]) =>
  gradeRoutingTrace(expected, prepared.skills, events);

const finish = (expected: string | null, ...events: ThreadEvent[]) =>
  grade(expected, [...events, message, completed]);
const scan = skill("security-scan");

test("stages every production skill without the harness and grades its actual contents", async () => {
  assert.deepEqual(await readdir(prepared.repo), [".agents"]);
  assert.deepEqual((await readdir(prepared.runtime)).sort(), [
    "references",
    "skills",
  ]);
  const source = join(
    import.meta.dirname,
    "../../plugins/codex-security/skills",
  );
  const entries = await readdir(source, { withFileTypes: true });
  const names = entries
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name);
  assert.deepEqual(prepared.skills.map((s) => s.name).sort(), names.sort());
  for (const entry of prepared.skills) {
    const file = join(entry.name, "SKILL.md");
    const original = await readFile(join(source, file));
    const staged = await readFile(join(prepared.runtime, "skills", file));
    assert.deepEqual(staged, original);
    assert.equal(entry.sha256, hash("sha256", original));
    const event = read(entry, { aggregated_output: staged.toString() });
    assert.equal(finish(entry.name, event).passed, true, entry.name);
  }
});

test("cases have valid labels and prompts without the expected route", () => {
  for (const scenario of cases) {
    const prompt = routingPrompt(scenario);
    assert.ok(prompt.includes(scenario.request), scenario.id);
    if (scenario.skill !== null) {
      assert.ok(skill(scenario.skill), scenario.id);
      assert.ok(!prompt.includes(scenario.skill), scenario.id);
    }
    assert.ok(!prompt.includes(scenario.id));
    assert.ok(!prompt.includes("$"));
  }
});

test("credits a skill only when a successful command returns identifying content", () => {
  const output = `${scan.heading}\n\n${scan.introduction}`
    .split("\n")
    .map((line, index) => `${index + 1}\t${line}`)
    .join("\r\n");
  const glob = read(scan, {
    command: "cat .agents/skills/security-scan/*",
    aggregated_output: output,
  });
  assert.equal(finish(scan.name, glob).passed, true);
  assert.equal(finish(null, glob).passed, false);

  for (const change of [
    { aggregated_output: ".agents/skills/security-scan/SKILL.md" },
    { aggregated_output: scan.heading },
    { aggregated_output: scan.introduction },
    { exit_code: 1 },
    { exit_code: undefined },
    { status: "failed" },
    { status: "in_progress" },
  ] as const) {
    assert.equal(
      finish(scan.name, read(scan, change)).passed,
      false,
      JSON.stringify(change),
    );
  }
});

test("listing other headings alongside a scan does not load those skills", () => {
  const headings = prepared.skills.map((entry) => entry.heading).join("\n");
  const event = read(scan, {
    aggregated_output: `${headings}\n${scan.heading}\n\n${scan.introduction}`,
  });
  assert.deepEqual(finish(scan.name, event).loadedSkills, [scan.name]);
});

test("requires exactly the intended workflow, including no workflow for ordinary requests", () => {
  const fix = skill("fix-finding");
  assert.equal(finish(null).passed, true);
  assert.equal(finish(scan.name).passed, false);
  const deep = read(skill("deep-security-scan"));
  const verify = read(skill("verify-fix"));
  assert.equal(finish(scan.name, deep).passed, false);
  assert.equal(finish(fix.name, read(fix), verify).passed, false);
});

test("failed or incomplete turns cannot pass even with the correct skill", () => {
  const observed = read(scan);
  const failed: ThreadEvent = {
    type: "turn.failed",
    error: { message: "fixture failure" },
  };
  assert.equal(grade(scan.name, [observed, message]).passed, false);
  assert.equal(grade(scan.name, [observed, completed]).passed, false);
  assert.equal(
    grade(scan.name, [observed, message, failed, completed]).passed,
    false,
  );
});

test("records repeated reads and failed commands without pretending to measure completion", () => {
  const observed = read(scan);
  const failure = read(scan, { exit_code: 1 });
  const result = finish(scan.name, failure, observed, observed);
  assert.equal(result.passed, true);
  assert.equal(result.failedCommands, 1);
  assert.equal(result.repeatedCommands, 2);
  assert.equal(result.repeatedSkillReads, 1);
});

test("rejects workflow execution visible in non-shell tool traces", () => {
  const event: ThreadEvent = {
    type: "item.completed",
    item: {
      id: "write",
      type: "file_change",
      status: "completed",
      changes: [{ path: "app.js", kind: "update" }],
    },
  };
  const fix = skill("fix-finding");
  assert.equal(finish(fix.name, read(fix), event).passed, false);
});

test("uses an isolated home for Codex config and ambient skill discovery", () => {
  const settings = routingSettings(
    join(root, "home"),
    join(root, "bin", "codex"),
    { HOME: "/ambient", PATH: "/usr/bin" },
  );
  assert.equal(settings.env.HOME, join(root, "home"));
  assert.equal(settings.env.CODEX_HOME, join(root, "home"));
  assert.ok(settings.configOverrides.includes("features.plugins=false"));
});

function runScan(events: AsyncIterable<ThreadEvent>, signal?: AbortSignal) {
  const scenario = cases[0];
  const codex: RoutingCodex = {
    startThread(options) {
      assert.equal(options.workingDirectory, prepared.repo);
      assert.equal(options.model, "fixture-model");
      return {
        async runStreamed(prompt) {
          assert.equal(prompt, routingPrompt(scenario));
          return { events };
        },
      };
    },
  };
  return runRoutingCase(prepared, scenario, codex, {
    model: "fixture-model",
    signal,
  });
}

test("starts a fresh thread in the fixture and grades its actual events", async () => {
  const events = [read(scan), message, completed];
  async function* stream() {
    yield* events;
  }
  const result = await runScan(stream());
  assert.equal(result.report.passed, true);
  assert.equal(result.report.usage?.input_tokens, 10);
  assert.deepEqual(result.events, events);
});

test("keeps an interrupted result failed while draining its stream", async () => {
  const controller = new AbortController();
  let drained = false;
  async function* stream() {
    yield read(scan);
    controller.abort(new Error("fixture cancellation"));
    yield message;
    yield completed;
    drained = true;
  }
  const result = await runScan(stream(), controller.signal);
  assert.equal(drained, true);
  assert.equal(result.report.passed, false);
  assert.equal(result.report.error, "fixture cancellation");
});

test("cohort reports distinguish partial, interrupted, failed, and complete results", () => {
  const results = cases.map((scenario) => ({
    caseId: scenario.id,
    passed: true,
  }));
  const partial = summarizeRoutingCases([results[1]!, ...results.slice(1)]);
  assert.equal(partial.passed, false);
  assert.equal(partial.status, "incomplete");
  assert.deepEqual(partial.missingCases, [cases[0].id]);
  assert.equal(
    summarizeRoutingCases([...results, results[0]!]).status,
    "incomplete",
  );
  assert.equal(summarizeRoutingCases(results).passed, true);
  const interrupted = summarizeRoutingCases(results, { interrupted: true });
  assert.equal(interrupted.status, "interrupted");
  assert.equal(interrupted.passed, false);
  results[0]!.passed = false;
  const failed = summarizeRoutingCases(results);
  assert.equal(failed.status, "failed");
  assert.equal(failed.passed, false);
  assert.equal(
    summarizeRoutingCases([], { error: "preflight failed" }).status,
    "failed",
  );
});
