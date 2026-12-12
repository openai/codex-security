import { TokenUsageSum } from "../src/cost-model.js";
import { expect, test } from "bun:test";
import { Ajv2020 } from "ajv/dist/2020.js";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { runCodexSkillCommand } from "../src/cli.js";
import { capture } from "./cli-fixtures.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const fixture = join(import.meta.dirname, "fixtures/dependency-recovery.mjs");
const prompt = "Original investigator assignment.";
const permissions = "dependency_investigation";
const receipt = {
  content: [{ type: "text", text: "Verified source receipt" }],
};

async function investigate(
  scenario: string,
  review?: (
    answer: string,
    tokens: number | null,
  ) => Promise<string | undefined>,
) {
  await using repo = await scopedTemporaryDirectory("investigation-");
  await using state = await scopedTemporaryDirectory("state-");
  const stdout = capture();
  const evidence: unknown[] = [];
  const usage = new TokenUsageSum();
  const execution = runCodexSkillCommand(
    [fixture, repo.path, scenario],
    {
      command: "exploitability",
      ...(scenario === "invalid-answer" && {
        responseSchema: new Ajv2020().compile({ type: "object" }),
      }),
      stdout: stdout.stream,
      stderr: capture().stream,
      directory: repo.path,
      appServer: {
        directory: repo.path,
        prompt,
        threadSource: "security_validation",
        cyberAccessProgram: "standard",
        ...(review && {
          onCoordinatorAnswer: (text: string) =>
            review(text, usage.usage?.total_tokens ?? null),
        }),
        linkedEvidence: {
          async item(event) {
            const { item } = event["params"] as { item: { result?: unknown } };
            if (item.result) evidence.push(item.result);
          },
          usage,
        },
      },
    },
    { command: process.execPath },
    { ...process.env, CODEX_SECURITY_STATE_DIR: state.path },
  );
  let status: number | Error;
  try {
    status = await execution;
  } catch (error) {
    if (!(error instanceof Error)) throw error;
    status = error;
  }
  const calls = readFileSync(join(repo.path, "commands"), "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  return {
    status,
    output: stdout.text(),
    evidence,
    launches: calls.filter((c) => c.launch).length,
    threads: calls.filter((c) => c.method?.startsWith("thread/")),
    prompts: calls
      .filter((c) => c.method === "turn/start")
      .map((c) => c.prompt),
    commits: calls.filter((c) => c.mutation === "committed").length,
  };
}

const start = { method: "thread/start", permissions, ephemeral: false };
const resume = {
  method: "thread/resume",
  permissions,
  threadId: "original-thread",
};
for (const [scenario, newTurn, success] of [
  ["interrupted", true, true],
  ["already-complete", false, true],
  ["second-exit", true, false],
  ["wrong-thread", false, false],
] as const) {
  test(
    "recovers the original coordinator at most once: " + scenario,
    async () => {
      const run = await investigate(scenario);
      expect(run.launches).toBe(2);
      expect(run.threads).toEqual([start, resume]);
      expect(run.prompts).toEqual(
        newTurn
          ? [prompt, expect.stringMatching(/continue.*investigation/i)]
          : [prompt],
      );
      expect(run.commits).toBe(1);
      expect(run.evidence).toEqual([receipt]);
      if (success) {
        expect(run.status).toBe(0);
        expect(JSON.parse(run.output)).toEqual({ restored: true });
      } else expect(run.status).toBeGreaterThan(0);
    },
  );
}

for (const scenario of [
  "pending-write",
  "denial",
  "provider-error",
  "stderr-denial",
  "invalid-answer",
]) {
  test("stops without retrying the assignment after " + scenario, async () => {
    const run = await investigate(scenario);
    if (scenario === "invalid-answer")
      expect(run.status).toBeInstanceOf(SyntaxError);
    else expect(run.status).toBeGreaterThan(0);
    expect(run.launches).toBe(1);
    expect(run.threads).toEqual([start]);
    expect(run.prompts).toEqual([prompt]);
    expect(run.evidence).toEqual(scenario === "pending-write" ? [] : [receipt]);
  });
}

test("successive corrections share one thread and retain exact token deltas until overflow", async () => {
  const submissions: [string, number | null][] = [];
  const run = await investigate("feedback", async (text, tokens) => {
    submissions.push([text, tokens]);
    if (submissions.length < 5) return "Check citation " + submissions.length;
  });
  expect(run.status).toBe(0);
  expect(run.output).toBe("Submission 5\n");
  expect(submissions).toEqual([
    ["Submission 1", 5],
    ["Submission 2", 10],
    ["Submission 3", 15],
    ["Submission 4", 20],
    ["Submission 5", null],
  ]);
  expect(run.threads).toEqual([start]);
  expect(run.prompts).toEqual([
    prompt,
    "Check citation 1",
    "Check citation 2",
    "Check citation 3",
    "Check citation 4",
  ]);
});

test("a terminal review error stops corrections and surfaces to the caller", async () => {
  const blocked = new Error("The submitted report is blocked.");
  const run = await investigate("feedback", async (text) => {
    if (text === "Submission 1") return "Check citation";
    throw blocked;
  });
  expect(run.status).toBe(blocked);
  expect(run.threads).toEqual([start]);
  expect(run.prompts).toEqual([prompt, "Check citation"]);
});
