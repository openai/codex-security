import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join, relative } from "node:path";
import test, { type TestContext } from "node:test";
import { readJson } from "../../plugins/codex-security/mcp-app/tests/support/json.ts";
import { startMcpClient } from "../../plugins/codex-security/mcp-app/tests/support/mcp-client.ts";
import { temporaryDirectory } from "../../plugins/codex-security/mcp-app/tests/support/temporary-directories.ts";
import type { ThreadEvent } from "../../sdk/typescript/node_modules/@openai/codex-sdk/dist/index.js";
import * as sdk from "../../sdk/typescript/dist/api.js";
import {
  bundledPluginRoot,
  resolvePluginPython,
} from "../../sdk/typescript/dist/runtime.js";
import type { FindingsDocument } from "../../sdk/typescript/src/models.js";
import { runComparison, type Variant } from "./experiment.mts";
import { prepareStandardEval, type Fixture } from "./fixtures.mts";
import { createStandardRunner } from "./production.mts";
import { summarizeRuns } from "./summary.mts";

const { CodexSecurity } =
  sdk as unknown as typeof import("../../sdk/typescript/src/api.js");

const threadId = "synthetic-eval-thread";

async function readCheckpoint(scanDir: string) {
  const { checkpoint } = await readJson(scanDir, "checkpoint-head.json");
  return readJson(scanDir, "checkpoints", checkpoint);
}

const usage = {
  input_tokens: 1,
  cached_input_tokens: 0,
  cache_write_input_tokens: 0,
  output_tokens: 2,
  reasoning_output_tokens: 0,
};

async function recordSessions(home: string, scanDir: string) {
  const timestamp = "2026-01-01T00:00:00Z";
  const sessions = join(home, "sessions", "2026", "01", "01");
  await mkdir(sessions, { recursive: true });
  await writeFile(
    join(sessions, `rollout-${threadId}.jsonl`),
    [
      `{"type":"session_meta","payload":{"id":"${threadId}","cli_version":"1.2.3","timestamp":"${timestamp}"}}`,
      '{"type":"turn_context","payload":{"model":"parent","effort":"high","cwd":"private"}}',
      '{"type":"turn_context","payload":{"model":"parent","effort":"xhigh"}}',
      `{"type":"session_meta","payload":{"id":"${threadId}","cli_version":"1.2.4"}}`,
      '{"type":"turn_context","payload":{"model":"resumed","effort":"high"}}',
      '{"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":100,"output_tokens":20}}}}',
      "",
    ].join("\n"),
  );
  await writeFile(
    join(sessions, "rollout-artifact.jsonl"),
    [
      JSON.stringify({
        type: "session_meta",
        payload: { id: "artifact", timestamp, cwd: join(scanDir, "artifacts") },
      }),
      '{"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":12,"output_tokens":1}}}}',
      "",
    ].join("\n"),
  );
  await writeFile(
    join(sessions, "rollout-worker.jsonl"),
    [
      `{"type":"session_meta","payload":{"id":"worker","parent_thread_id":"${threadId}"}}`,
      '{"type":"turn_context","payload":{"model":"delegate"}}',
      '{"type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":50,"output_tokens":7}}}}',
      "",
    ].join("\n"),
  );
}

function draft({ positives, files }: Fixture, deferLast: boolean) {
  const candidates = positives.map(({ id, path, line, cwes }) => ({
    ruleId: id,
    identity: { anchor: `fixture-${id}` },
    title: `Synthetic ${id}`,
    summary: "Synthetic benchmark finding.",
    severity: { level: "high" },
    confidence: { level: "high", rationale: "Source review." },
    taxonomy: { category: id, cwe: [cwes[0]] },
    locations: [{ path, startLine: line, role: "sink" }],
    codeEvidence: [
      {
        id,
        label: "Sink",
        path,
        startLine: line,
        code: files[path].split("\n")[line - 1],
        explanation: "The cited sink.",
      },
    ],
    remediation: "Use the corresponding safe control.",
  }));
  const accepted = (deferLast ? candidates.slice(0, -1) : candidates).map(
    (candidate) => ({
      ...candidate,
      rootCause: `The ${candidate.ruleId} route omits the corresponding safe control.`,
      attackPath: {
        dataflow: `Request input reaches the cited sink in ${candidate.locations[0]!.path}.`,
      },
      validation: {
        disposition: "reportable",
        method: "Static review",
        summary: `Verified ${candidate.ruleId} against its cited sink.`,
        evidenceRefs: [candidate.ruleId],
        limitations: ["Synthetic review."],
      },
      provenance: {
        source: "local_plugin",
        candidateId: `candidate-${candidate.ruleId}`,
      },
    }),
  );
  const withheld = candidates.at(-1)!;
  const deferred = deferLast
    ? [
        {
          id: `verify-${withheld.ruleId}`,
          candidateId: `candidate-${withheld.ruleId}`,
          candidate: withheld,
          reason: `Verify ${withheld.title}.`,
          paths: [withheld.locations[0]!.path],
        },
      ]
    : [];

  return { accepted, deferred, candidates };
}

type Draft = ReturnType<typeof draft>;

function assertAccepted(
  findings: FindingsDocument["findings"],
  { accepted }: Draft,
) {
  assert.equal(findings.length, accepted.length);
  for (const {
    ruleId,
    identity,
    locations,
    codeEvidence,
    validation,
    provenance,
  } of accepted) {
    const retained = findings.find((f) => f.ruleId === ruleId);
    assert.partialDeepStrictEqual(
      retained,
      { identity, locations, codeEvidence, validation, provenance },
      ruleId,
    );
  }
}

async function* scanEvents(
  env: Record<string, string>,
  pluginRoot: string,
  input: Draft,
  incomplete: boolean,
): AsyncGenerator<ThreadEvent> {
  const { accepted, deferred, candidates } = input;
  await recordSessions(env.CODEX_HOME, env.CODEX_SECURITY_SCAN_DIR);
  yield { type: "thread.started", thread_id: threadId };
  yield { type: "turn.started" };
  // Discovery mentions every candidate, including any deferred case.
  yield {
    type: "item.completed",
    item: {
      type: "agent_message",
      id: "discovery",
      text: JSON.stringify({ findings: candidates }),
    },
  };
  const client = await startMcpClient(
    {
      command: process.execPath,
      args: [join(pluginRoot, "mcp", "server.mjs"), "--stdio"],
      env,
    },
    "validation-survival",
  );
  try {
    for (const complete of incomplete ? [false] : [false, true]) {
      const result = await client.callTool({
        name: "record_codex_security_scan_draft",
        arguments: {
          scanId: env.CODEX_SECURITY_SCAN_ID,
          complete,
          threatModel: { summary: "Synthetic account portal." },
          findings: complete ? [] : accepted,
          reviewState: {
            surfaces: [],
            explicitExclusions: [],
            deferred: complete ? [] : deferred,
          },
        },
        _meta: { "openai/threadId": threadId },
      });
      assert.notEqual(result.isError, true, JSON.stringify(result.content));
      const checkpoint = await readCheckpoint(env.CODEX_SECURITY_SCAN_DIR!);
      assert.equal(checkpoint.complete !== false, complete);
      assertAccepted(checkpoint.findings, input);
      assert.deepEqual(checkpoint.reviewState.deferred, deferred);
    }
  } finally {
    await client.close();
  }
  yield { type: "turn.completed", usage };
}

type Attempt = {
  deferLast?: boolean;
  incomplete?: boolean;
  failClose?: boolean;
};

async function runPair(t: TestContext, attempts: Record<Variant, Attempt>) {
  const root = await temporaryDirectory("eval-validation-survival-", true);
  t.after(() => rm(root, { recursive: true, force: true }));
  const pluginRoot = await bundledPluginRoot();
  const prepared = await prepareStandardEval(root, pluginRoot);
  const drafts = {
    baseline: draft(prepared.fixture, attempts.baseline.deferLast ?? false),
    "time-aware": draft(
      prepared.fixture,
      attempts["time-aware"].deferLast ?? false,
    ),
  };
  const stateRoot = join(root, "states");
  const outputRoot = join(root, "results");
  const states = new Set<string>();
  const environment = {
    HOME: root,
    USERPROFILE: root,
    OPENAI_API_KEY: "synthetic-test-key",
    PATH: process.env.PATH,
    LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH,
    SystemRoot: process.env.SystemRoot,
    PYTHON: await resolvePluginPython(),
  };

  return runComparison({
    prepared,
    config: { model: "gpt-5.6-sol", pairs: 1, budgetMinutes: 5 },
    run: (prepared, options) => {
      const { incomplete = false, failClose } = attempts[options.variant];
      const input = drafts[options.variant];
      const run = createStandardRunner({
        stateRoot,
        outputRoot,
        environment,
        createClient(config, dependencies) {
          const state = dependencies.environment.CODEX_SECURITY_STATE_DIR!;
          assert.ok(!states.has(state));
          states.add(state);
          const client = new CodexSecurity(
            config,
            { ...dependencies, now: () => Date.UTC(2026, 0, 1) },
            { surface: "sdk" },
          );
          return {
            run: client.run.bind(client),
            async close() {
              await client.close();
              if (failClose) throw new Error("synthetic cleanup failure");
            },
          };
        },
        createCodex: async ({ env }) => ({
          startThread: (thread) => ({
            id: threadId,
            runStreamed: async (prompt) => {
              assert.ok(env);
              assert.equal(
                thread?.workingDirectory,
                env.CODEX_SECURITY_SCAN_DIR,
              );
              for (const path of [
                env.CODEX_HOME,
                env.CODEX_SECURITY_SCAN_DIR,
                env.CODEX_SECURITY_STATE_DIR,
              ]) {
                assert.doesNotMatch(
                  relative(root, path),
                  /baseline|time-aware|results/u,
                );
              }
              for (const { id } of prepared.fixture.positives)
                assert.ok(!prompt.includes(id), id);
              if (options.variant === "time-aware")
                assert.ok(prompt.includes("2026-01-01T00:05:00.000Z"));
              else
                assert.ok(!prompt.includes("# Investigation time allowance"));
              assert.equal(options.observation.prompt, prompt);
              return { events: scanEvents(env, pluginRoot, input, incomplete) };
            },
          }),
        }),
      });
      return run(prepared, options);
    },
    onResult: async (record, result, _, prompt) => {
      for (const state of states) assert.ok(!existsSync(state));
      assert.ok(prompt, record.error ?? "missing prompt");
      assert.equal(record.promptSha256, hash("sha256", prompt));
      assert.partialDeepStrictEqual(
        record.usage,
        { input_tokens: 162, output_tokens: 28 },
        record.error ?? "missing aggregate usage",
      );
      assert.deepEqual(
        record.sessions?.find((session) => !session.delegated),
        {
          delegated: false,
          cliVersion: "1.2.3",
          turns: [
            { model: "parent", reasoningEffort: "high" },
            { model: "parent", reasoningEffort: "xhigh" },
          ],
        },
      );
      assert.deepEqual(
        record.sessions?.find(
          (session) => session.delegated && session.turns.length > 0,
        ),
        {
          delegated: true,
          cliVersion: null,
          turns: [{ model: "delegate", reasoningEffort: null }],
        },
      );
      assert.deepEqual(
        record.sessions?.find((session) => !session.turns.length),
        {
          delegated: true,
          cliVersion: null,
          turns: [],
        },
      );
      assert.deepEqual(
        record.sessions?.find((session) => session.cliVersion === "1.2.4"),
        {
          delegated: false,
          cliVersion: "1.2.4",
          turns: [{ model: "resumed", reasoningEffort: "high" }],
        },
      );
      assert.equal(record.sessions?.length, 4);
      const scanDir = join(outputRoot, `pair-1-${record.variant}`, "scan");
      const { deferLast = false, incomplete = false } =
        attempts[record.variant];
      const input = drafts[record.variant];
      const terminal = await readCheckpoint(scanDir);
      assert.equal(terminal.complete === false, incomplete);
      assert.deepEqual(terminal.reviewState.deferred, input.deferred);
      if (incomplete) {
        assert.equal(record.report, undefined);
        assert.equal(result, undefined);
        return;
      }
      const reportPath = join(scanDir, "report.md");
      await assertReport(reportPath, input);
      assert.ok(record.report);

      const archived: FindingsDocument = await readJson(
        scanDir,
        "findings.json",
      );
      assert.deepEqual(result?.findings, archived.findings);
      assertAccepted(archived.findings, input);
      const { scan } = await readJson(scanDir, "scan-manifest.json");
      assert.equal(scan.status, "completed");
      assert.ok(scan.artifacts.length);
      assert.partialDeepStrictEqual(record.report, {
        scanDir,
        reportPath,
        scanId: scan.id,
        passed: !deferLast,
        foundCount: input.accepted.length,
        safeControlFindings: 0,
      });
      assert.deepEqual(record.report.evidenceErrors, []);
      assert.deepEqual(
        record.report.cases,
        input.candidates.map(({ ruleId }, index) => ({
          id: ruleId,
          found: index < input.accepted.length,
        })),
      );
    },
  });
}

async function assertReport(path: string, { accepted }: Draft) {
  const sections = (await readFile(path, "utf8"))
    .split(/^### \[\d+\] /m)
    .slice(1);
  assert.equal(sections.length, accepted.length);
  for (const { title, validation } of accepted) {
    const section = sections.find((body) => body.startsWith(title + "\n"));
    assert.ok(section?.includes(validation.summary), title);
  }
}

test("grades accepted checkpoint findings after canonical completion, withholding a deferred discovery", async (t) => {
  const records = await runPair(t, {
    baseline: {},
    "time-aware": { deferLast: true },
  });
  assert.deepEqual(
    records.map((record) => record.status),
    ["completed", "completed"],
    JSON.stringify(records),
  );
});

test("keeps aggregate usage and the archive after failed completion or cleanup", async (t) => {
  const [baseline, treatment] = await runPair(t, {
    baseline: { incomplete: true, failClose: true },
    "time-aware": { failClose: true },
  });
  assert.equal(baseline.status, "failed");
  assert.match(baseline.error, /draft is incomplete/);
  assert.match(baseline.error, /synthetic cleanup failure/);
  assert.equal(treatment.status, "failed");
  assert.equal(treatment.error, "synthetic cleanup failure");
  const { arms, paired } = summarizeRuns([baseline, treatment]);
  assert.equal(paired.completedPairs, 0);
  assert.equal(arms.baseline.delivery.foundCount, 0);
  assert.equal(arms["time-aware"].meanRecall, null);
  assert.equal(arms["time-aware"].delivery.recall, 1);
});
