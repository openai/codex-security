import { requestMetadata } from "./support/request-metadata.js";
import { afterEach, describe, expect, test, mock, spyOn } from "bun:test";
import { readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { Writable } from "node:stream";
import { stripVTControlCharacters } from "node:util";
import { writeArtifactOutput } from "../src/artifact-export.js";
import { main, runCodexSkillCommand } from "../src/cli.js";
import { remediationPrompt, verificationBatches } from "../src/remediation.js";
import * as runtime from "../src/runtime.js";
import { VERSION } from "../src/version.js";
import type { Finding } from "../src/index.js";
import type { LinearClientFactory } from "../src/linear.js";
import {
  capture,
  dependencies,
  FakeSignals,
  fakeResult,
  resultWithFindings,
  savedScan,
  type OnCodex,
} from "./cli-fixtures.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { errorMonitor } from "node:events";
import { setImmediate as nextTurn } from "node:timers/promises";
import { createCliTest } from "./support/cli-run.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "verify-fix-");

function verdicts(...results: unknown[]) {
  return JSON.stringify({ results });
}

async function linearIssue(identifier: string) {
  return {
    identifier,
    title: `Verify ${identifier}`,
    description: `Synthetic security evidence for ${identifier}`,
    url: `https://linear.app/example/issue/${identifier}`,
    comments: async () => ({
      nodes: [
        {
          body: `Additional verification evidence for ${identifier}`,
          url: `https://linear.app/example/issue/${identifier}#comment-evidence`,
        },
      ],
      pageInfo: { hasNextPage: false },
    }),
  };
}

const linearClient = () =>
  ({ issue: linearIssue }) as ReturnType<LinearClientFactory>;

type FixtureOptions = NonNullable<Parameters<typeof dependencies>[0]>;

const fixed = {
  id: "finding-1",
  status: "fixed",
  evidence: "Guard rejects the exploit.",
};
function answer(...results: unknown[]): OnCodex {
  return (_args, output) => {
    output!.stdout.write(verdicts(...results));
    return 0;
  };
}

async function verify(args: string[], options: FixtureOptions, tty = false) {
  const cli = createCliTest(main, { stderr: tty });
  const status = await cli.runCli(
    ["verify-fix", ...args],
    dependencies(options),
  );
  return { status, stderr: cli.stderr.text(), stdout: cli.stdout.text() };
}

const largeEvidence = '"quoted"\n'.repeat(60_000);
function largeScan(oversized = false) {
  const result = fakeResult(["high", "high", "high", "low"]);
  result.findings.findings.forEach((finding, i) => {
    Object.assign(finding, {
      occurrenceId: `occ_${i}`,
      findingId: `csf_${i}`,
      codeEvidence: [
        {
          path: "src/check.ts",
          code: i === 1 && oversized ? largeEvidence.repeat(2) : largeEvidence,
        },
      ],
    });
  });
  return { result, onWorkbench: () => savedScan(result, "scan") };
}

describe("read-only finding verification", () => {
  test("requires every explicit saved ID to survive triage and severity filters", async () => {
    const result = resultWithFindings(["high", "low", "high"]);
    Object.assign(result.findings.findings[2]!, {
      triage: { status: "closed" },
    });
    const onCodex = mock(answer({ ...fixed, id: "occ_1" }));
    const run = (...args: string[]) =>
      verify(["--scan", "scan", "--json", ...args], {
        result,
        onWorkbench: () => savedScan(result, "scan"),
        onCodex,
      });

    const closed = await run("occ_3");
    expect(closed.status).toBe(2);
    expect(JSON.parse(closed.stdout).message).toContain("occ_3");
    const mixed = await run("occ_1", "csf_2", "--severity", "high");
    expect(mixed.status).toBe(2);
    expect(JSON.parse(mixed.stdout).message).toContain("csf_2");

    const empty = await run("--severity", "critical");
    expect(empty.status).toBe(0);
    expect(JSON.parse(empty.stdout).results).toEqual([]);
    expect(onCodex).not.toHaveBeenCalled();
  });

  test("verifies both Linear issues in one read-only turn without exposing their credentials", async () => {
    const results = [
      {
        id: "SEC-123",
        status: "fixed",
        evidence: "Guard rejects the exploit.",
      },
      {
        id: "SEC-456",
        status: "still_vulnerable",
        evidence: "Unauthenticated route remains reachable.",
      },
    ];
    const onCodex = mock<OnCodex>(answer(...results));
    const response = await verify(
      [
        "--linear-issue",
        "SEC-123",
        "--linear-issue",
        "SEC-456",
        "--json",
        "--full-output",
      ],
      {
        environment: {
          CODEX_SECURITY_LINEAR_API_KEY: "lin_api_SYNTHETIC_SECRET",
          LINEAR_ACCESS_TOKEN: "SYNTHETIC_OAUTH_SECRET",
          OPENAI_API_KEY: "sk-proj-SYNTHETIC_MODEL_KEY",
        },
        linearClient,
        onCodex,
      },
    );
    expect(response.status, response.stderr).toBe(1);
    expect(JSON.parse(response.stdout).data).toEqual({
      repository: "/current/repository",
      results,
    });
    expect(onCodex.mock.calls).toHaveLength(1);
    const [args, output, env] = onCodex.mock.calls[0]!;
    expect(requestMetadata(args)).toMatchObject({
      codex_security_command: "verify-fix",
      codex_security_package_version: VERSION,
    });
    expect(args).toContain('approval_policy="on-request"');
    expect(args).toContain('approvals_reviewer="auto_review"');
    expect(args).not.toContain('approval_policy="never"');
    expect(output?.appServer?.sandbox).toBe("read-only");
    const prompt = output!.appServer!.prompt;
    expect(prompt).toContain("standalone verification-only mode");
    expect(prompt).toContain("$codex-security:verify-fix");
    for (const path of [
      "skills/verify-fix/SKILL.md",
      "references/static-finding-assessment.md",
    ])
      expect(prompt).toContain(await readFile(join(PLUGIN_ROOT, path), "utf8"));
    const supplied: string[] = JSON.parse(prompt.split("\n").at(-1)!);
    expect(supplied).toHaveLength(2);
    for (const [i, id] of ["SEC-123", "SEC-456"].entries()) {
      expect(supplied[i]).toContain(`Synthetic security evidence for ${id}`);
      expect(supplied[i]).toContain(
        `Additional verification evidence for ${id}`,
      );
    }
    expect(env?.["OPENAI_API_KEY"]).toBe("sk-proj-SYNTHETIC_MODEL_KEY");
    for (const secret of ["lin_api_SYNTHETIC_SECRET", "SYNTHETIC_OAUTH_SECRET"])
      expect(JSON.stringify([response, env, args, prompt])).not.toContain(
        secret,
      );
  });
  test.each([
    [true, false],
    [false, true],
  ])(
    "renders agent activity for one request (CI=%p, saved scan=%p)",
    async (ci, saved) => {
      const result = resultWithFindings(["high", "high"]);
      const expected = saved
        ? [
            { ...fixed, id: "occ_1" },
            { id: "occ_2", status: "still_vulnerable", evidence: "Reachable." },
          ]
        : [fixed];
      const response = await verify(
        saved ? ["--scan", "scan", "--json"] : ["Finding", "--json"],
        {
          result,
          onWorkbench: () => savedScan(result, "scan"),
          environment: ci ? { CI: "1" } : {},
          onCodex: (args, output) => {
            const emit = output!.appServer!.onEvent!;
            for (const delta of ["Checking the ", "guard."])
              emit({
                method: "item/reasoning/summaryTextDelta",
                params: { itemId: "reasoning-1", delta },
              });
            for (const item of [
              {
                id: "command-1",
                type: "commandExecution",
                command: "rg authorization",
              },
              {
                id: "tool-1",
                type: "mcpToolCall",
                tool: "read_file",
                arguments: { path: "guard.ts" },
              },
            ])
              emit({ method: "item/started", params: { item } });
            for (const [phase, text] of [
              ["commentary", "Found the guard."],
              ["final_answer", "Private final message."],
            ])
              emit({
                method: "item/completed",
                params: {
                  item: { id: phase, type: "agentMessage", phase, text },
                },
              });
            return answer(...expected)(args, output);
          },
        },
        true,
      );
      expect(response.status, response.stderr).toBe(saved ? 1 : 0);
      expect(JSON.parse(response.stdout).results).toEqual(expected);
      const activity = stripVTControlCharacters(response.stderr);
      for (const text of ["rg authorization", "read_file", "Found the guard."])
        expect(activity).toContain(text);
      expect(activity).not.toContain("Private final message.");
      if (ci) {
        expect(response.stderr).toContain("Verifying 1 finding");
        expect(response.stderr).not.toContain("\u001B");
      } else {
        expect(activity).toContain("VERIFY-FIX");
        expect(activity).toContain("2 / 2 processed");
        expect(activity).toContain("STILL_VULNERABLE occ_2");
        expect(activity).toContain("Checking the guard.");
        expect(activity).not.toContain("FILES");
        expect(response.stderr).toContain("\u001B[?1049h\u001B[?25l");
        expect(response.stderr).toContain("\u001B[?25h\u001B[?1049l");
      }
    },
  );
  test("reports missing verification instructions on stderr for a small saved finding", async () => {
    const pluginRoot = await temporaryDirectory();
    using _plugin = spyOn(runtime, "bundledPluginRoot").mockResolvedValue(
      pluginRoot,
    );
    const result = fakeResult(["high"]);
    result.findings.findings[0]!.occurrenceId = "occ_0";
    const onCodex = mock(() => 0);
    const outcome = await verify(["--scan", "scan", "--json"], {
      result,
      onWorkbench: () => savedScan(result, "scan"),
      onCodex,
    });
    expect(outcome.status).toBe(2);
    const failure = JSON.parse(outcome.stdout);
    expect(failure.code).toBe("VERIFICATION_FAILED");
    expect(failure.message).toContain("SKILL.md");
    expect(outcome.stderr).toBe(`codex-security: ${failure.message}\n`);
    expect(onCodex).not.toHaveBeenCalled();
  });

  test.each([
    ["count", ["--json", "--token-count"]],
    ["full", ["--format=jsonl", "--full-output", "--token-count"]],
    [
      "page",
      [
        "--json",
        "--filter-output=results",
        "--token-offset",
        "20",
        "--token-limit",
        "1",
      ],
    ],
  ] as const)(
    "retains one diagnostic when a saved verification failure is rendered as %s",
    async (view, flags) => {
      const message = "Worker could not verify the large finding.";
      const outcome = await verify(["--scan", "scan", ...flags], {
        ...largeScan(true),
        onCodex: (_args, output) => {
          output!.stderr.write(message + "\n");
          return 1;
        },
      });
      expect(outcome.status).toBe(2);
      expect(outcome.stderr).toBe(message + "\n");
      const value = JSON.parse(outcome.stdout);
      if (view === "full")
        expect(value).toMatchObject({ ok: false, error: { message } });
      if (view === "count") expect(value).toBeGreaterThan(0);
      if (view === "page") {
        expect(value).toContain("[truncated:");
        expect(value).not.toContain(message);
      }
    },
  );

  test("preserves all selected evidence and verdicts across bounded requests and an oversized file", async () => {
    const sources: string[] = [];
    const outcome = await verify(
      [
        "--scan",
        "scan",
        "--severity",
        "high",
        "--json",
        "--verification-mode",
        "static",
        "--model",
        "gpt-6-astra",
        "--effort",
        "max",
      ],
      {
        ...largeScan(true),
        onCodex: async (args, output) => {
          expect(args).toContain('model="gpt-6-astra"');
          expect(args).toContain('model_reasoning_effort="max"');
          const { directory, sandbox, prompt } = output!.appServer!;
          expect(directory).toBe(resolve("/saved/repository"));
          expect(sandbox).toBe("read-only");
          expect(prompt).toContain("Verification mode: static");
          expect([...prompt].length).toBeLessThanOrEqual(1 << 20);
          const file = prompt.match(/^".+"$/m)?.[0];
          const batch = JSON.parse(
            file
              ? await readFile(JSON.parse(file), "utf8")
              : prompt.split("\n").at(-1)!,
          ) as Finding[];
          expect(batch).toHaveLength(1);
          const { occurrenceId: id, codeEvidence } = batch[0]!;
          sources.push(file ? "file" : "prompt");
          expect(codeEvidence![0]!.code).toBe(
            id === "occ_1" ? largeEvidence.repeat(2) : largeEvidence,
          );
          output!.stdout.write(
            verdicts({
              ...fixed,
              id,
              status: id === "occ_0" ? "still_vulnerable" : "fixed",
            }),
          );
          return 0;
        },
      },
      true,
    );
    expect(outcome.status, outcome.stderr).toBe(1);
    expect(outcome.stderr).toBe("");
    expect(sources).toEqual(["prompt", "file", "prompt"]);
    expect(JSON.parse(outcome.stdout)).toEqual({
      scanId: "scan",
      repository: resolve("/saved/repository"),
      results: [
        { ...fixed, id: "occ_0", status: "still_vulnerable" },
        { ...fixed, id: "occ_1" },
        { ...fixed, id: "occ_2" },
      ],
    });
  });

  test.each([
    [
      "previous ID",
      answer({ ...fixed, id: "occ_0" }),
      "evidence-backed verification result",
    ],
    ["empty result", answer(), "evidence-backed verification result"],
    ["worker exit", () => 1, "Codex verification failed with exit code 1."],
  ] as const)(
    "discards the first verdict and stops after a second batch's %s",
    async (_case, second, message) => {
      const agent = mock<OnCodex>(second);
      agent.mockImplementationOnce((_args, output) => {
        output!.stdout.write(verdicts({ ...fixed, id: "occ_0" }));
        output!.stderr.write("First batch warning.\n");
        return 0;
      });
      const outcome = await verify(["--scan", "scan", "--json"], {
        ...largeScan(),
        onCodex: agent,
      });
      expect(outcome.status).toBe(2);
      expect(agent.mock.calls).toHaveLength(2);
      expect(outcome.stderr).toBe("");
      const failure = JSON.parse(outcome.stdout);
      expect(failure.code).toBe("VERIFICATION_FAILED");
      expect(failure.message).toContain(message);
      expect(failure.results).toBeUndefined();
    },
  );

  test.each([
    ["SIGINT", "SIGTERM", 0, 130],
    ["SIGTERM", "SIGINT", 0, 143],
    ["SIGINT", "SIGTERM", 143, 143],
  ] as const)(
    "stops batching after %s then %s and worker exit %p",
    async (first, second, workerExit, exit) => {
      const signals = new FakeSignals();
      const forceExit = mock(() => {});
      const agent = mock<OnCodex>((_args, output) => {
        queueMicrotask(() => {
          signals.emit(first);
          signals.emit(second);
        });
        output!.stdout.write(verdicts({ ...fixed, id: "occ_0" }));
        return workerExit;
      });
      const cli = createCliTest(main);
      expect(
        await cli.runCli(["verify-fix", "--scan", "scan", "--json"], {
          ...dependencies({ ...largeScan(), signals, onCodex: agent }),
          forceExit,
        }),
      ).toBe(exit);
      expect(agent.mock.calls).toHaveLength(1);
      expect(forceExit).not.toHaveBeenCalled();
      expect(cli.stdout.text() + cli.stderr.text()).toBe("");
      expect(signals.listeners.get(first)?.size).toBe(0);
      expect(signals.listeners.get(second)?.size).toBe(0);
    },
  );
  test("verifies a historical occurrence directly in the selected scan", async () => {
    const result = fakeResult(["high"]);
    Object.assign(result.findings.findings[0]!, {
      occurrenceId: "occ_earlier",
      findingId: "csf_guard",
    });
    const verdict = { ...fixed, id: "occ_earlier" };
    const outcome = await verify(
      [
        "--scan",
        "earlier",
        "occ_earlier",
        "--format=yaml",
        "--filter-output",
        "results",
      ],
      {
        result,
        onWorkbench: (args) => {
          expect(args).toEqual([
            "get-scan",
            "--scan-id",
            "earlier",
            "--occurrence-id",
            "occ_earlier",
          ]);
          return savedScan(result, "earlier");
        },
        onCodex: answer(verdict),
      },
    );
    expect(outcome.status, outcome.stderr).toBe(0);
    const { parse } = await import("yaml");
    expect(parse(outcome.stdout)).toEqual({ results: [verdict] });
  });

  test("batches at the exact decoded prompt limit", async () => {
    const findings = fakeResult(["high", "high"]).findings.findings.map(
      (finding, i) => ({
        ...finding,
        occurrenceId: `occ_${i}`,
        title: "",
      }),
    );
    const prompt = await remediationPrompt({
      operation: "verify",
      contents: findings,
      verificationIds: findings.map(({ occurrenceId }) => occurrenceId),
      pluginRoot: PLUGIN_ROOT,
      verificationMode: "static",
    });
    const batches = () => verificationBatches(findings, PLUGIN_ROOT, "static");
    findings[1]!.title = "🚀".repeat((1 << 20) - [...prompt].length);
    expect((await batches()).map((batch) => batch.length)).toEqual([2]);
    findings[1]!.title += "x";
    expect((await batches()).map((batch) => batch.length)).toEqual([1, 1]);
  });

  test("inconclusive takes precedence over still vulnerable in a full completed response", async () => {
    const results = [
      { ...fixed, status: "still_vulnerable" },
      {
        id: "finding-2",
        status: "inconclusive",
        evidence: "Missing original entrypoint.",
      },
    ];
    const outcome = await verify(
      ["first", "second", "--json", "--full-output"],
      { onCodex: answer(...results) },
    );
    expect(outcome.status).toBe(2);
    expect(JSON.parse(outcome.stdout).data.results).toEqual(results);
  });

  test.each([
    ["plain", []],
    ["full JSON", ["--json", "--full-output"]],
    ["full YAML", ["--format", "yaml", "--full-output"]],
    ["token count", ["--token-count"]],
  ] as const)("reports nonstandard Codex exit in %s", async (view, flags) => {
    const outcome = await verify(["Example", ...flags], { onCodex: () => 7 });
    const message = "Codex verification failed with exit code 7.";
    expect(outcome.status).toBe(2);
    expect(outcome.stderr.split(message)).toHaveLength(2);
    if (view === "full JSON")
      expect(JSON.parse(outcome.stdout)).toMatchObject({
        ok: false,
        error: { code: "VERIFICATION_FAILED", message },
      });
    else expect(outcome.stdout).toBe("");
  });

  test("reports an authentication protocol error from a successfully exited Codex child", async () => {
    const directory = await temporaryDirectory();
    const message = "401 Unauthorized: synthetic ChatGPT token expired";
    const source = `
const lines = require("node:readline").createInterface({ input: process.stdin });
lines.once("line", () => process.stdout.write(JSON.stringify({
  id: 1, error: { code: -32001, message: ${JSON.stringify(message)} }
}) + "\\n"));
`;
    const outcome = await verify(
      ["Finding", "--auth", "chatgpt", "--format=jsonl"],
      {
        currentDirectory: directory,
        onCodex: (_args, output) =>
          runCodexSkillCommand(
            ["-e", source],
            { ...output!, auth: undefined },
            { command: process.execPath },
            {},
          ),
      },
    );
    expect(outcome.status).toBe(2);
    expect(JSON.parse(outcome.stdout)).toMatchObject({
      status: "failed",
      code: "VERIFICATION_FAILED",
      message: expect.stringContaining(message),
    });
    expect(outcome.stderr.split(message)).toHaveLength(2);
  });

  test.each([130, 143])(
    "preserves interrupted status %i without writing a success envelope",
    async (status) => {
      const outcome = await verify(["Finding", "--json", "--full-output"], {
        onCodex: () => status,
      });
      expect(outcome.status).toBe(status);
      expect(outcome.stdout).toBe("");
    },
  );

  test("required verdict write failure overrides a successful verification", async () => {
    const stdout = new Writable({
      write(_chunk, _encoding, callback) {
        queueMicrotask(() => callback(Error("write failure")));
      },
    });
    const stderr = capture();
    expect(
      await main(
        ["verify-fix", "Example"],
        stdout,
        stderr.stream,
        dependencies({ onCodex: answer(fixed) }),
      ),
    ).toBe(2);
    expect(stderr.text()).toContain("write failure");
    expect(stdout.listenerCount("error")).toBe(0);
  });

  test("writes verdicts in order and respects backpressure", async () => {
    const chunks: string[] = [];
    const pending: number[] = [];
    const stdout = new Writable({
      highWaterMark: 1,
      write(chunk, _encoding, callback) {
        setImmediate(() => {
          pending.push(stdout.writableLength);
          chunks.push(chunk.toString());
          callback();
        });
      },
    });
    const outcome = await main(
      ["verify-fix", "First finding", "Second finding"],
      stdout,
      capture().stream,
      dependencies({
        onCodex: answer(
          { ...fixed, evidence: "\u001b[31mCafé\nevidence." },
          {
            id: "finding-2",
            status: "still_vulnerable",
            evidence: "Exploit still succeeds.",
          },
        ),
      }),
    );
    expect(outcome).toBe(1);
    expect(chunks).toEqual([
      "FIXED finding-1: Café evidence.\n",
      "STILL_VULNERABLE finding-2: Exploit still succeeds.\n",
    ]);
    expect(pending[0]).toBe(Buffer.byteLength(chunks[0]!));
    expect(stdout.writableEnded).toBe(false);
    expect(stdout.listenerCount("error")).toBe(0);
  });

  const next = { ...fixed, id: "finding-2" };
  test.each([
    ["blank evidence", fixed, { ...next, evidence: "  " }],
    ["unknown verdict", fixed, { ...next, status: "no_change" }],
    ["reordered IDs", next, fixed],
  ] as const)(
    "rejects %s in a single worker response",
    async (_case, ...results) => {
      const outcome = await verify(["first", "second", "--json"], {
        onCodex: answer(...results),
      });
      expect(outcome.status).toBe(2);
      expect(JSON.parse(outcome.stdout)).toMatchObject({
        status: "failed",
        code: "VERIFICATION_FAILED",
      });
      expect(outcome.stderr).toContain(
        "an evidence-backed verification result for every finding",
      );
    },
  );
  test.each([
    [[], "Verify-fix requires a finding"],
    [["Finding", "--severity", "high"], "--severity requires a saved finding"],
    [
      ["Finding", "--filter-output=results[0"],
      "--filter-output requires matching brackets",
    ],
  ] as const)(
    "rejects invalid verification options %j before starting a worker",
    async (args, message) => {
      const onCodex = mock(() => 0);
      const outcome = await verify([...args], { onCodex });
      expect(outcome.status).toBe(2);
      expect(outcome.stderr).toContain(message);
      expect(onCodex).not.toHaveBeenCalled();
    },
  );

  test.each([false, true])(
    "delivers selection failures before stderr, waiting for omitted diagnostics (token count=%p)",
    async (tokenCount) => {
      const delivered: string[] = [];
      const stdout = new Writable({
        write(chunk, _, done) {
          setImmediate(() => {
            delivered.push(chunk.toString());
            done();
          });
        },
      });
      const messages: string[] = [];
      const started = Promise.withResolvers<() => void>();
      const error = new Error("Broken pipe");
      const stderr = new Writable({
        highWaterMark: 1,
        write(chunk, _, done) {
          messages.push(chunk.toString());
          if (messages.length === 1) started.resolve(done);
          else done(error);
        },
      });
      const select = (id: string) =>
        main(
          [
            "verify-fix",
            "--scan",
            id,
            "--json",
            ...(tokenCount ? ["--token-count"] : []),
          ],
          stdout,
          stderr,
          dependencies(),
        );
      const operation = select("latest");
      const release = await started.promise;
      const message = "No saved scan was found for this repository.";
      expect(messages).toEqual([`codex-security: ${message}\n`]);
      const output = delivered.join("");
      const pending = await Promise.race([operation, nextTurn("waiting")]);
      if (tokenCount) {
        expect(output).toMatch(/^\d+\n$/);
        expect(pending).toBe("waiting");
        release();
        expect(await operation).toBe(2);
        return;
      }
      expect(JSON.parse(output).message).toBe(message);
      expect(pending).toBe(2);
      delivered.length = 0;
      expect(await select("missing")).toBe(2);
      const missing = "Could not read the selected scan and repository.";
      expect(JSON.parse(delivered.join("")).message).toBe(missing);
      expect(stderr.listenerCount("error")).toBe(0);
      const observed = new Promise((resolve) =>
        stderr.once(errorMonitor, resolve),
      );
      release();
      expect(await observed).toBe(error);
      expect(messages[1]).toBe(`codex-security: ${missing}\n`);
    },
  );

  test.each([true, false])(
    "awaits a failing worker's text diagnostic (batched=%p)",
    async (batched) => {
      const signals = new FakeSignals();
      const message = "Synthetic worker failure.\n";
      const started = Promise.withResolvers<() => void>();
      const stderr = new Writable({
        write(chunk, _, done) {
          if (chunk.toString() === message) started.resolve(done);
          else done();
        },
      });
      let workerFinished = false;
      const operation = main(
        ["verify-fix", ...(batched ? ["--scan", "scan"] : ["Finding"])],
        capture().stream,
        stderr,
        dependencies({
          ...(batched ? largeScan() : {}),
          signals,
          onCodex: async (_args, output) => {
            await writeArtifactOutput(output!.stderr, message);
            workerFinished = true;
            return 1;
          },
        }),
      );
      const release = await started.promise;
      expect(await Promise.race([operation, nextTurn("waiting")])).toBe(
        "waiting",
      );
      // Batched failures emit their diagnostic after the worker exits and releases its signal listeners.
      expect(workerFinished).toBe(batched);
      if (batched) {
        expect(signals.listeners.get("SIGINT")?.size).toBe(0);
        expect(signals.listeners.get("SIGTERM")?.size).toBe(0);
      }
      release();
      expect(await operation).toBe(2);
      expect(workerFinished).toBe(true);
      expect(stderr.writableEnded).toBe(false);
    },
  );
});
