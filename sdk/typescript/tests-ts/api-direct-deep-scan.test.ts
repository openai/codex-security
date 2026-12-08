import { setFindingIdentity, sha256 } from "./support/finding-identity.js";
import { setTimeout as delay } from "node:timers/promises";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { delimiter, dirname, join } from "node:path";
import { afterEach, expect, mock, test } from "bun:test";
import { parse as parseToml } from "smol-toml";
import { copyCompletedScan, PLUGIN_ROOT } from "./plugin-root.js";
import { prepareScanCaller } from "./support/scan-launch.js";
import { CodexSecurity, DEFAULT_DEPENDENCIES } from "../src/api.js";
import { runWorkbench } from "../src/runtime.js";
import {
  loopbackCodexEnvironment,
  loopbackModel,
  responseStream,
  type ModelRequest,
} from "./support/loopback-model.js";
import { mockWorkbench, TestClient } from "./support/api-client.js";
import {
  codexFactory,
  completedEvents,
  preparedRuntime,
  scanRuntimeDependencies,
} from "./support/api-events.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import { nativeTestTimeoutMs } from "./support/native-request.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures();
afterEach(cleanup);

const caller = async () => prepareScanCaller(await temporaryDirectory());

test(
  "the native direct scan restores a worker finding, seals its usage and resumes the owner",
  async () => {
    const { repo, home, scanDir, environment } = await caller();
    await writeFile(
      join(repo, "service.js"),
      'export const heading = text => "<h1>" + text + "</h1>";\n',
    );
    const identity = { anchor: "service-heading", instance: "preview" };
    const finding = {
      ruleId: "xss.unescaped-heading",
      title: "Unescaped heading",
      summary: "The heading renders its input as HTML.",
      severity: { level: "medium" },
      confidence: { level: "high", rationale: "Direct interpolation." },
      taxonomy: { category: "xss", cwe: ["CWE-79"] },
      locations: [{ path: "service.js", startLine: 1 }],
      remediation: "Escape heading text.",
      provenance: { source: "local_plugin" },
    };
    let scanId: string;
    const running = Promise.withResolvers<number>();
    const observed = Promise.withResolvers<void>();
    const rejected = new Error("worker observer failed");
    const workers: unknown[] = [];
    const errors: unknown[] = [];
    let liveTokens = 0;
    const requests: ModelRequest[] = [];
    using model = loopbackModel(async (request) => {
      const index = requests.push(request);
      // The worker and its receipt must be visible before its final answer.
      if (index === 2)
        liveTokens = await Promise.race([
          Promise.all([running.promise, observed.promise]).then(
            ([tokens]) => tokens,
          ),
          delay(nativeTestTimeoutMs / 4, 0, { ref: false }),
        ]);
      if (index !== 1)
        return responseStream(index, [
          {
            type: "message",
            role: "assistant",
            id: "answer-" + index,
            content: [{ type: "output_text", text: "done" }],
          },
        ]);
      function save(
        item: typeof finding & { identity?: typeof identity },
        complete: boolean,
      ) {
        const draft = {
          scanId,
          findings: [item],
          reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
          complete,
        };
        const call =
          "tools.mcp__cs_artifacts__record_codex_security_scan_draft";
        return "text(await " + call + "(" + JSON.stringify(draft) + "));";
      }
      // The final worker revision drops the identity from its checkpoint.
      const first = { ...finding, identity, summary: "Initial observation." };
      return responseStream(
        index,
        [
          {
            type: "custom_tool_call",
            name: "exec",
            namespace: "functions",
            call_id: "draft",
            input: save(first, false) + save(finding, true),
          },
        ],
        {
          input_tokens: 100,
          input_tokens_details: { cached_tokens: 25, cache_write_tokens: 14 },
          output_tokens: 10,
          total_tokens: 110,
        },
      );
    });
    const lifecycle = [
      "register-cli-scan",
      "set-scan-thread",
      "prepare-scan-completion",
      "complete-scan",
    ];
    const commands: string[] = [];
    let supplied: unknown;
    let saved: unknown;
    await using client = new CodexSecurity(
      {
        codexOverrides: {
          model: "gpt-6.1-sol",
          openai_base_url: new URL("/v1", model.url).href,
        },
      },
      {
        ...DEFAULT_DEPENDENCIES,
        environment: {
          ...loopbackCodexEnvironment(home),
          ...environment,
          CODEX_API_KEY: "synthetic-key",
        },
        canRunDirectDeepScan: () => true,
        createOperationTelemetry: () => null,
        async runWorkbench(options, command, input) {
          const record = await runWorkbench(options, command, input);
          if (lifecycle.includes(command[0]!)) commands.push(command[0]!);
          if (command[0] === "complete-scan") {
            const cost = command.indexOf("--cost-json");
            if (cost !== -1) supplied = JSON.parse(command[cost + 1]!);
            saved = record["scan"];
          }
          return record;
        },
      },
      { surface: "sdk" },
    );
    const postScanPrompt = "Summarize the results.";
    const result = await client.run(repo, {
      mode: "deep",
      workers: 1,
      subagents: 0,
      maxDiscoveryRuns: 1,
      stopAfterNoNew: 1,
      outputDir: scanDir,
      postScanPrompt,
      onScanRegistered: (scan) => {
        scanId = scan.scanId;
      },
      onWorkerEvent: (event) => {
        workers.push(event);
        return Promise.reject(rejected);
      },
      onObserverError: (observer, error) => {
        errors.push({ observer, error });
        observed.resolve();
      },
      onCost: (value) => {
        if (value.inputTokens > 0) running.resolve(value.inputTokens);
      },
    });
    const bytes = await readFile(join(scanDir, "findings.json"));
    const sealed = JSON.parse(bytes.toString()) as typeof result.findings;
    expect(result.manifest.scan.artifacts).toContainEqual(
      expect.objectContaining({ path: "findings.json", sha256: sha256(bytes) }),
    );
    expect(sealed.findings).toHaveLength(1);
    const report = sealed.findings[0]!;
    expect(report).toMatchObject({ ...finding, identity });
    const expected = structuredClone(report);
    setFindingIdentity(result.manifest.scan, expected);
    expect(report).toEqual(expected);
    expect(result.findings.findings).toEqual(sealed.findings);
    expect(result.turnResult.finalResponse).toBe(
      await readFile(join(scanDir, "report.md"), "utf8"),
    );

    expect(commands).toEqual(lifecycle);
    expect(requests).toHaveLength(3);
    expect(liveTokens).toBe(100);
    expect(workers).toEqual([{ kind: "observed", worker: 1 }]);
    expect(errors).toEqual([{ observer: "onWorkerEvent", error: rejected }]);
    const [discovery, answer, followUp] = requests.map(
      ({ metadata }) => metadata,
    );
    const worker = discovery!.thread_id;
    const owner = result.threadId;
    expect(discovery!.codex_security_worker_role).toBe("discovery");
    expect(answer!.thread_id).toBe(worker);
    expect(worker).toBeTruthy();
    expect(owner).not.toBe(worker);
    expect(followUp!.thread_id).toBe(owner);
    const body = requests[2]!.body;
    expect(body).toContain(postScanPrompt);
    expect(body).toContain(
      "<cwd>" + JSON.stringify(scanDir).slice(1, -1) + "</cwd>",
    );

    // Draft call is 100/10, worker answer is 2/1. The follow-up is outside scan usage.
    const totals = {
      inputTokens: 102,
      cachedInputTokens: 25,
      cacheWriteInputTokens: 14,
      outputTokens: 11,
    };
    const usage = {
      ...totals,
      totalTokens: 113,
      coverage: "complete",
      threadCount: 2,
    };
    expect(supplied).toMatchObject({
      cost: totals,
      usage: {
        ...usage,
        source: "codex_runtime",
        missingThreadCount: 0,
        coverageScope: [
          ...["thread:" + owner, "thread:" + worker].sort(),
          expect.stringMatching(/^worker-attempt:.+/),
        ],
      },
    });
    expect(saved).toMatchObject({
      progress: { status: "complete" },
      cost: totals,
      usage: {
        ...usage,
        byRole: { parent: { totalTokens: 0 }, workers: { totalTokens: 113 } },
      },
    });
    expect(result.cost).toMatchObject(totals);
    expect(result.cost?.cacheWriteInputTokensReported).toBeUndefined();
  },
  nativeTestTimeoutMs,
);

test("returns the workbench's final rendering when it replaces the draft during completion", async () => {
  const { root, repo, home, scanDir, environment } = await caller();
  const workspace = join(root, "private");
  await mkdir(workspace);
  const render = "# Final workbench report\n";
  await using client = TestClient.withDependencies({
    ...scanRuntimeDependencies(home, scanDir),
    environment: { ...environment, CODEX_API_KEY: "synthetic-key" },
    canRunDirectDeepScan: () => true,
    prepareRuntime: async () => ({
      ...preparedRuntime(home),
      bootstrapWorkspace: workspace,
    }),
    createCodex: codexFactory(() => {
      throw new Error("unexpected parent turn");
    }),
    async *runDeepScan(options) {
      const env = options.codexOptions.env!;
      expect(options.pluginRoot).toBe(PLUGIN_ROOT);
      expect(env).toMatchObject({
        CODEX_SECURITY_REPOSITORY: repo,
        CODEX_SECURITY_SCAN_DIR: scanDir,
        CODEX_SECURITY_SCAN_ID: options.scanId,
      });
      const shell = env["CODEX_SECURITY_PLUGIN_ROOT"]!;
      if (process.platform === "win32") {
        expect(dirname(shell)).toBe(workspace);
        const skill = join("skills", "security-scan", "SKILL.md");
        expect(await readFile(join(shell, skill))).toEqual(
          await readFile(join(PLUGIN_ROOT, skill)),
        );
        const override = options.codexOptions.configOverrides!.find((x) =>
          x.startsWith("permissions.codex_security_scan.filesystem="),
        );
        expect(parseToml(override!)).toMatchObject({
          permissions: {
            codex_security_scan: { filesystem: { [shell]: { ".": "read" } } },
          },
        });
      } else expect(shell).toBe(PLUGIN_ROOT);
      await copyCompletedScan(root, "deep");
      yield* completedEvents("owner");
    },
    async runWorkbench(_, args, input) {
      if (args[0] === "complete-scan")
        await writeFile(join(scanDir, "report.md"), render);
      return mockWorkbench(args, input);
    },
  });
  const started = mock();
  const result = await client.run(repo, {
    mode: "deep",
    onScanStarted: started,
  });
  expect(started).toHaveBeenCalledTimes(1);
  expect(result.reportPath).toBe(join(scanDir, "report.md"));
  expect(result.turnResult.finalResponse).toBe(render);
  expect(result.toJSON()["turn"]).toMatchObject({ finalResponse: render });
});

test("Bun Deep Scans retain the parent route and managed Node configuration", async () => {
  const { root, repo: repository, home: codexHome, scanDir } = await caller();
  const inheritedTools = join(root, "operator-tools");
  await mkdir(inheritedTools);
  const runtimeEnvironment = { XDG_CACHE_HOME: join(root, "managed-cache") };
  const environment = {
    PATH: inheritedTools,
    ...runtimeEnvironment,
    CODEX_API_KEY: "synthetic-bun-scan-key",
  };
  const postScanPrompt = "Read the completed scan in a code-mode cell.";
  const followUp = mock(async (_prompt: string) => ({
    events: completedEvents("owner"),
  }));
  const codeMode = { direct_only_tool_namespaces: ["caller_tools"] };
  const parentTurn = mock(async (prompt: string) => {
    expect(prompt).toContain("start_codex_security_deep_scan");
    async function* events() {
      yield { type: "thread.started", thread_id: "owner" };
      throw new Error("parent route reached");
    }
    return { events: events() };
  });
  await using client = new TestClient(
    {
      codexOverrides: {
        model: "gpt-6.1-sol",
        model_reasoning_effort: "high",
        features: { code_mode: codeMode },
      },
    },
    {
      ...scanRuntimeDependencies(codexHome, scanDir),
      environment: {
        ...environment,
        CODEX_SECURITY_STATE_DIR: join(root, "state"),
      },
      prepareRuntime: async () => ({
        ...preparedRuntime(codexHome),
        environment,
      }),
      createCodex: (options) => {
        expect(options.env).toMatchObject(runtimeEnvironment);
        expect(options.env?.["PATH"]?.split(delimiter)).toContain(
          inheritedTools,
        );
        expect(options.config).toMatchObject({
          model: "gpt-6.1-sol",
          model_reasoning_effort: "high",
        });
        return {
          startThread: (threadOptions) => {
            expect(threadOptions.workingDirectory).toBe(scanDir);
            return { id: null, runStreamed: parentTurn };
          },
          resumeThread: (id, threadOptions) => {
            expect(id).toBe("owner");
            expect(threadOptions.workingDirectory).toBe(scanDir);
            expect(options.config?.["features"]).toMatchObject({
              code_mode: codeMode,
            });
            expect(options.configOverrides?.join("\n")).not.toContain(
              "direct_only_tool_namespaces",
            );
            return { id, runStreamed: followUp };
          },
        };
      },
      runDeepScan: async function* () {
        throw new Error("unexpected direct engine");
      },
    },
  );
  await expect(
    client.run(repository, {
      mode: "deep",
      postScanPrompt,
    }),
  ).rejects.toThrow("parent route reached");
  expect(parentTurn).toHaveBeenCalledTimes(1);
  expect(followUp).toHaveBeenCalledTimes(1);
  expect(followUp).toHaveBeenCalledWith(
    postScanPrompt,
    expect.objectContaining({ signal: expect.any(AbortSignal) }),
  );
});

test("Node runs the direct Deep Scan contracts", async () => {
  if (
    runTestInSubprocess(
      import.meta.path,
      "Node runs the direct Deep Scan contracts",
    )
  )
    return;
  const root = await temporaryDirectory();
  const source = new URL("./direct-deep-scan.test.ts", import.meta.url);
  const built = await Bun.build({
    entrypoints: [fileURLToPath(source)],
    target: "node",
    format: "esm",
    define: { "import.meta.url": JSON.stringify(source.href) },
  });
  expect(built.success).toBe(true);
  const module = join(root, "deep-scan.mjs");
  await writeFile(module, await built.outputs[0]!.text());
  await promisify(execFile)("node", ["--test", module], {
    timeout: nativeTestTimeoutMs,
    windowsHide: true,
  });
});
