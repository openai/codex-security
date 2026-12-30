import { existsSync } from "node:fs";
import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { delimiter, dirname, join } from "node:path";
import { afterEach, expect, mock, test } from "bun:test";
import { parse as parseToml } from "smol-toml";
import { setFindingIdentity, sha256 } from "./support/finding-identity.js";
import { readJson } from "./support/json.js";
import { copyCompletedScan, PLUGIN_ROOT } from "./plugin-root.js";
import { observeDeepRoute, prepareScanCaller } from "./support/scan-launch.js";
import { CodexSecurity, DEFAULT_DEPENDENCIES } from "../src/api.js";
import { codexSecurityCredentialHome, runWorkbench } from "../src/runtime.js";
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
import { useTestDirectory } from "./support/temporary-directories.js";
import {
  buildNodeModule,
  runTestInSubprocess,
} from "./support/test-subprocess.js";
import { nativeTestTimeoutMs } from "./support/native-request.js";

const temporaryDirectory = useTestDirectory(afterEach);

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
    const requests: ModelRequest[] = [];
    using model = loopbackModel((request) => {
      const index = requests.push(request);
      if (index !== 1) return responseStream(index, "done");
      // The final worker revision drops the identity from its checkpoint.
      const first = { ...finding, identity, summary: "Initial observation." };
      const reviewState = {
        surfaces: [],
        explicitExclusions: [],
        deferred: [],
      };
      const drafts = [
        { scanId, findings: [first], reviewState, complete: false },
        { scanId, findings: [finding], reviewState, complete: true },
      ];
      return responseStream(
        index,
        [
          {
            type: "custom_tool_call",
            name: "exec",
            namespace: "functions",
            call_id: "draft",
            input: `for (const draft of ${JSON.stringify(drafts)}) {
              text(await tools.mcp__cs_artifacts__record_codex_security_scan_draft(draft));
            }`,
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

    const receipts = join(
      codexSecurityCredentialHome(environment),
      "worker-usage",
      result.manifest.scan.id,
    );
    const workerFiles = (await readdir(receipts)).filter(
      (file) => file.endsWith(".json") && !file.startsWith("session-"),
    );
    expect(workerFiles).toHaveLength(1);
    const receipt = await readJson<{ attemptId: string }>(
      join(receipts, workerFiles[0]!),
    );
    expect(receipt).toMatchObject({
      kind: "discovery",
      outcome: "succeeded",
      scanId: result.manifest.scan.id,
      threadId: worker,
      usage: { input_tokens: 102, output_tokens: 11, total_tokens: 113 },
    });
    expect(workerFiles[0]).toBe(receipt.attemptId + ".json");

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
          "worker-attempt:" + receipt.attemptId,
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

test.each([undefined, false])(
  "Deep Scan uses the expected plugin and final workbench report with chaining=%p",
  async (chaining) => {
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
        if (process.platform === "win32" || chaining === false) {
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
        expect(options.prompt).not.toMatch(/chaining|chain-findings/iu);
        const mirror = "skills/security-references/assets";
        for (const root of [shell, join(shell, mirror)]) {
          expect(existsSync(join(root, "references/chain-findings.md"))).toBe(
            chaining !== false,
          );
        }
        expect(
          await readFile(join(shell, mirror, "references/core-scan.md")),
        ).toEqual(await readFile(join(shell, "references/core-scan.md")));
        for (const [file, retained] of [
          ["references/core-scan.md", "validate-scan-findings.md"],
          ["skills/finding-discovery/SKILL.md", "root_control"],
          [
            "skills/security-diff-scan/references/compact-phases.md",
            "record_codex_security_discovery_candidates",
          ],
        ] as const) {
          const workflow = await readFile(join(shell, file), "utf8");
          expect(workflow).toContain(retained);
          expect(workflow.includes("chain-findings.md")).toBe(
            chaining !== false,
          );
          if (chaining === false)
            expect(workflow).not.toMatch(
              /chaining|vulnerability chains|unmet prerequisites/iu,
            );
        }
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
      chaining,
      onScanStarted: started,
    });
    expect(started).toHaveBeenCalledTimes(1);
    expect(result.reportPath).toBe(join(scanDir, "report.md"));
    expect(result.turnResult.finalResponse).toBe(render);
    expect(result.toJSON()["turn"]).toMatchObject({ finalResponse: render });
  },
);

test("Bun Deep Scans retain the parent route and managed Node configuration", async () => {
  const paths = await caller();
  const inheritedTools = join(paths.root, "operator-tools");
  await mkdir(inheritedTools);
  const cache = join(paths.root, "managed-cache");
  const environment = {
    ...paths.environment,
    PATH: inheritedTools,
    XDG_CACHE_HOME: cache,
    CODEX_API_KEY: "synthetic-bun-scan-key",
  };
  const postScanPrompt = "Read the completed scan in a code-mode cell.";
  const model = { model: "gpt-6.1-sol", model_reasoning_effort: "high" };
  const features = {
    code_mode: { direct_only_tool_namespaces: ["caller_tools"] },
  };
  const parent = await observeDeepRoute(
    paths,
    { codexOverrides: { ...model, features } },
    {
      environment,
      prepareRuntime: async () => ({
        ...preparedRuntime(paths.home),
        environment,
      }),
    },
    { postScanPrompt },
  );
  expect(parent.route).toBe("parent");
  expect(parent.prompt).toContain("start_codex_security_deep_scan");
  expect(parent.followUps).toMatchObject([
    {
      id: "owner",
      prompt: postScanPrompt,
      turn: { signal: expect.any(AbortSignal) },
      codex: { config: { features } },
    },
  ]);
  expect(parent.followUps[0]!.codex.configOverrides?.join("\n")).not.toContain(
    "direct_only_tool_namespaces",
  );
  for (const { cwd, codex } of [parent, ...parent.followUps]) {
    expect(cwd).toBe(paths.scanDir);
    expect(codex.env?.["XDG_CACHE_HOME"]).toBe(cache);
    expect(codex.env?.["PATH"]?.split(delimiter)).toContain(inheritedTools);
    expect(codex.config).toMatchObject(model);
  }
});

test("Node runs the direct Deep Scan contracts", async () => {
  if (
    runTestInSubprocess(
      import.meta.path,
      "Node runs the direct Deep Scan contracts",
    )
  )
    return;
  const module = await buildNodeModule("tests-ts/direct-deep-scan.test.ts");
  await promisify(execFile)("node", ["--test", module], {
    timeout: nativeTestTimeoutMs,
    windowsHide: true,
  });
});
