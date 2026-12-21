import { expect, test, mock } from "bun:test";
import { main } from "../src/cli.js";
import { capture, dependencies, FakeSignals } from "./cli-fixtures.js";
import { rejecting } from "./support/errors.js";

import { createCliTest, captureCli, failingOutput } from "./support/cli-run.js";

const args = [
  "dedupe",
  "--scan",
  "latest",
  "--findings-url",
  "http://127.0.0.1:3000",
  "--json",
];

function emptyDedupeResult(scanId: string) {
  return {
    scanId,
    uniqueFindingIds: [],
    scanRepresentativeFindingIds: [],
    duplicateGroups: [],
    deduplicationStatus: "completed" as const,
  };
}

test.each(["plain", "debug", "sync", "async"] as const)(
  "preserves refused decisions and routes %s diagnostics",
  async (kind) => {
    const deps = dependencies();
    const debug = kind === "debug";
    if (debug) deps.environment["CODEX_SECURITY_LOG_LEVEL"] = "debug";
    const result = {
      scanId: "scan-example",
      uniqueFindingIds: ["finding-one", "finding-two"],
      scanRepresentativeFindingIds: ["finding-one", "finding-two"],
      duplicateGroups: [],
      deduplicationStatus: "completed_with_refusals" as const,
      refusals: [
        {
          decision: "NO_DECISION" as const,
          stage: "pair-review" as const,
          model: "gpt-5.6-sol",
          findingIds: ["finding-one", "finding-two\u001b]0;test\u0007\u009d"],
          reason: "The model refused the deduplication review.",
        },
      ],
    };
    deps.deduplicateScan = async (_id, options) => {
      options.onDiagnostic!({
        event: "review.started",
        timestamp: "synthetic-time",
        stage: "screening",
        model: "synthetic-model",
        effort: "medium",
      });
      options.onDiagnostic!({
        event: "review.warning",
        timestamp: "synthetic-time",
        details: {
          method: "configWarning",
          message: "Provider warning: Bearer synthetic-key",
        },
      });
      options.onDiagnostic!({
        event: "review.event",
        timestamp: "synthetic-time",
        details: {
          method: "item/completed",
          threadId: "thread-example",
          turnId: "turn-example",
          item: {
            id: "command-example",
            exitCode: 7,
            aggregatedOutput: "Command failed",
          },
        },
      });
      return result;
    };
    const stdout = capture();
    const stderr =
      kind === "sync" || kind === "async" ? failingOutput(kind) : capture();
    expect(await main(args, stdout.stream, stderr.stream, deps)).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(result);
    expect(stdout.text()).not.toContain("\u009d");
    if ("check" in stderr) return await stderr.check();
    expect(stderr.text()).toContain("review.started");
    expect(stderr.text()).toContain("synthetic-model");
    expect(stderr.text()).toContain("Provider warning: Bearer synthetic-key");
    expect(stderr.text().includes("thread-example")).toBe(debug);
    expect(stderr.text().includes("Command failed")).toBe(debug);
    expect(stderr.text()).toContain("pair-review refused by gpt-5.6-sol");
    expect(stderr.text()).toContain("finding-one, finding-two ]0;test  ");
    expect(stderr.text()).toContain("No decision was made");
    expect(stderr.text()).toContain("kept separate");
  },
);

test("escapes filtered TOON strings without changing the selected token window", async () => {
  const scanId = 'a\\name\u009d, "b": c and more words past the limit';
  const deps = dependencies();
  deps.deduplicateScan = async () => emptyDedupeResult(scanId);
  const args = ["dedupe", "--scan", "latest"];
  for (const view of [
    ["--filter-output=scanId"],
    ["--filter-output=.scanId", "--format=toon", "--token-limit=100"],
  ]) {
    const cli = createCliTest(main);
    expect(await cli.runCli([...args, ...view], deps)).toBe(0);
    expect(cli.stdout.text()).not.toContain("\u009d");
    expect(JSON.parse(cli.stdout.text())).toBe(scanId);
  }
  const page = createCliTest(main);
  expect(
    await page.runCli(
      [...args, "--filter-output=scanId", "--token-limit=5"],
      deps,
    ),
  ).toBe(0);
  expect(page.stdout.text()).toStartWith("a\\name\\u009d");
  expect(page.stdout.text()).toContain("[truncated:");
  expect(page.stdout.text()).not.toContain("past the limit");
});

test("resolves a saved workflow and passes explicit service, scope and concurrency to deduplication", async () => {
  const onWorkbench = mock((_args: readonly string[], _input?: string) => ({
    workflow: {
      id: "workflow-example",
      scanId: "exact-scan",
      scanDir: "/synthetic/artifacts",
    },
  }));
  const deps = dependencies({ onWorkbench });
  const deduplicate = mock<NonNullable<typeof deps.deduplicateScan>>(
    async (id) => emptyDedupeResult(id),
  );
  deps.deduplicateScan = deduplicate;
  const url = "http://localhost:3000";
  const cli = createCliTest(main);
  expect(
    await cli.runCli(
      [
        "dedupe",
        "--workflowId",
        "workflow-example",
        "--findingsUrl",
        url,
        "--concurrency=1",
        "--all-repositories",
        "--json",
      ],
      deps,
    ),
    cli.stderr.text(),
  ).toBe(0);
  expect(onWorkbench.mock.calls[0]?.[0]).toEqual(["finding-workflow"]);
  expect(JSON.parse(onWorkbench.mock.calls[0]![1]!)).toEqual({
    id: "workflow-example",
    action: "get",
  });
  const [id, options, settings] = deduplicate.mock.lastCall!;
  expect(id).toBe("exact-scan");
  expect(options).toMatchObject({
    workflowId: "workflow-example",
    findingsUrl: url,
    concurrency: 1,
    allRepositories: true,
  });
  expect(settings).toMatchObject({
    runWorkbench: deps.runWorkbench,
    surface: "cli",
  });
  expect(JSON.parse(cli.stdout.text()).scanId).toBe("exact-scan");

  const explicit = createCliTest(main);
  const view = ["--format=toon", "--filter-output=scanId", "--token-limit=10"];
  expect(
    await explicit.runCli(
      ["dedupe", "--scan", "latest", "--workflow-id", "selected", ...view],
      deps,
    ),
    explicit.stderr.text(),
  ).toBe(0);
  const [selector, defaults] = deduplicate.mock.lastCall!;
  expect(selector).toBe("latest");
  expect(explicit.stdout.text()).toBe("latest\n");
  expect(defaults.findingsUrl).toBeUndefined();
  expect(defaults).toMatchObject({
    allRepositories: false,
    concurrency: 8,
    workflowId: "selected",
  });
  expect(onWorkbench).toHaveBeenCalledTimes(1);
});

test.each(["0", "1.5", "NaN", "9007199254740992"])(
  "dedupe rejects invalid concurrency %s before calling the SDK",
  async (value) => {
    const deps = dependencies();
    const deduplicateScan = mock(
      rejecting("Invalid concurrency must not reach the SDK"),
    );
    deps.deduplicateScan = deduplicateScan;
    const stderr = captureCli(main, "stderr");
    expect(await stderr.run([...args, "--concurrency", value], deps)).toBe(2);
    expect(stderr.text()).toContain("concurrency");
    expect(deduplicateScan).not.toHaveBeenCalled();
  },
);

test("dedupe requires a value for concurrency", async () => {
  const stderr = captureCli(main, "stderr");
  expect(await stderr.run([...args, "--concurrency"], dependencies())).toBe(2);
  expect(stderr.text()).toContain("Missing value for flag: --concurrency");
});

test("reports failures before and during deduplication in full output", async () => {
  const deps = dependencies();
  const deduplicate = mock(rejecting("Finding has not been indexed"));
  deps.deduplicateScan = deduplicate;
  for (const [flags, message, calls] of [
    [
      ["dedupe", "--json"],
      "Deduplication requires --scan or --workflow-id.",
      0,
    ],
    [args, "Finding has not been indexed", 1],
  ] as const) {
    const cli = createCliTest(main);
    expect(await cli.runCli([...flags, "--full-output"], deps)).toBe(2);
    expect(JSON.parse(cli.stdout.text())).toMatchObject({
      ok: false,
      error: { message },
    });
    expect(cli.stderr.text()).toContain(message);
    expect(deduplicate).toHaveBeenCalledTimes(calls);
  }
  const cli = createCliTest(main);
  expect(await cli.runCli(args, deps)).toBe(2);
  expect(cli.stdout.text()).toBe("");
  expect(cli.stderr.text()).toContain("Finding has not been indexed");
});

const local = ["dedupe", "--scan", "latest"];
const saved = "Completed local preparation is saved for retry.";
test.each([
  ["SIGINT", 130, [...local, "--json"], saved],
  [
    "SIGTERM",
    143,
    [...args, "--full-output"],
    "Remote writes may have completed.",
  ],
  ["SIGINT", 130, [...local, "--format", "jsonl", "--full-output"], saved],
] as const)(
  "preserves cancellation on %s for %j, %j",
  async (signal, code, argv, diagnostic) => {
    const signals = new FakeSignals();
    const deps = dependencies({ signals });
    let received: AbortSignal | undefined;
    deps.deduplicateScan = async (_id, options) => {
      received = options.signal;
      signals.emit(signal);
      received?.throwIfAborted();
      return emptyDedupeResult("scan");
    };
    const cli = createCliTest(main);
    expect(await cli.runCli([...argv], deps)).toBe(code);
    expect(received?.reason).toBe(signal);
    expect(cli.stdout.text()).toBe("");
    expect(cli.stderr.text()).toBe(
      `codex-security: Deduplication canceled. ${diagnostic}\n`,
    );
    expect(signals.listeners.get("SIGINT")?.size).toBe(0);
    expect(signals.listeners.get("SIGTERM")?.size).toBe(0);
  },
);
