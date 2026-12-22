import stringWidth from "string-width";
import { rm, mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { setImmediate } from "node:timers/promises";
import { stripVTControlCharacters } from "node:util";
import { afterEach, describe, expect, test, mock } from "bun:test";
import { main } from "../src/cli.js";
import type { JsonObject } from "../src/index.js";
import {
  publishScanInternal,
  checkScanPublicationInternal,
} from "../src/publish.js";
import { ContractValidationError } from "../src/errors.js";
import { copyCompletedScan } from "./plugin-root.js";
import { publishScanToCustomInternal } from "../src/custom-publish.js";
import { rejecting } from "./support/errors.js";
import { capture, dependencies, FakeSignals } from "./cli-fixtures.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { fail } from "./support/errors.js";
import {
  failingOutput,
  selectionPrompt,
  createCliTest,
  captureCli,
} from "./support/cli-run.js";

const DESTINATION_OPTIONS = [
  "--to",
  "linear",
  "--linear-team",
  "team-from-flags",
  "--linear-project",
  "project-from-flags",
] as const;

function linearPublishArgs(...args: string[]) {
  return ["publish", "scan", "completed-scan", ...DESTINATION_OPTIONS, ...args];
}

const publicationDirectory = useTestDirectory(
  afterEach,
  "codex-security-cli-publication-",
  false,
);

test.each(["issues[0,1].title", "scanId,.dryRun"])(
  "rejects preview-only filter %s before publishing to Linear",
  async (filter) => {
    const cli = createCliTest(main);
    const deps = dependencies();
    deps.publishScan = mock(rejecting("must not publish"));
    expect(
      await cli.runCli(
        linearPublishArgs("--json", "--filter-output=" + filter),
        deps,
      ),
    ).toBe(2);
    expect(cli.stderr.text()).toContain("--dry-run");
    expect(deps.publishScan).not.toHaveBeenCalled();
  },
);

const CUSTOM_DESTINATION = [
  "--to",
  "custom",
  "--findings-url",
  "http://localhost:3000",
];
const SCAN_ID = "scan_example_001";

test.each([
  [
    "--to",
    ["publish", "scan", "completed-scan", "--to=cloud", ...DESTINATION_OPTIONS],
  ],
  ["--linear-team", linearPublishArgs("--linearTeam=other")],
  ["--dry-run", linearPublishArgs("--dry-run", "--no-dry-run")],
  ["--dry-run", linearPublishArgs("--dry-run=false", "--dry-run")],
  [
    "--repository",
    ["publish", "findings", "input.json", "--repository=a", "--repository=b"],
  ],
  ["--yes", ["import", "sonar", "input.json", "--yes", "--no-yes"]],
] as const)("rejects conflicting %s before publication", async (flag, args) => {
  const deps = dependencies();
  const publish = mock(async () => publicationResult());
  deps.publishScan = publish;
  const { runCli, stderr } = createCliTest(main);
  expect(await runCli([...args], deps)).toBe(2);
  expect(publish).not.toHaveBeenCalled();
  expect(stderr.text()).toContain(`Conflicting values for ${flag}`);
});

test("negating a finding selector cannot erase earlier selections", async () => {
  const deps = dependencies();
  const publish = mock(async () => publicationResult());
  deps.publishScan = publish;
  const { runCli, stderr } = createCliTest(main);
  expect(
    await runCli(
      linearPublishArgs(
        "--finding-id=one",
        "--no-finding-id",
        "--finding-id=two",
      ),
      deps,
    ),
  ).toBe(2);
  expect(publish).not.toHaveBeenCalled();
  expect(stderr.text()).toContain("--finding-id cannot be negated");
});

test("keeps identical publication flags and repeated finding selectors", async () => {
  const deps = dependencies();
  const publish = mock(async () => publicationResult());
  deps.publishScan = publish;
  const { runCli } = createCliTest(main);
  expect(
    await runCli(
      [
        "publish",
        "scan",
        ...DESTINATION_OPTIONS,
        "--to=linear",
        "--no-dry-run",
        "--dry-run=false",
        "--finding-id",
        "one",
        "--finding-id",
        "two",
        "--",
        "--dry-run",
      ],
      deps,
    ),
  ).toBe(0);
  expect(publish).toHaveBeenCalledWith(
    expect.stringContaining("--dry-run"),
    expect.objectContaining({ dryRun: false, findingIds: ["one", "two"] }),
  );
});

test.each(["linear", "custom", "cloud"] as const)(
  "previews the selected %s scan only when its sealed identity matches history",
  async (destination) => {
    const root = await publicationDirectory();
    const scanDir = await copyCompletedScan(root);
    const scan = {
      scanId: "stale-scan",
      scanDir,
      progress: { status: "complete" },
    };
    const deps = dependencies({ onWorkbench: () => ({ scan }) });
    deps.publishScan = (directory, options) =>
      publishScanInternal(directory, options, {
        environment: { CODEX_SECURITY_STATE_DIR: join(root, "state") },
        preparePublicationStore: rejecting("preview must not publish"),
      });
    deps.publishScanToCustom = (directory, options) =>
      publishScanToCustomInternal(directory, options, {
        fetch: rejecting("preview must not publish"),
      });
    const flags = {
      linear: DESTINATION_OPTIONS,
      custom: CUSTOM_DESTINATION,
      cloud: ["--to", "cloud"],
    }[destination];
    deps.cloudFetch = rejecting("preview must not publish");
    const args = () => [
      "publish",
      "scan",
      "--scan",
      scan.scanId,
      ...flags,
      "--dry-run",
      "--json",
    ];
    const failure = createCliTest(main);
    expect(await failure.runCli(args(), deps)).toBe(2);
    expect(failure.stderr.text()).toContain(
      "do not match selected scan stale-scan",
    );
    expect(failure.stdout.text()).toBe("");
    scan.scanId = SCAN_ID;
    const { runCli, stdout, stderr } = createCliTest(main, { stderr: true });
    expect(await runCli(args(), deps), stderr.text()).toBe(0);
    const preview = JSON.parse(stdout.text());
    expect(preview).toMatchObject({ scanId: SCAN_ID, dryRun: true });
    const issues = destination === "linear" ? preview.issues : preview.findings;
    expect(issues).toHaveLength(1);
    expect(issues[0]).toMatchObject({
      findingId: "csf_852f90d6e1177502ff113d4a",
      title: expect.stringContaining("Unsafe archive extraction"),
    });
    expect(stderr.text()).toBe("");
  },
);

test("stops before publication if a signal arrives with a picker result", async () => {
  const scanDir = await publicationDirectory();
  const signals = new FakeSignals();
  const deps = dependencies({
    signals,
    onWorkbench: () => ({
      scans: [{ scanId: "chosen", scanDir, progress: { status: "complete" } }],
    }),
  });
  const submit = mock(rejecting("unexpected publication"));
  deps.publishScanToCustom = submit;
  let aborted: AbortSignal | undefined;
  deps.publishPrompt = selectionPrompt(
    async (_, choices, _presentation, signal) => {
      aborted = signal;
      signals.emit("SIGINT");
      return choices[0]!.value;
    },
  );
  const { runCli, stdout } = createCliTest(main);
  expect(await runCli(["publish", "scan", ...CUSTOM_DESTINATION], deps)).toBe(
    130,
  );
  expect(aborted?.aborted).toBe(true);
  expect(submit).not.toHaveBeenCalled();
  expect(stdout.text()).toBe("");
});

test("prints completed publication when an interrupt arrives with its result", async () => {
  const signals = new FakeSignals();
  const deps = dependencies({ signals });
  deps.publishScan = async () => {
    signals.emit("SIGINT");
    return publicationResult();
  };
  const { runCli, stdout } = createCliTest(main);
  expect(await runCli(linearPublishArgs("--json"), deps)).toBe(0);
  expect(JSON.parse(stdout.text())).toEqual(publicationResult());
});

async function publicationScanDirectories(count: number): Promise<string[]> {
  const root = await publicationDirectory("codex-security-publish-picker-");
  return Promise.all(
    Array.from({ length: count }, async (_, index) => {
      const directory = join(root, `scan-${index}`);
      await mkdir(directory, { mode: 0o700 });
      return directory;
    }),
  );
}

function publicationResult(
  failed: { findingId: string; error: string }[] = [],
) {
  const created = [
    {
      findingId: "finding-1",
      occurrenceId: "occurrence-1",
      issueIdentifier: "SEC-123",
      url: "https://linear.app/example/issue/SEC-123",
    },
  ];
  return {
    scanId: "scan-123",
    uploadId: "scan-123",
    destination: {
      type: "linear" as const,
      teamId: "team-from-flags",
      projectId: "project-from-flags",
    },
    created,
    failed,
    counts: {
      findings: created.length + failed.length,
      created: created.length,
      failed: failed.length,
    },
  };
}

test("retains failed issue totals with a scalar output filter", async () => {
  const { runCli, stdout } = createCliTest(main);
  const deps = dependencies();
  deps.publishScan = async () =>
    publicationResult([
      { findingId: "second", error: "Issue creation failed" },
    ]);
  expect(
    await runCli(
      linearPublishArgs("--json", "--full-output", "--filter-output=scanId"),
      deps,
    ),
  ).toBe(2);
  const envelope = JSON.parse(stdout.text());
  expect(envelope).toMatchObject({
    ok: false,
    data: { scanId: "scan-123", counts: { created: 1, failed: 1 } },
    error: { code: "PUBLICATION_FAILED" },
  });
  expect(envelope.data).not.toHaveProperty("created");
});

describe("optional publication diagnostics", () => {
  test.each([
    ["scan", "sync", undefined, 2],
    ["scan", "sync", "SIGINT", 130],
    ["check", "sync", undefined, 2],
    ["check", "async", "SIGTERM", 143],
  ] as const)(
    "preserves %s failure on %s output failure with signal %p",
    async (command, kind, signal, code) => {
      const signals = new FakeSignals();
      const deps = dependencies({ signals });
      const fail = async () => {
        if (signal) signals.emit(signal);
        throw new Error("Publication failed");
      };
      deps.publishScan = fail;
      deps.checkScanPublication = fail;
      const stdout = capture();
      const stderr = failingOutput(kind);
      expect(
        await main(
          [
            "publish",
            command,
            "completed-scan",
            ...DESTINATION_OPTIONS,
            "--json",
          ],
          stdout.stream,
          stderr.stream,
          deps,
        ),
      ).toBe(code);
      await stderr.check();
      expect(stdout.text()).toBe("");
      expect(signals.listeners.get("SIGINT")?.size).toBe(0);
      expect(signals.listeners.get("SIGTERM")?.size).toBe(0);
    },
  );

  test.each([
    ["sync", true],
    ["async", false],
  ] as const)(
    "retains the receipt on %s warning failure (partial %p)",
    async (kind, partial) => {
      const receipt = {
        ...publicationResult(
          partial
            ? [{ findingId: "second", error: "Issue creation failed" }]
            : [],
        ),
        warnings: ["Receipt storage failed."],
      };
      const deps = dependencies();
      deps.publishScan = async () => receipt;
      const stdout = capture();
      const stderr = failingOutput(kind);
      expect(
        await main(
          linearPublishArgs("--json"),
          stdout.stream,
          stderr.stream,
          deps,
        ),
      ).toBe(partial ? 2 : 0);
      await stderr.check();
      expect(JSON.parse(stdout.text())).toEqual(receipt);
    },
  );

  test("preserves cancellation when a custom result arrives before its diagnostic throws", async () => {
    const signals = new FakeSignals();
    const deps = dependencies({ signals });
    let signal: AbortSignal | undefined;
    deps.publishScanToCustom = async (directory, options) => {
      expect(directory).toBe(resolve(deps.currentDirectory(), "external-scan"));
      expect(options.expectedScanId).toBeUndefined();
      signal = options.signal;
      signals.emit("SIGINT");
      return {
        scanId: "scan",
        repositoryId: "repo",
        findingIds: [],
        findingCount: 0,
      };
    };
    const stdout = capture();
    const stderr = failingOutput("sync");
    expect(
      await main(
        ["publish", "scan", "external-scan", ...CUSTOM_DESTINATION, "--json"],
        stdout.stream,
        stderr.stream,
        deps,
      ),
    ).toBe(130);
    await stderr.check();
    expect(signal?.aborted).toBe(true);
    expect(stdout.text()).toBe("");
    expect(signals.listeners.get("SIGINT")?.size).toBe(0);
  });

  test.each(["sync", "async"] as const)(
    "fails on a %s failure writing required output",
    async (kind) => {
      const deps = dependencies();
      deps.publishScan = async () => publicationResult();
      const stdout = failingOutput(kind);
      const stderr = capture();
      expect(
        await main(
          linearPublishArgs("--json"),
          stdout.stream,
          stderr.stream,
          deps,
        ),
      ).toBe(2);
      await stdout.check();
      expect(stderr.text()).toContain("Output stream failed.");
    },
  );
});

describe("publish scan to custom", () => {
  test("uses a workflow's exact scan without changing the publication receipt", async () => {
    const scanDir = await publicationDirectory();
    const deps = dependencies({
      onWorkbench: (args) => {
        expect(args).toEqual(["finding-workflow"]);
        return {
          workflow: {
            id: "publication-workflow",
            scanId: "exact-scan",
            scanDir,
          },
        };
      },
    });
    const receipt = {
      scanId: "exact-scan",
      repositoryId: "repository",
      findingIds: ["finding"],
      findingCount: 1,
    };
    deps.publishScanToCustom = async (directory, options) => {
      expect(directory).toBe(scanDir);
      expect(options.workflowId).toBe("publication-workflow");
      expect(options.expectedScanId).toBe("exact-scan");
      return receipt;
    };
    const stdout = captureCli(main, "stdout");
    expect(
      await stdout.run(
        [
          "publish",
          "scan",
          "--workflow-id",
          "publication-workflow",
          ...CUSTOM_DESTINATION,
          "--json",
        ],
        deps,
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(receipt);
  });
  test("identifies an invalid custom destination URL in JSON", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);
    const deps = dependencies();
    deps.publishScanToCustom = async () => fail("must not publish");
    expect(
      await runCli(
        [
          "publish",
          "scan",
          "completed-scan",
          "--to",
          "custom",
          "--findings-url",
          "not-a-url",
          "--json",
        ],
        deps,
      ),
    ).toBe(2);
    expect(stderr.text()).toContain("--findings-url");
    expect(JSON.parse(stdout.text())).toMatchObject({
      code: "VALIDATION_ERROR",
      message: "Invalid value for --findings-url: Invalid URL",
      fieldErrors: [{ path: "findingsUrl" }],
    });
  });
});

describe("publish check", () => {
  test("escapes contract property controls at the CLI boundary without changing the SDK error", async () => {
    const scanDir = await copyCompletedScan(await publicationDirectory());
    const file = join(scanDir, "findings.json");
    const finding = JSON.parse(await readFile(file, "utf8"));
    const key =
      "source\u009b2J\u009dtitle\u009c\u0085\u2028\u2029 café token=SYNTHETIC_VALUE";
    finding.extensions = { [key]: Number.MAX_SAFE_INTEGER + 1 };
    await writeFile(file, JSON.stringify(finding));
    const { stdout, stderr, runCli } = createCliTest(main);
    const deps = dependencies();
    let sdkError: unknown;
    deps.checkScanPublication = async (directory, options) => {
      try {
        return await checkScanPublicationInternal(directory, options, {
          environment: { CODEX_SECURITY_LINEAR_API_KEY: "" },
          inspectPublicationStore: async () =>
            fail("Invalid artifacts must not reach history."),
          linearClient: () => fail("Invalid artifacts must not reach Linear."),
        });
      } catch (error) {
        sdkError = error;
        throw error;
      }
    };
    deps.publishScan = async () => fail("Check must not publish.");
    expect(
      await runCli(
        ["publish", "check", scanDir, ...DESTINATION_OPTIONS, "--json"],
        deps,
      ),
    ).toBe(2);
    expect(sdkError).toBeInstanceOf(ContractValidationError);
    expect((sdkError as Error).message).toContain(key);
    expect((sdkError as Error).message).toContain(
      "unsafe integer-valued JSON numbers",
    );
    expect(stderr.text()).not.toMatch(
      /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u2028\u2029]/u,
    );
    expect(stderr.text()).toContain("source 2J title");
    expect(stderr.text()).toContain("café token=SYNTHETIC_VALUE");
    expect(stderr.text()).toContain("unsafe integer-valued JSON numbers");
    expect(stdout.text().trim()).toBe("");
  });

  test("preserves line breaks while escaping controls in publication-check errors", async () => {
    const message =
      "First café token=SYNTHETIC_VALUE\u001b[2J\r\nSecond 日本語\u009b2J\tend";
    const deps = dependencies();
    deps.checkScanPublication = async (directory) => {
      expect(directory).toBe(join(homedir(), "completed-scan"));
      throw new Error(message);
    };
    const { stdout, stderr, runCli } = createCliTest(main);
    expect(
      await runCli(
        [
          "publish",
          "check",
          "~/completed-scan",
          ...DESTINATION_OPTIONS,
          "--json",
        ],
        deps,
      ),
    ).toBe(2);
    expect(stderr.text()).toContain(
      "First café token=SYNTHETIC_VALUE [2J \nSecond 日本語 2J end\n",
    );
    expect(stderr.text()).not.toMatch(/[\u001b\u009b\r\t]/u);
    expect(stdout.text().trim()).toBe("");
  });

  test("waits for read-only publication cleanup on terminal signals", async () => {
    for (const [command, signal, expectedCode] of [
      [["check"], "SIGINT", 130],
      [["scan", "--dry-run", "--skip-existing"], "SIGTERM", 143],
    ] as const) {
      const { stdout, stderr, runCli } = createCliTest(main);

      const signals = new FakeSignals();
      const deps = dependencies({
        signals,
        environment: { CODEX_SECURITY_LINEAR_API_KEY: "synthetic-key" },
      });
      let now = 0;
      const forceExit = mock();
      deps.now = () => now;
      deps.forceExit = forceExit;
      const operationStarted = Promise.withResolvers<void>();
      const cleanup = Promise.withResolvers<void>();
      const operation = async (
        _directory: string,
        options: { signal?: AbortSignal },
      ): Promise<never> => {
        expect(options.signal).toBeInstanceOf(AbortSignal);
        operationStarted.resolve();
        await cleanup.promise;
        expect(options.signal?.reason).toBe(signal);
        options.signal!.throwIfAborted();
        throw new Error("Expected cancellation.");
      };
      deps.publishScan = operation;
      deps.checkScanPublication = operation;
      const observeFinished = mock((status: number) => {
        return status;
      });
      const running = runCli(
        [
          "publish",
          command[0]!,
          "completed-scan",
          ...command.slice(1),
          ...DESTINATION_OPTIONS,
          "--json",
        ],
        deps,
      ).then(observeFinished);
      await operationStarted.promise;
      signals.emit(signal);
      expect(observeFinished).not.toHaveBeenCalled();
      now = 500;
      signals.emit(signal);
      expect(forceExit).not.toHaveBeenCalled();
      cleanup.resolve();
      expect(await running).toBe(expectedCode);
      expect(stdout.text()).toBe("");
      expect(stderr.text()).toContain(
        signal === "SIGINT" ? "canceled by Ctrl-C" : "terminated by SIGTERM",
      );
      expect(signals.listeners.get("SIGINT")?.size).toBe(0);
      expect(signals.listeners.get("SIGTERM")?.size).toBe(0);
    }
  });
});

describe("publish scan", () => {
  test.each(["SIGINT", "SIGTERM"] as const)(
    "restores the terminal before aborting and waits for Linear recovery until a later %s",
    async (later) => {
      const { runCli, stdout, stderr } = createCliTest(main, { stderr: true });
      const signals = new FakeSignals();
      const deps = dependencies({
        signals,
        environment: { CODEX_SECURITY_LINEAR_API_KEY: "key" },
      });
      const started = Promise.withResolvers<void>();
      const recover = Promise.withResolvers<void>();
      const reset = "\u001b[?25h\u001b[?1049l";
      const completion = mock((status: number) => status);
      let atAbort = "",
        now = 0;
      const forced: string[] = [];
      deps.now = () => now;
      deps.terminatePublishers = () => {
        forced.push("terminated");
      };
      deps.forceExit = (signal) => {
        expect(signals.listeners.get(signal)?.size).toBe(0);
        forced.push(signal);
      };
      deps.publishScan = async (_dir, { signal, onProgress }) => {
        signal!.addEventListener("abort", () => {
          atAbort = stderr.text();
        });
        onProgress?.({ type: "started", scanId: "scan", total: 1 });
        started.resolve();
        await recover.promise;
        throw new Error("Recover the handoff before retrying.");
      };

      const result = runCli(linearPublishArgs("--json"), deps).then(completion);
      await started.promise;
      signals.emit("SIGINT");
      await setImmediate();
      expect(atAbort).toContain(reset);
      expect(stderr.text()).not.toContain("Publication canceled");
      expect(completion).not.toHaveBeenCalled();
      now = 499;
      signals.emit("SIGINT");
      expect(forced).toEqual([]);
      if (later === "SIGINT") now = 500;
      signals.emit(later);
      expect(forced).toEqual(["terminated", later]);
      expect(stderr.text()).toContain("reconcile retained Linear");
      recover.resolve();
      expect(await result).toBe(130);
      expect(stderr.text()).toContain("Publication canceled by Ctrl-C.");
      expect(stderr.text()).toContain("Recover the handoff before retrying.");
      expect(stdout.text()).toBe("");
      expect(signals.listeners.get("SIGINT")?.size).toBe(0);
      expect(signals.listeners.get("SIGTERM")?.size).toBe(0);
    },
  );

  test("emits sanitized warnings after restoring the terminal, preserving partial results", async () => {
    const result = {
      ...publicationResult([
        { findingId: "private-id", error: "Private failure details" },
      ]),
      warnings: [
        "Receipt storage failed.\n\u001B[31mDo not retry publication.\u0007",
        "token=SYNTHETIC_VALUE",
      ],
    };
    result.counts.failed = 100;
    const deps = dependencies();
    deps.publishScan = async () => result;
    const message =
      "codex-security: Receipt storage failed.  [31mDo not retry publication. \ncodex-security: token=SYNTHETIC_VALUE\n";

    const human = createCliTest(main, { stderr: true });
    expect(await human.runCli(linearPublishArgs(), deps)).toBe(2);
    const restored = human.stderr
      .text()
      .lastIndexOf("\u001b[?25h\u001b[?1049l");
    expect(restored).toBeGreaterThan(-1);
    expect(human.stderr.text().indexOf(message)).toBeGreaterThan(restored);
    expect(human.stdout.text()).toBe(
      "! Linear publication completed with failures\n\n" +
        "  SEC-123  https://linear.app/example/issue/SEC-123\n\n" +
        "1 total issue created\n1 total issue failed\n",
    );
    const json = createCliTest(main);
    expect(await json.runCli(linearPublishArgs("--json"), deps)).toBe(2);
    expect(json.stderr.text()).toBe(message);
    expect(JSON.parse(json.stdout.text())).toEqual(result);
  });

  test("lists at most five persisted issues with sanitized identifiers, safe links and actual totals", async () => {
    const initial = publicationResult();
    const safe = "https://app.linear.app/example/issue/SEC-401";
    for (const extra of [false, true]) {
      const rows = [
        [
          "\u001B[31mSEC-400\u001B[0m\nsafe\u009F",
          extra ? undefined : "http://linear.app/issue/SEC-400",
        ],
        ["SEC-401", safe],
        [
          "SEC-402",
          extra
            ? "https://linear.app/SEC-402#private"
            : "https://user:PRIVATE_PASSWORD@linear.app/issue/SEC-402",
        ],
        [
          "SEC-403",
          extra
            ? "https://linear.app/issue/SEC-403\nprivate"
            : "https://linear.app/issue/SEC-403?token=PRIVATE_TOKEN",
        ],
        ["SEC-404", "https://fake-linear.app/issue/SEC-404"],
      ] as const;
      const created = rows.map(([issueIdentifier, url], index) => ({
        findingId: `finding-${index + 2}`,
        occurrenceId: `occurrence-${index + 2}`,
        issueIdentifier,
        ...(url ? { url } : {}),
      }));
      const deps = dependencies();
      deps.publishScan = async () => ({
        ...initial,
        created: extra ? [...created, ...initial.created] : created,
        counts: { findings: 999, created: 999, failed: 999 },
      });
      const { runCli, stdout, stderr } = createCliTest(main);
      expect(await runCli(linearPublishArgs(), deps)).toBe(0);
      expect(stderr.text()).toBe("");
      expect(stdout.text().split("\n")).toEqual([
        "✓ Linear publication complete",
        "",
        "  SEC-400 safe",
        "  SEC-401  " + safe,
        "  SEC-402",
        "  SEC-403",
        "  SEC-404",
        ...(extra ? ["  ..."] : []),
        "",
        extra ? "6 total issues created" : "5 total issues created",
        "0 total issues failed",
        "",
      ]);
    }
  });

  test("colors publication headings only for color-enabled stdout terminals", async () => {
    const scenarios = [
      { interactive: false, environment: {}, color: false },
      { interactive: true, environment: {}, color: true },
      { interactive: true, environment: { NO_COLOR: "1" }, color: false },
      { interactive: true, environment: { TERM: "dumb" }, color: false },
    ] as const;

    for (const scenario of scenarios) {
      const { stdout, runCli } = createCliTest(main, {
        stdout: scenario.interactive,
      });

      const deps = dependencies({ environment: scenario.environment });
      deps.publishScan = async () => publicationResult();

      expect(await runCli(linearPublishArgs(), deps)).toBe(0);
      expect(stripVTControlCharacters(stdout.text())).toContain(
        "✓ Linear publication complete\n",
      );
      if (scenario.color) {
        expect(stdout.text()).toContain("\u001B[32m✓\u001B[39m");
        expect(stdout.text()).toContain(
          "\u001B[1mLinear publication complete\u001B[22m",
        );
      } else {
        expect(stdout.text()).not.toContain("\u001B");
      }
    }
  });

  test("honors explicit publication formats and omits progress during dry runs", async () => {
    const deps = dependencies();
    deps.publishScan = async (_, options) => {
      if (options.dryRun) {
        expect(options.onProgress).toBeUndefined();
        const issue = {
          findingId: "finding-1",
          occurrenceId: "occurrence-1",
          title: "before\u009d0;test\u009cafter",
          description: "Preview",
        };
        return { ...publicationResult(), dryRun: true, issues: [issue] };
      }
      return publicationResult();
    };
    for (const args of [
      ["--format", "toon"],
      ["--full-output"],
      ["--dry-run"],
    ]) {
      const stdout = captureCli(main, "stdout");
      expect(await stdout.run(linearPublishArgs(...args), deps)).toBe(0);
      expect(stdout.text()).toContain("scanId: scan-123");
      if (args[0] === "--dry-run") {
        expect(stdout.text()).toContain("dryRun: true");
        expect(stdout.text()).toContain('"before\\u009d0;test\\u009cafter"');
      }
    }
  });

  test("offers only existing completed scans across repositories, using the selected directory and ID", async () => {
    const root = await publicationDirectory();
    const first = join(root, "first");
    const second = join(root, "selected");
    await mkdir(first);
    await mkdir(second);
    await writeFile(join(root, "replaced"), "not a directory");
    await symlink(
      first,
      join(root, "linked"),
      process.platform === "win32" ? "junction" : "dir",
    );
    const complete = { status: "complete" };
    const firstId = "11111111-2222-3333-4444-555555abc123";
    const selectedId = "prefix-\u001B[31m\u0007def456";
    const deps = dependencies({
      currentDirectory: root,
      onWorkbench: (args): JsonObject => {
        expect(args).toEqual(["list-scans", "--status", "complete"]);
        return {
          scans: [
            ...["missing", "linked", "replaced"].map((scanDir) => ({
              scanDir,
              scanId: scanDir,
              targetSummary: "unavailable-repository",
              progress: complete,
            })),
            {
              scanId: "running",
              scanDir: root,
              progress: { status: "running" },
            },
            {
              scanId: firstId,
              scanDir: first,
              targetPath: join(root, "project"),
              findingCount: 1,
              completedAt: "2026-08-15T01:05:00Z",
              progress: complete,
            },
            {
              scanId: selectedId,
              scanDir: "selected",
              targetSummary: "payments\u001b[2J-api\u0007\nservice\u0008",
              findingCount: 3,
              updatedAt: "2026-08-15T02:15:00Z",
              progress: complete,
            },
          ],
        };
      },
    });
    deps.now = () => Date.parse("2026-08-15T02:17:00Z");
    deps.publishPrompt = selectionPrompt(
      async (message, choices, presentation) => {
        expect(message).toBe("Which completed scan would you like to publish?");
        expect(presentation?.header).toContain("SCAN ID");
        expect<string[]>(choices.map(({ value }) => value)).toEqual([
          firstId,
          selectedId,
        ]);
        const labels = choices.map(({ label }) =>
          stripVTControlCharacters(label).replace(/ +/gu, " "),
        );
        expect(labels).toEqual([
          "project 1 finding 1 hour ago ...abc123",
          "payments-api service 3 findings 2 minutes ago ...def456",
        ]);
        expect(choices[1]!.label).not.toMatch(
          /\u001b\[(?:2J|31m)|[\u0007\u0008]/u,
        );
        expect(choices[1]!.label).toStartWith(
          "\u001b[1mpayments-api service\u001b[22m",
        );
        expect(stripVTControlCharacters(choices[1]!.short!)).toBe(
          "payments-api service · ...def456",
        );
        return choices[1]!.value;
      },
    );
    deps.publishScan = async (directory, options) => {
      expect(directory).toBe(second);
      expect(options.expectedScanId).toBe(selectedId);
      return publicationResult();
    };
    const { stdout, stderr, runCli } = createCliTest(main, { stderr: true });
    expect(
      await runCli(["publish", "scan", ...DESTINATION_OPTIONS, "--json"], deps),
      stderr.text(),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(publicationResult());
    expect(stripVTControlCharacters(stderr.text())).toContain(
      "CODEX SECURITY  ·  PUBLISH  ·  payments-api service",
    );
    expect(stderr.text()).toContain("\u001b[?25h\u001b[?1049l");

    await rm(first, { recursive: true });
    await rm(second, { recursive: true });
    const select = mock(rejecting("Unexpected prompt"));
    deps.publishPrompt = selectionPrompt(select);
    const unavailable = createCliTest(main, { stderr: true });
    expect(
      await unavailable.runCli(
        ["publish", "scan", ...DESTINATION_OPTIONS, "--json"],
        deps,
      ),
    ).toBe(2);
    expect(unavailable.stderr.text()).toContain(
      "No completed Codex Security scans are available to publish.",
    );
    expect(unavailable.stdout.text()).toBe("");
    expect(select).not.toHaveBeenCalled();
  });

  test("aligns Unicode repository names and relative ages by terminal width with color disabled", async () => {
    const now = Date.parse("2030-01-01T12:00:00Z");
    const day = 86400;
    const rows = [
      ["service-alpha", 13, 4 * day, "4 days ago"],
      ["ｶﾅ", 2, 60, "1 minute ago"],
      ["服务", 4, 30, "30 seconds ago"],
      ["cafe\u0301", 4, 7200, "2 hours ago"],
      ["👩‍💻-api", 6, 0, "just now"],
      ["🇺🇸-edge", 7, 8 * day, "1 week ago"],
      ["1️⃣-key", 6, 32 * day, "1 month ago"],
      ["♥-text", 6, 366 * day, "1 year ago"],
      ["♥️-emoji", 8, -30, "just now"],
      ["invalid", 7, undefined, "unknown"],
    ] as const;
    const dirs = await publicationScanDirectories(rows.length);
    const deps = dependencies({
      environment: { NO_COLOR: "1" },
      onWorkbench: () => ({
        scans: rows.map(([targetSummary, , seconds], index) => ({
          scanId: `scan-00000${index}`,
          scanDir: dirs[index]!,
          targetSummary,
          completedAt:
            seconds === undefined
              ? "invalid"
              : new Date(now - seconds * 1000).toISOString(),
          findingCount: index === 0 ? 120 : 1,
          progress: { status: "complete" },
        })),
      }),
    });
    deps.now = () => now;
    deps.publishPrompt = selectionPrompt(async (_, choices, presentation) => {
      expect(presentation?.header).toBe(
        "REPOSITORY     FINDINGS      AGE             SCAN ID",
      );
      for (const [i, [name, width, , age]] of rows.entries()) {
        const padded = name + " ".repeat(13 - width);
        const findings = i === 0 ? "120 findings" : "1 finding   ";
        expect(choices[i]!.label).toBe(
          `${padded}  ${findings}  ${age.padEnd(14)}  ...00000${i}`,
        );
      }
      return choices[0]!.value;
    });
    deps.publishScan = async () => publicationResult();
    const stderr = captureCli(main, "stderr", true);
    expect(
      await stderr.run(
        ["publish", "scan", ...DESTINATION_OPTIONS, "--json"],
        deps,
      ),
      stderr.text(),
    ).toBe(0);
  });

  test.each([80, 40])(
    "fits imported scans and cancels publication on picker interrupt at %d columns",
    async (columns) => {
      const [scanDir] = await publicationScanDirectories(1);
      const repository = "界".repeat(60) + "tail";
      const deps = dependencies({
        onWorkbench: () => ({
          scans: [
            {
              scanId: "scan-abc123",
              scanDir: scanDir!,
              targetSummary: repository,
              findingCount: 12,
              progress: { status: "complete" },
            },
          ],
        }),
      });
      deps.publishPrompt = selectionPrompt(
        async (_question, choices, presentation) => {
          const choice = choices[0]!;
          expect(choice.searchText).toBe(repository);
          expect(choice.label).toContain("...abc123");
          expect(choice.label).toContain("12 findings");
          expect(choice.label).toContain("…");
          for (const line of [
            presentation!.header!,
            ...choice.label.split("\n"),
          ]) {
            expect(stringWidth(line)).toBeLessThanOrEqual(columns - 2);
          }
          throw Object.assign(new Error("Prompt closed"), {
            name: "ExitPromptError",
          });
        },
      );
      const publish = mock(async () => publicationResult());
      deps.publishScan = publish;
      const stderr = captureCli(main, "stderr", true);
      Object.assign(stderr.stream, { columns });
      expect(
        await stderr.run(
          ["publish", "scan", ...DESTINATION_OPTIONS, "--dry-run"],
          deps,
        ),
        stderr.text(),
      ).toBe(130);
      expect(stderr.text()).toContain("Publication canceled by Ctrl-C");
      expect(publish).not.toHaveBeenCalled();
    },
  );

  test("fits noninteractive progress without splitting graphemes", async () => {
    const rows = [
      ["a".repeat(113), "a".repeat(113)],
      [`${"a".repeat(111)}😀`, `${"a".repeat(111)}😀`],
      ["界".repeat(60), `${"界".repeat(56)}…`],
      ["ｶ".repeat(113), "ｶ".repeat(113)],
      ["ー".repeat(60), `${"ー".repeat(56)}…`],
      [`${"a".repeat(113)}\uD800`, `${"a".repeat(112)}…`],
      [`${"a".repeat(111)}e\u0301 tail`, `${"a".repeat(111)}e\u0301…`],
      [`${"a".repeat(110)}👩‍💻 tail`, `${"a".repeat(110)}👩‍💻…`],
      [`${"a".repeat(111)}🇺🇸 tail`, `${"a".repeat(111)}…`],
    ] as const;
    const { runCli, stderr } = createCliTest(main);
    const deps = dependencies();
    deps.publishScan = async (_dir, { onProgress }) => {
      for (const [i, [text]] of rows.entries())
        onProgress!({
          type: "codex_event",
          event: {
            type: "item.completed",
            item: { id: String(i), type: "reasoning", text },
          },
        });
      return publicationResult();
    };
    expect(await runCli(linearPublishArgs("--json"), deps)).toBe(0);
    expect(stderr.text().trimEnd().split("\n")).toEqual(
      rows.map(([, expected]) => "Codex: " + expected),
    );
  });
  test.each([false, true])(
    "shows reasoning and Linear activity without leaking handoff content (dashboard %p)",
    async (interactive) => {
      const { stdout, stderr, runCli } = createCliTest(main, {
        stderr: interactive,
      });
      const reasoning = {
        type: "item.completed",
        item: {
          id: "reasoning",
          type: "reasoning",
          text: "Preparing the issue.\u001b[31m",
        },
      };
      const deps = dependencies();
      deps.publishScan = publishWithCodexEvents(
        [
          reasoning,
          reasoning,
          {
            type: "item.started",
            item: {
              id: "cmd",
              type: "command_execution",
              command: "node -e 'write(PRIVATE_SOURCE)'",
            },
          },
          {
            type: "item.started",
            item: {
              id: "exec",
              type: "mcp_tool_call",
              server: "local-tools",
              tool: "exec",
              arguments: { cmd: "append PRIVATE_DESCRIPTION" },
            },
          },
          {
            type: "item.started",
            item: {
              id: "linear",
              type: "mcp_tool_call",
              server: "codex_apps",
              tool: "linear.save_issue",
              arguments: { description: "PRIVATE_LINEAR_ARGUMENT" },
            },
          },
        ],
        [{ findingId: "second", error: "Access denied" }],
      );
      expect(await runCli(linearPublishArgs("--json"), deps)).toBe(2);
      const text = stripVTControlCharacters(stderr.text());
      expect(text).toContain("Preparing the issue.");
      expect(text).toContain("Saving Linear publication results");
      expect(text).toContain("linear.save_issue");
      expect(text).toContain("Created SEC-123");
      expect(text).toContain("Failed second: Access denied");
      expect(text).toContain("Published 1/2 findings (1 failed).");
      expect(text).not.toContain("PRIVATE_");
      if (interactive) {
        expect(stderr.text()).toContain("\u001B[?1049h\u001B[?25l");
        expect(text).toContain("CODEX SECURITY  ·  PUBLISH  ·  completed-scan");
        expect(text).toContain("FINDINGS  2 / 2 processed");
        expect(text).not.toMatch(/FILES|TOKENS|COST/u);
        expect(stderr.text()).toContain("\u001B[?25h\u001B[?1049l");
      } else {
        expect(text.match(/Preparing the issue/gu)).toHaveLength(1);
        expect(stderr.text()).not.toContain("\u001B");
      }
      expect(JSON.parse(stdout.text()).failed).toEqual([
        { findingId: "second", error: "Access denied" },
      ]);
    },
  );

  test("restores the publication screen before reporting publisher failures", async () => {
    const { stdout, stderr, runCli } = createCliTest(main, { stderr: true });

    const key = "lin_api_SYNTHETIC_ERROR_DETAILS";
    const deps = dependencies({
      environment: { CODEX_SECURITY_LINEAR_API_KEY: key },
    });
    deps.publishScan = async (_scanDirectory, options) => {
      options.onProgress?.({ type: "started", scanId: "scan-123", total: 1 });
      throw new Error(`Linear rejected ${key}.`);
    };

    expect(await runCli(linearPublishArgs(), deps)).toBe(2);

    const restored = stderr.text().lastIndexOf("\u001B[?25h\u001B[?1049l");
    const error = stderr
      .text()
      .lastIndexOf("Linear rejected lin_api_SYNTHETIC_ERROR_DETAILS.");
    expect(restored).toBeGreaterThan(-1);
    expect(error).toBeGreaterThan(restored);
    expect(stdout.text()).toBe("");
  });

  test("uses plain progress in CI and dumb terminals even when stderr is a TTY", async () => {
    for (const environment of [{ CI: "1" }, { TERM: "dumb" }]) {
      const { stdout, stderr, runCli } = createCliTest(main, { stderr: true });

      const deps = dependencies({ environment });
      deps.publishScan = publishWithCodexEvents([]);

      expect(await runCli(linearPublishArgs("--json"), deps)).toBe(0);

      expect(stderr.text()).toContain("Publishing 1 finding to Linear.");
      expect(stderr.text()).toContain("Published 1/1 finding.");
      expect(stderr.text()).not.toContain("\u001B");
      expect(JSON.parse(stdout.text())).toEqual(publicationResult());
    }
  });

  test("falls back to plain progress if the full-screen dashboard cannot start", async () => {
    const stdout = capture();
    const output: string[] = [];
    let failed = false;
    const stderr = {
      isTTY: true,
      write(chunk: string | Uint8Array): boolean {
        const value = chunk.toString();
        if (!failed && value.includes("\u001B[?1049h")) {
          failed = true;
          throw new Error("The terminal cannot enter full-screen mode.");
        }
        output.push(value);
        return true;
      },
    };
    const deps = dependencies();
    deps.publishScan = publishWithCodexEvents([]);

    expect(
      await main(linearPublishArgs("--json"), stdout.stream, stderr, deps),
    ).toBe(0);

    expect(failed).toBe(true);
    expect(output.join("")).toContain("Publishing 1 finding to Linear.");
    expect(output.join("")).toContain("Published 1/1 finding.");
    expect(JSON.parse(stdout.text())).toEqual(publicationResult());
  });

  test("uses the default Linear team only when --linear-team is omitted", async () => {
    const { runCli, stderr } = createCliTest(main);
    const deps = dependencies({
      environment: { CODEX_SECURITY_LINEAR_TEAM: "default-team" },
    });
    const publish = mock(async () => publicationResult());
    deps.publishScan = publish;
    const args = ["publish", "scan", "completed-scan", "--to", "linear"];
    expect(await runCli([...args, "--linear-team", "   "], deps)).toBe(2);
    expect(stderr.text()).toContain("--linear-team");
    expect(publish).not.toHaveBeenCalled();

    expect(await runCli(args, deps)).toBe(0);
    expect(publish).toHaveBeenCalledWith(
      expect.any(String),
      expect.objectContaining({ teamId: "default-team" }),
    );
  });

  test("requires an interactive terminal when no scan directory is supplied", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const onWorkbench = mock(() => {
      return { scans: [] };
    });
    const publishScan = mock(async () => publicationResult());
    const deps = dependencies({
      onWorkbench,
    });
    deps.publishPrompt = selectionPrompt(
      async (_message, options) => options[0]!.value,
      () => false,
    );
    deps.publishScan = publishScan;

    expect(
      await runCli(["publish", "scan", ...DESTINATION_OPTIONS], deps),
    ).toBe(2);
    expect(stderr.text()).toContain(
      "Interactive scan selection requires a terminal.",
    );
    expect(stderr.text()).toContain("codex-security publish scan");
    expect(stdout.text()).toBe("");
    expect(onWorkbench).not.toHaveBeenCalled();
    expect(publishScan).not.toHaveBeenCalled();
  });

  test.each([
    [["--to", "custom", "--json"], "requires --findings-url"],
    [
      ["--to", "custom", "--json", "--findings-url", "--dry-run"],
      "--findings-url",
    ],
    [
      [...CUSTOM_DESTINATION, "--json", "--skip-existing"],
      "cannot be combined with Linear options",
    ],
    [
      [...DESTINATION_OPTIONS, "--findings-url", "http://localhost:3000"],
      "only supported with --to custom",
    ],
    [
      [...DESTINATION_OPTIONS, "--linear-assignee", "   "],
      "--linear-assignee must not be empty.",
    ],
    [[], "to"],
    [["--to", "azure"], "linear"],
    [
      ["--to", "linear"],
      "--linear-team or CODEX_SECURITY_LINEAR_TEAM is required.",
    ],
    [["--to"], "Missing value for flag: --to"],
    [
      ["--to", "linear", "--linear-team"],
      "Missing value for flag: --linear-team",
    ],
    [
      [...DESTINATION_OPTIONS, "--project"],
      "Missing value for flag: --project",
    ],
    [
      ["--to", "linear", "--linear-team", "team", "--project", "   "],
      "--project must not be empty.",
    ],
    [
      [...DESTINATION_OPTIONS, "--project", "different"],
      "--linear-project and --project must select the same project.",
    ],
    [
      [...DESTINATION_OPTIONS, "--linear-assignee", "teammate@example.test"],
      "--linear-assignee requires --linear-api-key or CODEX_SECURITY_LINEAR_API_KEY.",
    ],
  ] as const)(
    "rejects incompatible flags %p before publishing",
    async (args, message) => {
      const publish = mock(rejecting("Unexpected publication"));
      const deps = dependencies();
      deps.publishScan = publish;
      deps.publishScanToCustom = publish;
      const { stdout, stderr, runCli } = createCliTest(main);
      expect(
        await runCli(["publish", "scan", "completed-scan", ...args], deps),
      ).toBe(2);
      expect(stderr.text()).toContain(message);
      expect(stdout.text()).toBe("");
      expect(publish).not.toHaveBeenCalled();
    },
  );
});

function publishWithCodexEvents(
  events: unknown[],
  failed: { findingId: string; error: string }[] = [],
): ReturnType<typeof dependencies>["publishScan"] {
  return async (_, { onProgress }) => {
    const result = publicationResult(failed);
    const total = result.counts.findings;
    onProgress!({ type: "started", scanId: result.scanId, total });
    for (const event of events) onProgress!({ type: "codex_event", event });
    for (const [i, issue] of [...result.created, ...failed].entries())
      onProgress!({
        type: "issue_completed",
        ...issue,
        completed: i + 1,
        total,
      });
    onProgress!({
      type: "completed",
      created: 1,
      failed: failed.length,
      total,
    });
    return result;
  };
}

for (const [selection, expectedCommand, signalName, expectedCode] of [
  [["--scan", "saved-scan"], "get-scan", "SIGINT", 130],
  [["--scan", "latest"], "list-scans", "SIGTERM", 143],
  [["--workflow-id", "saved-workflow"], "finding-workflow", "SIGTERM", 143],
  [[], "list-scans", "SIGINT", 130],
] as const) {
  test(`publication ${selection.join(" ") || "picker"} cancels lookup on ${signalName}`, async () => {
    const signals = new FakeSignals();
    let signal: AbortSignal | undefined;
    let command: string | undefined;
    const deps = dependencies({
      signals,
      onWorkbench: (args, _input, request) => {
        signal = request;
        command = args[0];
        signals.emit(signalName);
        request?.throwIfAborted();
        throw new Error("Expected cancellation");
      },
    });
    deps.publishPrompt = selectionPrompt(rejecting("Unexpected picker"));
    const publish = mock(rejecting("Unexpected publication"));
    deps.publishScan = publish;
    deps.publishScanToCustom = publish;
    const { runCli, stdout } = createCliTest(main);
    const destination =
      selection[0] === "--workflow-id"
        ? ["--to", "custom", "--findings-url", "https://example.invalid"]
        : ["--to", "linear", "--linear-team", "synthetic-team"];
    const exitCode = await runCli(
      ["publish", "scan", ...selection, ...destination, "--json"],
      deps,
    );
    expect(command).toBe(expectedCommand);
    expect(signal?.reason).toBe(signalName);
    expect(exitCode).toBe(expectedCode);
    expect(publish).not.toHaveBeenCalled();
    expect(stdout.text()).toBe("");
    expect(signals.listeners.get("SIGINT")?.size).toBe(0);
    expect(signals.listeners.get("SIGTERM")?.size).toBe(0);
  });
}
