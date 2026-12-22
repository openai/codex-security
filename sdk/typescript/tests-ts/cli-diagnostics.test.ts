import { expectCliExit } from "./support/cli-expect.js";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, mock, test } from "bun:test";
import { parse as parseYaml } from "yaml";
import { main } from "../src/cli.js";
import { readCodexHomeConfig } from "../src/auth.js";
import { matchScanFindings } from "../src/scan-comparison.js";
import { dependencies, fakeResult, savedRecipe } from "./cli-fixtures.js";
import { git } from "./git-fixture.js";
import { throwing } from "./support/errors.js";

import { createCliTest } from "./support/cli-run.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { runCommand } from "./support/shell.js";

const temporaryDirectory = useTestDirectory(afterEach);

describe("CLI diagnostics", () => {
  test.each([
    ["--scan", ["patch", "--scan", "first", "--scan=second"]],
    ["--scan", ["verify-fix", "--scan=second", "--scan", "first"]],
    ["--dry-run", ["scan", ".", "--dry-run", "--no-dry-run"]],
    ["--dry-run", ["scan", ".", "--dryRun=false", "--dry-run"]],
    ["--mock", ["scan", ".", "--mock", "--mock=false"]],
    [
      "--external-sandbox",
      ["patch", "issue", "--no-external-sandbox", "--externalSandbox"],
    ],
    [
      "--create-pr",
      ["scan", ".", "--patch", "--create-pr=false", "--create-pr"],
    ],
  ] as const)(
    "rejects conflicting %s before starting work",
    async (flag, args) => {
      const start = mock(throwing("unexpected scan or lookup"));
      const { runCli, stderr } = createCliTest(main);
      const deps = dependencies({ onWorkbench: start, onConfig: start });
      expect(await runCli([...args], deps)).toBe(2);
      expect(start).not.toHaveBeenCalled();
      expect(stderr.text()).toContain(`Conflicting values for ${flag}`);
    },
  );

  test("accepts equivalent dry-run flags without running a scan", async () => {
    const { runCli } = createCliTest(main);
    const run = mock(throwing("unexpected scan"));
    expect(
      await runCli(
        ["scan", ".", "--dry-run", "--dry-run=true"],
        dependencies({ onRun: run }),
      ),
    ).toBe(0);
    expect(run).not.toHaveBeenCalled();
  });

  test.skipIf(process.platform === "win32")(
    "escapes terminal controls from public export errors",
    async () => {
      const directory = await temporaryDirectory("codex-security-export-cli-");
      const home = join(directory, "home");
      await mkdir(home, { mode: 0o700 });
      const scan = join(
        directory,
        "missing-\u001b[2J\u009b2J-token=SYNTHETIC_VALUE",
      );
      const result = await runCommand(
        process.execPath,
        [
          join(import.meta.dir, "..", "src", "cli.ts"),
          "export",
          scan,
          "--output",
          join(directory, "results.sarif"),
        ],
        {
          env: {
            ...process.env,
            CODEX_HOME: home,
            CODEX_SECURITY_STATE_DIR: join(directory, "state"),
          },
          cwd: directory,
          timeout: 30_000,
        },
      );
      expect(result.status, result.stderr).toBe(2);
      expect(result.stdout).toBe("");
      expect(result.stderr).toContain(
        "expected an existing non-symlink directory",
      );
      expect(result.stderr).toContain("No such file or directory");
      expect(result.stderr).toContain("token=SYNTHETIC_VALUE");
      expect(result.stderr).not.toMatch(/[\u001b\u009b]/u);
    },
  );

  test("escapes malformed configuration source from automatic component planning", async () => {
    const directory = await temporaryDirectory(
      "codex-security-component-config-",
    );
    const home = join(directory, "home");
    const repository = join(directory, "repository");
    await mkdir(home, { mode: 0o700 });
    await mkdir(repository);
    git(repository, "init", "-q");
    await writeFile(
      join(repository, "synthetic.ts"),
      "export const value = 1;\n",
    );
    await writeFile(
      join(home, "config.toml"),
      'synthetic = "\u001b[2J\u009b2J-token=SYNTHETIC_VALUE',
    );
    const result = await runCommand(
      process.execPath,
      [
        join(import.meta.dir, "..", "src", "cli.ts"),
        "scan-components",
        repository,
        "--auto",
        "--plan-only",
        "--headless",
        "--output-dir",
        join(directory, "output"),
      ],
      {
        env: {
          ...process.env,
          CODEX_HOME: home,
          CODEX_SECURITY_STATE_DIR: join(directory, "state"),
        },
        cwd: directory,
        timeout: 30_000,
      },
    );
    expect(result.status, result.stderr).toBe(2);
    expect(result.stderr).toContain(
      "Could not read the configured Codex provider from",
    );
    expect(result.stderr).toContain("token=SYNTHETIC_VALUE");
    expect(result.stderr).not.toMatch(/[\u001b\u009b]/u);
  });

  test("escapes malformed configuration source in matching diagnostics", async () => {
    const args = ["scans", "match", "synthetic-before", "synthetic-after"];
    const directory = await temporaryDirectory("codex-security-config-source-");
    const home = join(directory, "home");
    await mkdir(home, { mode: 0o700 });
    await writeFile(
      join(home, "config.toml"),
      'synthetic = "\u001b[2J\u009b2J-token=SYNTHETIC_VALUE',
    );
    const deps = dependencies({
      currentDirectory: directory,
      environment: {
        CODEX_HOME: home,
        CODEX_SECURITY_STATE_DIR: join(directory, "state"),
      },
      onMatch: matchScanFindings,
      onWorkbench: () => ({
        scans: [],
        matchingInputs: {
          before: [{ occurrenceId: "synthetic-before" }],
          after: [{ occurrenceId: "synthetic-after" }],
        },
      }),
    });
    const { stderr } = await expectCliExit(2, args, deps);
    expect(stderr).toContain(
      "Could not read the configured Codex provider from",
    );
    expect(stderr).toContain("token=SYNTHETIC_VALUE");
    expect(stderr).not.toMatch(/[\u001b\u009b]/u);
  });

  test.skipIf(process.platform === "win32")(
    "escapes controls in expanded validation configuration diagnostics",
    async () => {
      const directory = await temporaryDirectory(
        "codex-security-config-diagnostic-",
      );
      const home = join(
        directory,
        "synthetic-\u001b[2J\u009b2J-token=SYNTHETIC_VALUE-home",
      );
      await mkdir(home);
      await writeFile(join(home, "config.toml"), "synthetic = [");
      const deps = dependencies({
        environment: { CODEX_HOME: home, OPENAI_API_KEY: "SYNTHETIC_VALUE" },
        onCodex: async (_args, _output, environment) => {
          await readCodexHomeConfig(environment!);
          return 0;
        },
      });

      const { stderr } = await expectCliExit(
        2,
        ["validate", "Synthetic finding"],
        deps,
      );
      expect(stderr).toContain(
        "Could not read the configured Codex provider from",
      );
      expect(stderr).toContain("token=SYNTHETIC_VALUE-home");
      expect(stderr).not.toMatch(/[\u001b\u009b]/u);
    },
  );

  test.each<string[]>([
    ["publish", "scan", "completed-scan", "--to", "cloud"],
    ["publish", "check", "completed-scan", "--to", "linear"],
    ["import", "github", "example/repository"],
    ["install-hook"],
    ["suggest-owners", "findings.json"],
    ["classify-severity", "--scan", "latest"],
    ["scan-components", "--component", "api=src", "--output-dir", "out"],
    ["bulk-scan", "repositories.csv", "--output-dir", "out"],
    ["export", "completed-scan", "--output", "findings.json"],
    ["validate", "Synthetic finding"],
    ["verify-fix", "Synthetic finding"],
    ["init"],
  ])("does not format success after %j fails (case %#)", async (...command) => {
    for (const flags of [["--full-output"], ["--token-count"]]) {
      const deps = dependencies();
      deps.currentDirectory = throwing("Synthetic command failure.");

      const { stdout, stderr } = await expectCliExit(
        2,
        [...command, ...flags],
        deps,
      );
      expect(stdout).toBe("");
      expect(stderr).toBe("codex-security: Synthetic command failure.\n");
    }
  });

  test.each(
    [
      ["info", "--badOption"],
      ["info", "unexpected"],
      ["import", "github", "invalid"],
      ["import", "github-advisories", "invalid"],
      ["scan", "import", "--csv", "missing.csv", "--dry-run"],
      ["scans", "show", "missing"],
    ].map((command) => ({ command })),
  )("emits one full JSON error for $command", async ({ command }) => {
    for (const format of [["--json"], ["--format=jsonl"]]) {
      const deps = dependencies();
      deps.runWorkbench = throwing("Missing saved scan.");
      const { stdout, stderr } = await expectCliExit(
        2,
        [...command, ...format, "--full-output", "--token-limit=1"],
        deps,
      );
      const failure = JSON.parse(stdout);
      expect(failure.ok).toBe(false);
      expect(typeof failure.error.code).toBe("string");
      expect(stderr).toContain(failure.error.message.split("\n")[0]);
      expect(stderr).not.toContain('"ok":');
      if (format[0] === "--format=jsonl")
        expect(stdout.trimEnd().split("\n")).toHaveLength(1);
    }
  });

  test.each([
    ["--token-limit", ""],
    ["--token-offset", "-1"],
    ["--token-limit", "1.5"],
    ["--token-offset", "NaN"],
    ["--token-limit", "9007199254740992"],
  ])("rejects %s=%s before execution", async (flag, operand) => {
    const deps = dependencies();
    deps.currentDirectory = throwing("Unexpected execution.");
    const { stdout, stderr } = await expectCliExit(
      2,
      ["info", "--json", "--full-output", `${flag}=${operand}`],
      deps,
    );
    expect(stderr).toContain("nonnegative integer");
    expect(JSON.parse(stdout).error.message).toContain(flag);
  });

  test("does not format a token count after patch fails", async () => {
    const deps = dependencies();
    deps.currentDirectory = throwing("Synthetic command failure.");

    const { stdout, stderr } = await expectCliExit(
      2,
      ["patch", "Synthetic finding", "--token-count"],
      deps,
    );
    expect(stdout).toBe("");
    expect(stderr).toBe("codex-security: Synthetic command failure.\n");
  });

  test.each<string[]>([["scan"], ["scans", "rerun", "scan-original"]])(
    "rejects late Markdown selection for %j without a success result",
    async (...command) => {
      const fail = throwing("Must not load or execute a scan.");
      const deps = dependencies({ onWorkbench: fail, onRun: fail });
      deps.currentDirectory = fail;
      const { stdout, stderr } = await expectCliExit(
        2,
        [...command, "--format", "json", "--format", "md", "--full-output"],
        deps,
      );
      expect(stdout).toBe("");
      expect(stderr).toBe(
        "codex-security: Markdown output is not supported for scan results.\n",
      );
    },
  );

  test.each(
    [
      ["policy", "--json", "--full-output"],
      ["suggest-owners", "findings.json"],
      ["classify-severity", "--scan", "latest"],
      [
        "dedupe",
        "--scan",
        "latest",
        "--findings-url",
        "https://example.test/findings",
      ],
      ["validate", "Synthetic finding"],
      ["verify-fix", "Synthetic finding"],
      ["patch", "Synthetic finding", "--json"],
      ["patch", "Synthetic finding", "--json", "--full-output"],
      ["--json", "scan", "import", "--csv", "findings.csv"],
      ["import", "github", "example/repository"],
    ].map((args) => ({ args })),
  )(
    "escapes terminal controls in $args failures while preserving details",
    async ({ args }) => {
      const command = args[0];
      const message =
        "Operation failed: token=SYNTHETIC_VALUE\u001b[2J\ncontinued\r\ttail\u009b2J\u009d0;title\u009c";
      const fail = throwing(message);
      const deps = dependencies({ onCodex: fail, onRepositoryCommand: fail });
      deps.classifyScanSeverity = fail;
      deps.deduplicateScan = fail;
      deps.importScan = fail;
      deps.importGitHubAlerts = fail;
      if (command === "policy" || command === "suggest-owners")
        deps.currentDirectory = fail;
      const { stdout, stderr } = await expectCliExit(2, args, deps);
      const separator = command === "validate" ? "\n" : " ";
      expect(stderr).toContain(
        `codex-security: Operation failed: token=SYNTHETIC_VALUE [2J${separator}continued  tail 2J 0;title \n`,
      );
      expect(stderr).not.toContain("\u001b");
      if (command === "policy" || command === "patch") {
        const result = JSON.parse(stdout);
        expect(result.ok).toBe(false);
        expect(result.error?.message ?? result.message).toBe(message);
      }
    },
  );
});

test.each([
  {
    args: ["scans", "resume", "saved", "--json"],
    code: "SCAN_RESUME_UNAVAILABLE",
  },
  {
    args: ["scans", "rerun", "saved", "--json", "--full-output"],
    code: "SCAN_REPLAY_UNAVAILABLE",
  },
  {
    args: ["scans", "rerun", "--format", "jsonl"],
    code: "SCAN_REPLAY_UNAVAILABLE",
  },
])(
  "$args reports a lookup failure once with raw detail in JSON",
  async ({ args, code }) => {
    const message = "Lookup failed: token=value\u001b[2J\nsecond line";
    const deps = dependencies({ onWorkbench: throwing(message) });
    const { stdout, stderr } = await expectCliExit(2, args, deps);
    expect(stderr).toBe(
      "codex-security: Lookup failed: token=value [2J\nsecond line\n",
    );
    const output = JSON.parse(stdout);
    expect(
      args.at(-1) === "--full-output" ? output.error : output,
    ).toMatchObject({ code, message });
  },
);

test("saved resume rejects Markdown before loading state", async () => {
  const { stdout, stderr, runCli } = createCliTest(main);
  const code = await runCli(
    ["scans", "resume", "saved", "--format", "md", "--full-output"],
    dependencies({
      onWorkbench: throwing("Must not load state"),
    }),
  );
  expect(code).toBe(2);
  expect(stderr.text()).toContain("Markdown output is not supported");
  expect(stdout.text()).toBe("");
});

test.each([
  { args: ["classify-severity", "--scan", "--rubric", "rules.md"] },
  {
    args: [
      "dedupe",
      "--scan",
      "--findings-url",
      "https://example.test/findings",
    ],
  },
])("requires values for saved scan selectors in $args", async ({ args }) => {
  const { stderr } = await expectCliExit(2, args, dependencies());
  expect(stderr).toContain("Missing value for flag: --scan");
});

async function dismissPrompt(): Promise<never> {
  throw Object.assign(new Error("User dismissed the prompt"), {
    name: "ExitPromptError",
  });
}

test("treats a dismissed authentication prompt as cancellation", async () => {
  const { stderr, runCli } = createCliTest(main, { stderr: true });
  const deps = dependencies({
    environment: { OPENAI_API_KEY: "synthetic-key" },
  });
  deps.hasStoredChatGPTSignIn = async () => true;
  deps.scanAuthenticationPrompt = {
    isInteractive: () => true,
    select: dismissPrompt,
  };
  expect(await runCli(["scan", "--format", "toon"], deps)).toBe(130);
  expect(stderr.text()).toContain("canceled");
});

function scanWithFinding() {
  return dependencies({
    result: fakeResult(["high"]),
    onWorkbench: () => ({
      ...savedRecipe(),
      scanId: "saved",
      scanDir: "/synthetic/scan-output",
    }),
  });
}

async function cancelPatchReview(args: string[]) {
  const { stdout, stderr, runCli } = createCliTest(main, { stderr: true });
  const deps = scanWithFinding();
  const runCodex = mock(deps.runCodex);
  deps.runCodex = runCodex;
  if (args.includes("--patch")) {
    deps.confirmPatchReview = throwing(
      "Explicit --patch should go straight to selection",
    );
    deps.patchEditor = dismissPrompt;
  } else {
    deps.confirmPatchReview = dismissPrompt;
    deps.patchEditor = throwing("Selection after dismissal");
  }
  expect(await runCli(args, deps)).toBe(130);
  expect(runCodex).not.toHaveBeenCalled();
  expect(stderr.text()).toContain("Patch review canceled");
  return stdout.text();
}

test("keeps default stdout empty when patch confirmation is canceled", async () => {
  expect(await cancelPatchReview(["scan"])).toBe("");
});

test("retains findings in explicit TOON when patch selection is canceled", async () => {
  const output = await cancelPatchReview([
    "scan",
    "--patch",
    "--format",
    "toon",
  ]);
  expect(output).toContain("level: high");
});

test("returns a failed TOON envelope with findings when a resumed scan's patch review is canceled", async () => {
  const output = await cancelPatchReview([
    "scans",
    "resume",
    "saved",
    "--full-output",
  ]);
  expect(output).toStartWith("ok: false\n");
  expect(output).toContain("code: SCAN_FAILED");
  expect(output).toContain("level: high");
  expect(output).toContain("command: scans resume");
});

test("returns a failed YAML envelope with findings when a rerun's patch review is canceled", async () => {
  const output = await cancelPatchReview([
    "scans",
    "rerun",
    "saved",
    "--format",
    "yaml",
    "--full-output",
  ]);
  expect(parseYaml(output)).toMatchObject({
    ok: false,
    error: {
      code: "SCAN_FAILED",
      message: expect.stringContaining("Patch review canceled"),
    },
    data: { findings: { findings: [{ severity: { level: "high" } }] } },
    meta: { command: "scans rerun" },
  });
});

test.each(
  [
    ["scan", "--format", "jsonl", "--full-output"],
    ["scans", "resume", "saved", "--json"],
    ["scans", "rerun", "saved", "--format", "jsonl"],
  ].map((args) => ({ args })),
)("keeps $args noninteractive on a terminal", async ({ args }) => {
  const { stdout, stderr, runCli } = createCliTest(main, { stderr: true });
  const deps = scanWithFinding();
  deps.confirmPatchReview = deps.patchEditor = dismissPrompt;
  expect(await runCli(args, deps)).toBe(0);
  expect(stderr.text()).not.toContain("\u001b[?1049h");
  const output = JSON.parse(stdout.text());
  const data = args.at(-1) === "--full-output" ? output.data : output;
  expect(data.findings.findings[0].severity.level).toBe("high");
});

test("preserves complete YAML diagnostics with retained scan results", async () => {
  const result = fakeResult(["high"]);
  const message = "Synthetic patch preparation failure.\nDetail retained.\n\n";
  let commands = 0;
  const deps = dependencies({
    result,
    onRepositoryCommand: () => {
      commands += 1;
      throw new Error(message);
    },
  });
  const { stdout, stderr } = await expectCliExit(
    2,
    [
      "scan",
      "--patch",
      "--patch-severity",
      "high",
      "--format",
      "yaml",
      "--full-output",
    ],
    deps,
  );
  expect(commands).toBeGreaterThan(0);
  expect(stderr).toContain(
    "codex-security: Synthetic patch preparation failure. Detail retained.  \n",
  );
  const output = parseYaml(stdout);
  expect(output.ok).toBe(false);
  expect(output.error).toEqual({ code: "SCAN_FAILED", message });
  expect(output.data).toEqual({
    ...JSON.parse(JSON.stringify(result.toJSON())),
    patches: [],
  });
});

test.each(["resume", "rerun"])(
  "keeps saved %s summaries off stdout by default",
  async (command) => {
    const { stdout, runCli } = createCliTest(main, { stderr: true });
    expect(await runCli(["scans", command, "saved"], scanWithFinding())).toBe(
      0,
    );
    expect(stdout.text()).toBe("");
  },
);
