import { runTestInSubprocess } from "./support/test-subprocess.js";
import { resolving } from "./support/promises.js";
import { parseJsonLines, readJson, writeJson } from "./support/json.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { reseal } from "./support/sealed-scan.js";
import type { FindingsDocument, ScanManifest } from "../src/models.js";
import { writeFileSync } from "node:fs";
import {
  chmod,
  cp,
  link,
  mkdir,
  readFile,
  realpath,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { homedir } from "node:os";
import { delimiter, dirname, join, normalize, resolve } from "node:path";
import { PassThrough, Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import { stripVTControlCharacters } from "node:util";
import { describe, expect, test, mock } from "bun:test";
import type {
  CodexSecurityConfig,
  JsonObject,
  ScanOptions,
  ScanPreflight,
} from "../src/index.js";
import {
  BUNDLED_PLUGIN_VERSION,
  CodexSecurityError,
  LocalPluginBootstrapError,
  PluginBootstrapError,
  DiffTarget,
  InvalidTargetError,
  IncompleteScanError,
  OutputDirectoryError,
  OutputInsideProtectedRootError,
  PluginPythonUnavailableError,
  SandboxUnavailableError,
  ScanCostLimitExceededError,
  ScanInterruptedError,
  ScanResult,
  loadContract,
  VERSION,
} from "../src/index.js";
import { main, parseCodexOverrides, Progress } from "../src/cli.js";
import { scanPreflightCodexConfig } from "../src/api.js";
import { CODEX_EXECUTABLE_VERSION, CODEX_SDK_VERSION } from "../src/version.js";
import {
  FIREWORKS_CODEX_PROVIDER,
  OPENROUTER_CODEX_PROVIDER,
  mergedCodexConfig,
} from "../src/config.js";
import {
  warningResult,
  savedRecipe,
  FakeSignals,
  SYNTHETIC_CREDENTIALS,
  capture,
  dependencies,
  fakePreflight,
  fakeResult,
  fakeSecurity,
  failingSecurity,
  fakeInterval,
} from "./cli-fixtures.js";
import { runCommand } from "./support/shell.js";
import {
  scopedTemporaryDirectory,
  temporaryDirectory,
} from "./support/temporary-directories.js";
import { git } from "./git-fixture.js";
import { fail, throwing } from "./support/errors.js";
import {
  createCliTest,
  captureCli,
  runCapturedCli,
  delayedError,
} from "./support/cli-run.js";

async function historyOutput(
  args: string[],
  deps: ReturnType<typeof dependencies>,
  tty = true,
) {
  const { stdout, stderr, runCli } = createCliTest(main, { stdout: tty });
  const status = await runCli(["scans", ...args], {
    ...deps,
    createSecurity: throwing("history cannot start Codex"),
  });
  expect(status, stderr.text()).toBe(0);
  return stdout.text();
}

function scanDependencies(run: Parameters<typeof fakeSecurity>[0]) {
  return { ...dependencies(), createSecurity: () => fakeSecurity(run) };
}

async function cliSchema(...command: string[]): Promise<unknown> {
  const stdout = captureCli(main, "stdout");
  expect(
    await stdout.run(
      [...command, "--schema", "--format", "json"],
      dependencies(),
    ),
  ).toBe(0);
  return JSON.parse(stdout.text());
}

async function validationFixture(
  root: string,
  levels: Parameters<typeof fakeResult>[0],
) {
  const repository = join(root, "target");
  const scanDir = join(root, "scan");
  await mkdir(repository);
  await mkdir(scanDir);
  const result = new ScanResult({ ...fakeResult(levels), scanDir });
  return { repository, scanDir, result };
}

function sampleUsage() {
  return {
    input_tokens: 1_250,
    cached_input_tokens: 200,
    output_tokens: 30,
  };
}

async function multiscanInventory(root: string): Promise<void> {
  const repository = join(root, "repository");
  git(root, "init", "-q", repository);
  git(repository, "commit", "--allow-empty", "--no-gpg-sign", "-qm", "initial");
  const revision = git(repository, "rev-parse", "HEAD");
  await writeFile(
    join(root, "repositories.csv"),
    `id,repository,revision\nsample,${repository},${revision}\n`,
  );
}

function testInTemporaryHome(
  name: string,
  run: (home: string) => Promise<void>,
) {
  test(name, async () => {
    await using dir = await scopedTemporaryDirectory("cli-home-");
    if (
      runTestInSubprocess(import.meta.path, name, {
        HOME: dir.path,
        USERPROFILE: dir.path,
      })
    )
      return;
    await run(homedir());
  });
}

describe("CLI", () => {
  test.each([
    [new LocalPluginBootstrapError("Plugin preparation failed."), "local"],
    [new PluginBootstrapError("Plugin connection failed."), "network_error"],
    [
      new PluginBootstrapError(
        "Codex plugin bootstrap failed: failed to create plugin cache directory: Permission denied (os error 13)",
      ),
      "plugin_bootstrap",
    ],
  ] as const)(
    "classifies plugin bootstrap errors without model authorization advice (%#)",
    async (failure, classification) => {
      const { stdout, stderr, runCli } = createCliTest(main);
      expect(
        await runCli(
          ["scan", ".", "--verbose", "--json"],
          dependencies({
            onRun: () => {
              throw failure;
            },
          }),
        ),
      ).toBe(2);
      const error = JSON.parse(stdout.text());
      expect(error).toMatchObject({ status: "failed", code: "SCAN_FAILED" });
      expect(error.message).toContain(failure.message);
      expect(stderr.text()).toContain(failure.message);
      expect(stderr.text()).toContain(
        `scan.failed classification="${classification}"`,
      );
      expect(stderr.text()).not.toContain("cannot access the configured");
    },
  );

  testInTemporaryHome(
    "scanning and validation share the canonical linked repository and original knowledge",
    async (home) => {
      const { repository, scanDir, result } = await validationFixture(home, [
        "high",
        "low",
      ]);
      await symlink(
        repository,
        join(home, "linked"),
        process.platform === "win32" ? "junction" : "dir",
      );
      const knowledge = join(repository, "policy.md");
      await writeFile(knowledge, "Original policy");
      const { stdout, stderr, runCli } = createCliTest(main);
      const lifecycle: string[] = [];
      const validated: unknown[] = [];
      const status = await runCli(
        [
          "scan",
          "~/linked",
          "--validate",
          "--knowledge-base",
          knowledge,
          "--safety-identifier",
          "synthetic-user",
          "--fail-on-severity",
          "high",
          "--json",
        ],
        dependencies({
          result,
          currentDirectory: home,
          onTurn: (path, options) => {
            expect(path).toBe(repository);
            lifecycle.push("scan");
            expect(options.safetyIdentifier).toBe("synthetic-user");
            expect(
              Object.values(options.knowledgeBaseSnapshot!.documents),
            ).toEqual(["Original policy"]);
            writeFileSync(knowledge, "Edited during the scan");
          },
          onValidate: async (options) => {
            lifecycle.push("validate");
            validated.push(options.finding);
            expect(options).toMatchObject({
              repositoryPath: repository,
              scanId: "scan",
              safetyIdentifier: "synthetic-user",
              knowledgeBasePaths: [knowledge],
            });
            expect(options.outputDir).toBeUndefined();
            expect(
              Object.values(options.knowledgeBaseSnapshot!.documents),
            ).toEqual(["Original policy"]);
            return {
              disposition: "suppressed",
              report: `Assessment ${validated.length}`,
              outputDir: join(scanDir, `evidence-${validated.length}`),
              threadId: null,
            };
          },
          onClose: () => {
            lifecycle.push("close");
          },
        }),
      );
      expect(status, stderr.text()).toBe(1);
      expect(stderr.text()).not.toContain("synthetic-user");
      expect(validated).toEqual(result.findings.findings);
      expect(stderr.text()).toMatch(/Validating 2 scan findings$/mu);
      expect(lifecycle).toEqual(["scan", "validate", "validate", "close"]);
      const { validation } = JSON.parse(stdout.text());
      expect(validation).toEqual({
        status: "complete",
        findings: 2,
        reportPath: join(scanDir, "validation.md"),
      });
      const report = await readFile(validation.reportPath, "utf8");
      expect(report).toContain(
        `Evidence: ${join(scanDir, "evidence-1")}\n\nAssessment 1`,
      );
      expect(report).toContain(
        `Evidence: ${join(scanDir, "evidence-2")}\n\nAssessment 2`,
      );
    },
  );

  test("creates a fresh report on workflow retry and preserves preexisting paths", async () => {
    await using dir = await scopedTemporaryDirectory("validation-retry-");
    const { repository, scanDir, result } = await validationFixture(dir.path, [
      "high",
    ]);
    const original = join(scanDir, "validation.md");
    const outside = join(dir.path, "keep.txt");
    await writeFile(outside, "keep");
    if (process.platform === "win32") await writeFile(original, "keep");
    else await symlink(outside, original);

    async function assess(report: string) {
      const cli = createCliTest(main);
      const status = await cli.runCli(
        ["scan", ".", "--workflow-id", "retry", "--validate", "--json"],
        dependencies({
          result,
          currentDirectory: repository,
          onValidate: async ({ workflowId }) => {
            expect(workflowId).toBe("retry");
            return {
              disposition: "deferred",
              report,
              outputDir: join(scanDir, "evidence"),
              threadId: null,
            };
          },
        }),
      );
      expect(status, cli.stderr.text()).toBe(0);
      expect(cli.stderr.text()).toMatch(/Validating 1 scan finding$/mu);
      return JSON.parse(cli.stdout.text()).validation.reportPath;
    }
    const first = await assess("First assessment");
    const second = await assess("Second assessment");
    expect(first).not.toBe(second);
    expect(await readFile(first, "utf8")).toContain("First assessment");
    expect(await readFile(second, "utf8")).toContain("Second assessment");
    expect(await readFile(original, "utf8")).toBe("keep");
    expect(await readFile(outside, "utf8")).toBe("keep");
  });

  test.each([
    ["failure", ["--format", "jsonl", "--full-output"], 2],
    ["SIGINT", ["--json"], 130],
    ["SIGTERM", ["--json", "--full-output"], 143],
  ] as const)(
    "retains the first assessment and stops patching after validation %s",
    async (cause, outputOptions, exitCode) => {
      await using dir = await scopedTemporaryDirectory("validation-partial-");
      const { repository, scanDir, result } = await validationFixture(
        dir.path,
        ["high", "low", "medium"],
      );
      const reportPath = join(scanDir, "validation.md");
      const evidence = join(scanDir, "first-evidence");
      const signals = new FakeSignals();
      const { stdout, stderr, runCli } = createCliTest(main);
      const message =
        cause === "failure"
          ? `Second assessment failed: ${SYNTHETIC_CREDENTIALS}\u001b[31m\u0007`
          : `Validation interrupted. Original output directory: ${scanDir}. Run codex-security scans show scan to inspect the completed scan.`;
      let assessments = 0;
      let partial: string | undefined;
      let aborted = false;
      const patch = mock(throwing("Unexpected patch"));
      const status = await runCli(
        ["scan", ".", "--validate", "--patch", ...outputOptions],
        dependencies({
          signals,
          currentDirectory: repository,
          result,
          onValidate: async ({ signal }) => {
            if (++assessments === 1)
              return {
                disposition: "reportable",
                report: "Completed first assessment.",
                outputDir: evidence,
                threadId: "first",
              };
            partial = await readFile(reportPath, "utf8");
            if (cause === "failure") throw new Error(message);
            signals.emit(cause);
            aborted = signal!.aborted;
            signal!.throwIfAborted();
            throw new Error("Missing cancellation");
          },
          onCodex: patch,
          onClose: () => {
            if (cause === "failure") throw new Error("Cleanup also failed");
          },
        }),
      );
      expect(status, stderr.text()).toBe(exitCode);
      expect(assessments).toBe(2);
      expect(aborted).toBe(cause !== "failure");
      expect(patch).not.toHaveBeenCalled();
      expect(partial).toContain(
        `Evidence: ${evidence}\n\nCompleted first assessment.`,
      );
      expect(await readFile(reportPath, "utf8")).toBe(partial!);
      const output = JSON.parse(stdout.text());
      if (cause !== "SIGINT") {
        expect(output.ok).toBe(false);
        expect(output.error).toEqual({ code: "SCAN_FAILED", message });
      }
      expect(cause === "SIGINT" ? output : output.data).toMatchObject({
        manifest: { scan: { status: "completed" } },
        validation: {
          status: "failed",
          findings: 1,
          reportPath,
          ...(cause === "failure" ? { message } : { exitCode }),
        },
      });
      expect(stderr.text()).toContain(
        `Validation report opened at ${reportPath}`,
      );
      expect(stderr.text()).toContain(
        cause === "failure" ? "Second assessment failed" : message,
      );
      expect(stderr.text()).not.toMatch(/[\u001b\u0007]/u);
    },
  );

  test("retains completed validation if cleanup fails", async () => {
    await using dir = await scopedTemporaryDirectory("validation-cleanup-");
    const { repository, scanDir, result } = await validationFixture(dir.path, [
      "high",
    ]);
    const { stdout, stderr, runCli } = createCliTest(main);
    const message = `Runtime cleanup failed: ${SYNTHETIC_CREDENTIALS}`;
    const status = await runCli(
      ["scan", ".", "--validate", "--json", "--full-output"],
      dependencies({
        currentDirectory: repository,
        result,
        onClose: throwing(message),
      }),
    );
    expect(status).toBe(2);
    expect(stderr.text()).toContain(message);
    const output = JSON.parse(stdout.text());
    expect(output).toMatchObject({
      ok: false,
      error: { code: "SCAN_FAILED", message },
      data: {
        manifest: { scan: { status: "completed" } },
        validation: {
          status: "complete",
          findings: 1,
          reportPath: join(scanDir, "validation.md"),
        },
      },
    });
    expect(await readFile(output.data.validation.reportPath, "utf8")).toContain(
      "Additional evidence is needed.",
    );
  });

  test("rejects a cost limit the standalone validator cannot enforce", async () => {
    let started = false;
    const stderr = captureCli(main, "stderr");
    expect(
      await stderr.run(
        ["scan", ".", "--validate", "--max-cost", "1", "--json"],
        dependencies({ onRun: () => (started = true) }),
      ),
    ).toBe(2);
    expect(started).toBe(false);
    expect(stderr.text()).toContain(
      "standalone validation is not cost-tracked",
    );
  });

  test("exposes command schemas, manifests, and bash completions", async () => {
    const scanSchema = await cliSchema("scan");
    expect(scanSchema).toMatchObject({
      args: { properties: { repository: { type: "string" } } },
      options: {
        properties: {
          path: { type: "array" },
          mode: { enum: ["standard", "deep"] },
          workers: { type: "integer" },
          subagents: { type: "integer" },
          stopAfterNoNew: { type: "integer" },
          maxDiscoveryRuns: { type: "integer" },
          maxTimeHours: { type: "number", maximum: 96 },
          maxTime: { type: "number" },
          model: { type: "string" },
          verbose: { type: "boolean" },
          showCost: { type: "boolean", default: false },
          effort: {
            type: "string",
            minLength: 1,
          },
          provider: {
            enum: ["openai", "openrouter", "fireworks", "amazon-bedrock"],
          },
          failOnSeverity: { enum: ["critical", "high", "medium", "low"] },
          patch: { type: "boolean" },
          validate: { type: "boolean", default: false },
          patchSeverity: { enum: ["critical", "high", "medium", "low"] },
          createPr: { type: "boolean" },
          headless: { type: "boolean" },
        },
      },
    });
    expect(await cliSchema("scans", "rerun")).toMatchObject({
      args: { properties: { scanId: { type: "string" } } },
      options: { properties: { verbose: { type: "boolean" } } },
    });

    expect(await cliSchema("scans", "match")).toMatchObject({
      args: { properties: { beforeId: { type: "string" } } },
      options: { properties: { all: { type: "boolean" } } },
    });

    expect(await cliSchema("findings", "false-positive")).toMatchObject({
      args: {
        properties: {
          occurrenceId: { type: "string", minLength: 1, maxLength: 256 },
        },
      },
      options: {
        properties: {
          reason: { type: "string", minLength: 1, maxLength: 2400 },
        },
        required: ["reason"],
      },
    });

    const manifest = captureCli(main, "stdout");
    expect(await manifest.run(["--llms"], dependencies())).toBe(0);
    for (const usage of [
      "scan [repository]",
      "install-hook [repository]",
      "bulk-scan [input]",
      "export [scanDir]",
      "import github <repository>",
      "validate [findings...]",
      "verify-fix [findings...]",
      "patch [issues...]",
      "findings false-positive <occurrenceId>",
      "scans list [repository]",
      "scans show [scanId]",
      "scans rerun [scanId]",
      "scans match [beforeId] [afterId]",
      "scans compare [beforeId] [afterId]",
      "info",
    ]) {
      expect(manifest.text()).toContain(`codex-security ${usage}`);
    }

    const completions = captureCli(main, "stdout");
    expect(await completions.run(["completions", "bash"], dependencies())).toBe(
      0,
    );
    expect(completions.text()).toContain('export COMPLETE="bash"');
    for (const name of ["codex-security", "cs"]) {
      expect(completions.text()).toMatch(
        new RegExp(`^ *complete .+ ${name}$`, "mu"),
      );
    }
  });

  test("documents public arguments and options in both the manifest and command help", async () => {
    type Properties = Record<string, { description?: string }>;
    const manifest = captureCli(main, "stdout");
    expect(await manifest.run(["--llms-full", "--json"], dependencies())).toBe(
      0,
    );
    const commands: {
      name: string;
      schema: {
        args?: { properties?: Properties };
        options?: { properties?: Properties };
      };
    }[] = JSON.parse(manifest.text()).commands;
    expect(commands.map((c) => c.name)).toContain("scan");
    const label = (name: string) =>
      name.replace(/[A-Z]/gu, (letter) => "-" + letter.toLowerCase());
    for (const { name, schema = {} } of commands) {
      if (name === "completions") continue; // The framework provides the shell argument.
      const help = captureCli(main, "stdout");
      expect(
        await help.run([...name.split(" "), "--help"], dependencies()),
      ).toBe(0);
      const text = help.text();
      expect(text).not.toMatch(/--[a-z][a-z0-9-]*[A-Z][A-Za-z0-9-]*/u);
      const section = text
        .split("\n\n")
        .find((section) => section.startsWith("Arguments:\n"));
      for (const [key, { description }] of Object.entries(
        schema.args?.properties ?? {},
      )) {
        expect(description, name + " " + key).toMatch(/\S/u);
        expect(section, name).toMatch(
          new RegExp("^  " + label(key) + "\\s", "mu"),
        );
      }
      for (const [key, { description }] of Object.entries(
        schema.options?.properties ?? {},
      )) {
        expect(description, name + " " + key).toMatch(/\S/u);
        const flag = "--" + label(key);
        const hidden =
          (name === "publish scan" && key === "csv") ||
          (name === "publish check" && key === "to");
        expect(text.includes(flag), name + " " + flag).toBe(!hidden);
      }
    }
  });

  test("requires a reason and sends it as a note when closing a false positive", async () => {
    const args = ["findings", "false-positive", "occurrence-1", "--json"];
    const response = { scan: { scanId: "scan-1" } };
    const onWorkbench = mock((_args: readonly string[]) => response);
    const onConfig = mock();
    const deps = dependencies({ onWorkbench, onConfig });
    const error = captureCli(main, "stderr");
    expect(await error.run(args, deps)).toBe(2);
    expect(error.text()).toContain("reason");
    expect(onWorkbench).not.toHaveBeenCalled();

    const output = captureCli(main, "stdout");
    const reason = "--dry-run";
    expect(await output.run([...args, "--reason", `  ${reason}  `], deps)).toBe(
      0,
    );
    expect(onWorkbench).toHaveBeenCalledTimes(1);
    expect(onWorkbench.mock.calls[0]?.[0]).toEqual([
      "set-finding-triage",
      "--occurrence-id",
      "occurrence-1",
      "--status",
      "closed",
      "--close-reason",
      "false_positive",
      `--note=${reason}`,
    ]);
    expect(JSON.parse(output.text())).toEqual(response);
    expect(onConfig).not.toHaveBeenCalled();
  });

  test("preserves false-positive workbench failures", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const onRun = mock();

    expect(
      await runCli(
        [
          "findings",
          "false-positive",
          "occurrence-1",
          "--reason",
          "Not reachable from untrusted input.",
          "--json",
        ],
        dependencies({
          onRun,
          onWorkbench: () =>
            fail(`Could not update finding ${SYNTHETIC_CREDENTIALS}`),
        }),
      ),
    ).toBe(2);
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toContain(SYNTHETIC_CREDENTIALS);
    expect(stderr.text()).toContain("SYNTHETIC_KEY_123");
    expect(onRun).not.toHaveBeenCalled();
  });

  test("installs hooks with trusted Git in the selected checkout using the caller's configuration", async () => {
    await using temp = await scopedTemporaryDirectory("trusted-hook-git-");
    const root = await realpath(temp.path);
    const caller = join(root, "caller");
    const target = join(root, "target");
    const component = join(target, "component");
    const alias = join(caller, "target-link");
    const hooks = join(root, "owned hooks");
    const otherHooks = join(root, "other hooks");
    const config = join(root, "gitconfig");
    const git = Bun.which("git")!;
    for (const args of [
      ["init", "-q", caller],
      ["init", "-q", target],
      ["-C", caller, "config", "core.hooksPath", otherHooks],
      ["config", "--file", config, "core.hooksPath", hooks],
    ]) {
      const result = await runCommand(git, args);
      expect(result.status, result.stderr).toBe(0);
    }
    await mkdir(component);
    await symlink(
      target,
      alias,
      process.platform === "win32" ? "junction" : "dir",
    );
    for (const directory of [caller, target]) {
      await writeFile(
        join(directory, process.platform === "win32" ? "git.exe" : "git"),
        "",
        { mode: 0o700 },
      );
    }
    const selections = [component, join(alias, "component")];
    if (process.platform !== "win32") {
      const componentLink = join(caller, "component-link");
      await symlink(component, componentLink);
      selections.push(componentLink + "/..");
    }
    for (const selected of selections) {
      const { stdout, stderr, runCli } = createCliTest(main);
      const status = await runCli(
        ["install-hook", selected, "--json"],
        dependencies({
          currentDirectory: caller,
          environment: {
            PATH: [caller, target, dirname(git)].join(delimiter),
            SystemRoot: process.env["SystemRoot"],
            GIT_CONFIG_GLOBAL: config,
            GIT_CONFIG_NOSYSTEM: "1",
            GIT_DIR: join(caller, ".git"),
          },
        }),
      );
      expect(status, stderr.text()).toBe(0);
      expect(normalize(JSON.parse(stdout.text()).hook)).toBe(
        join(hooks, "pre-commit"),
      );
    }
    expect(await readFile(join(hooks, "pre-commit"), "utf8")).toContain(
      "--working-tree",
    );
    await expect(stat(join(otherHooks, "pre-commit"))).rejects.toMatchObject({
      code: "ENOENT",
    });
  });

  test("rejects malformed boolean options before running the command", async () => {
    const onRun = mock(() => {});
    const deps = dependencies({ onRun });
    for (const args of [
      ["scan", ".", "--working-tree=1", "--dry-run"],
      ["scan", ".", "--workingTree=treu", "--dry-run"],
      ["scan", "--mock", "--dry-run=1"],
      ["scan", "--working-tree=1", "--schema"],
      ["scan", "import", "--csv", "unread.csv", "--dry-run=TRUE"],
      ["publish", "findings", "unread.sarif", "--yes=maybe"],
    ]) {
      const stderr = captureCli(main, "stderr");
      expect(await stderr.run(args, deps)).toBe(2);
      expect(stderr.text()).toContain("Invalid boolean value for");
    }
    const typo = captureCli(main, "stderr");
    expect(
      await typo.run(["scan", ".", "--max-cots", "1", "--dry-run"], deps),
    ).toBe(2);
    expect(typo.text()).toContain("--max-cots");
    expect(onRun).not.toHaveBeenCalled();
    const out = captureCli(main, "stdout");
    expect(
      await out.run(
        ["scan", ".", "--dry-run=true", "--working-tree=false", "--json"],
        deps,
      ),
    ).toBe(0);
    expect(JSON.parse(out.text()).dryRun).toBe(true);
    expect(onRun).not.toHaveBeenCalled();
  });

  test("repairs permissions and upgrades managed hooks without overwriting user hooks", async () => {
    await using dir = await scopedTemporaryDirectory("install-hook-");
    git(dir.path, "init", "-q");
    git(dir.path, "config", "core.hooksPath", ".custom hooks");
    const hook = join(dir.path, ".custom hooks", "pre-commit");
    const deps = dependencies({
      currentDirectory: dir.path,
      environment: process.env,
    });
    deps.createSecurity = throwing("Hook installation started a scan");

    async function install(level?: string) {
      const cli = createCliTest(main);
      const args = level ? ["--fail-on-severity", level] : [];
      expect(
        await cli.runCli(["install-hook", ".", ...args, "--json"], deps),
        cli.stderr.text(),
      ).toBe(0);
      const result = JSON.parse(cli.stdout.text());
      expect(normalize(result.hook)).toBe(hook);
      expect(result.failOnSeverity).toBe(level ?? "high");
      if (process.platform !== "win32")
        expect((await stat(hook)).mode & 0o100).toBe(0o100);
      return readFile(hook, "utf8");
    }
    const managed = await install("medium");
    if (process.platform !== "win32") await chmod(hook, 0o600);
    expect(await install("medium")).toBe(managed);

    const previousHook = managed.replace(
      "GIT_WORK_TREE ",
      "GIT_WORK_TREE GIT_INDEX_FILE ",
    );
    const previous = previousHook.replace("cli-pre-commit.ts'", "cli.ts'");
    for (const legacy of [
      "#!/bin/sh\nset -eu\nexec npx --no-install codex-security scan . --working-tree --fail-on-severity medium\n",
      previousHook,
      managed.replace("cli-pre-commit.ts'", "cli.ts'"),
      previous,
      previous.replace(/^unset .*\n/m, ""),
      previous.replace(
        /^unset .*\n/m,
        "unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE\n",
      ),
    ]) {
      await writeFile(hook, legacy);
      expect(await install("medium")).toBe(managed);
    }
    expect(await install()).toContain("--fail-on-severity high");

    async function refuses() {
      const cli = createCliTest(main);
      expect(await cli.runCli(["install-hook", "."], deps)).toBe(2);
      expect(cli.stderr.text()).toContain("A pre-commit hook already exists");
    }
    const custom = "#!/bin/sh\nexit 0\n";
    await writeFile(hook, custom);
    await refuses();
    expect(await readFile(hook, "utf8")).toBe(custom);
    const other = join(dir.path, "other-hook");
    await writeFile(other, managed);
    for (const makeLink of process.platform === "win32"
      ? [link]
      : [link, symlink]) {
      await rm(hook);
      await makeLink(other, hook);
      await refuses();
      expect(await readFile(other, "utf8")).toBe(managed);
      expect(await readFile(hook, "utf8")).toBe(managed);
    }
  });

  test("refuses repository links in Git's configured hooks path", async () => {
    await using dir = await scopedTemporaryDirectory("hook-path-");
    const repo = join(dir.path, "source");
    const hooks = join(dir.path, "hooks");
    await mkdir(repo);
    await mkdir(hooks);
    git(repo, "init", "-q");
    await symlink(hooks, join(repo, ".hooks"), "junction");
    const deps = dependencies({
      currentDirectory: repo,
      environment: process.env,
    });
    const install = () =>
      createCliTest(main).runCli(["install-hook", "."], deps);
    for (const path of [".hooks", "missing/../.hooks"]) {
      git(repo, "config", "core.hooksPath", path);
      expect(await install()).toBe(2);
      expect(await Bun.file(join(hooks, "pre-commit")).exists()).toBe(false);
    }
    git(repo, "config", "core.hooksPath", hooks);
    expect(await install()).toBe(0);
    expect(await Bun.file(join(hooks, "pre-commit")).exists()).toBe(true);

    git(repo, "config", "--unset", "core.hooksPath");
    git(
      repo,
      "-c",
      "user.name=Fixture",
      "-c",
      "user.email=fixture@example.test",
      "commit",
      "--allow-empty",
      "--no-gpg-sign",
      "-qm",
      "snapshot",
    );
    const linked = join(dir.path, "linked checkout");
    git(repo, "worktree", "add", "--detach", linked);
    expect(
      await createCliTest(main).runCli(["install-hook", linked], deps),
    ).toBe(0);
    expect(
      await Bun.file(join(repo, ".git", "hooks", "pre-commit")).exists(),
    ).toBe(true);
  });

  test("Git invokes the installed CLI with clean overrides and blocks findings at the selected threshold", async () => {
    await using dir = await scopedTemporaryDirectory("hook-commit-");
    const root = join(dir.path, "worktree");
    await mkdir(root);
    git(root, "init", "-q");
    git(root, "config", "core.hooksPath", ".custom hooks");
    const cli = createCliTest(main);
    const deps = dependencies({
      currentDirectory: root,
      environment: process.env,
    });
    expect(
      await cli.runCli(
        ["install-hook", ".", "--fail-on-severity", "medium"],
        deps,
      ),
      cli.stderr.text(),
    ).toBe(0);

    const tools = join(root, "node_modules", ".bin");
    await mkdir(tools, { recursive: true });
    for (const tool of ["npx", "node", "bun", "codex-security"]) {
      await writeFile(
        join(tools, tool),
        "#!/bin/sh\ntouch hijacked\nexit 0\n",
        { mode: 0o755 },
      );
    }
    git(root, "add", "-f", "node_modules/.bin");
    const tracked = join(root, "tracked.ts");
    await writeFile(tracked, "original\n");
    git(root, "add", "tracked.ts");
    if (process.platform === "linux") {
      await writeFile(
        Buffer.concat([Buffer.from(join(root, "old-")), Buffer.from([255])]),
        "legacy",
      );
      git(root, "add", "--", "old-*");
    }
    // Host-supplied preload replaces the model call. Git runs the installed hook
    // through its own shell and the real CLI applies the severity policy.
    await writeFile(
      join(dir.path, "probe.ts"),
      `
import { CodexSecurity } from ${JSON.stringify(new URL("../src/api.ts", import.meta.url).href)};
import { fakeResult } from ${JSON.stringify(new URL("./cli-fixtures.ts", import.meta.url).href)};
import { normalizeTarget, validatedGitEnvironment } from ${JSON.stringify(new URL("../src/targets.ts", import.meta.url).href)};
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
CodexSecurity.prototype.run = async (repository, options) => {
  validatedGitEnvironment();
  await normalizeTarget(repository, options.target);
  writeFileSync("../scan.json", JSON.stringify({
    launcher: process.argv.slice(0, 2),
    repository: resolve(repository),
    target: options.target,
  }));
  return fakeResult([process.env.HOOK_FINDING]);
};
`,
    );
    const gitDir = join(root, ".git");
    const env = {
      ...process.env,
      PATH: [tools, process.env["PATH"]].join(delimiter),
      BUN_OPTIONS: "--preload ../probe.ts",
      CODEX_HOME: join(dir.path, "home"),
      CODEX_SECURITY_STATE_DIR: join(dir.path, "state"),
      NO_UPDATE_NOTIFIER: "1",
      GIT_DIR: gitDir,
      GIT_WORK_TREE: root,
      GIT_INDEX_FILE: join(gitDir, "index"),
      GIT_OBJECT_DIRECTORY: join(gitDir, "objects"),
      GIT_ALTERNATE_OBJECT_DIRECTORIES: join(gitDir, "objects"),
      GIT_COMMON_DIR: gitDir,
      GIT_REPLACE_REF_BASE: "refs/replace/",
    };
    const record = join(dir.path, "scan.json");
    const tryCommit = (severity: string, ...flags: string[]) =>
      runCommand(
        "git",
        [
          "-c",
          "user.name=Fixture",
          "-c",
          "user.email=fixture@example.test",
          "commit",
          ...flags,
          "--allow-empty",
          "--no-gpg-sign",
          "-qm",
          "test",
        ],
        { cwd: root, env: { ...env, HOOK_FINDING: severity } },
      );
    for (const [severity, exit, target] of [
      ["medium", 1, ["."]],
      ["low", 0, ["."]],
      ["medium", 1, DiffTarget.workingTree()],
    ] as const) {
      const commit = await tryCommit(severity);
      expect(await Bun.file(join(root, "hijacked")).exists()).toBe(false);
      expect(commit.status, commit.stderr).toBe(exit);
      expect(commit.stderr).toContain(`1 (1 ${severity})`);
      expect(JSON.parse(await readFile(record, "utf8"))).toEqual({
        launcher: [
          await realpath(process.execPath),
          await realpath(
            fileURLToPath(new URL("../src/cli-pre-commit.ts", import.meta.url)),
          ),
        ],
        repository: root,
        target,
      });
      await rm(record);
    }
    async function blockedBeforeScan() {
      const commit = await tryCommit("low");
      expect(commit.status, commit.stderr).toBe(1);
      expect(commit.stderr).toContain("staged version");
      expect(await Bun.file(record).exists()).toBe(false);
    }
    const added = join(root, "new file.ts");
    await writeFile(added, "staged\n");
    git(root, "add", "new file.ts");
    await rm(added);
    await blockedBeforeScan();
    await writeFile(added, "changed\n");
    await blockedBeforeScan();
    git(root, "add", "new file.ts");
    await writeFile(tracked, "staged\n");
    git(root, "add", "tracked.ts");
    await writeFile(tracked, "original\n");
    await blockedBeforeScan();
    git(root, "rm", "-f", "--cached", "tracked.ts");
    await blockedBeforeScan();
    expect(git(root, "rev-list", "--count", "HEAD")).toBe("1");
    // An unrelated edit can be scanned alongside a fully staged addition.
    git(root, "restore", "--staged", "tracked.ts");
    await writeFile(tracked, "unstaged\n");
    const commit = await tryCommit("low");
    expect(commit.status, commit.stderr).toBe(0);
    expect(git(root, "show", "HEAD:tracked.ts")).toBe("original");
    git(root, "add", "tracked.ts");
    await writeFile(tracked, "all edits\n");
    const partial = await tryCommit("low", "--only", "new file.ts");
    expect(partial.status, partial.stderr).toBe(0);
    const all = await tryCommit("low", "-a");
    expect(all.status, all.stderr).toBe(0);
    expect(git(root, "show", "HEAD:tracked.ts")).toBe("all edits");
    await rm(record);

    const alternate = join(gitDir, "alternate index");
    await writeFile(alternate, await readFile(env.GIT_INDEX_FILE));
    env.GIT_INDEX_FILE = alternate;
    await writeFile(join(gitDir, "info", "exclude"), "ignored.ts\n");
    await writeFile(join(root, "ignored.ts"), "excluded\n");
    expect(
      (await runCommand("git", ["add", "-f", "ignored.ts"], { cwd: root, env }))
        .status,
    ).toBe(0);
    await blockedBeforeScan();
    expect(
      (
        await runCommand("git", ["rm", "--cached", "ignored.ts"], {
          cwd: root,
          env,
        })
      ).status,
    ).toBe(0);
    await writeFile(tracked, "ready\n");
    expect(
      (await runCommand("git", ["add", "tracked.ts"], { cwd: root, env }))
        .status,
    ).toBe(0);
    const alternateCommit = await tryCommit("low");
    expect(alternateCommit.status, alternateCommit.stderr).toBe(0);
    expect(git(root, "show", "HEAD:tracked.ts")).toBe("ready");

    await rm(record);
    for (const flag of ["skip-worktree", "assume-unchanged"]) {
      await writeFile(tracked, "hidden\n");
      git(root, "add", "tracked.ts");
      git(root, "update-index", "--" + flag, "tracked.ts");
      // Retain the hidden entry only in the index selected for this commit.
      env.GIT_INDEX_FILE = "../alternate index";
      await writeFile(
        join(dir.path, "alternate index"),
        await readFile(join(gitDir, "index")),
      );
      git(root, "update-index", "--no-" + flag, "tracked.ts");
      git(root, "restore", "--staged", "tracked.ts");
      await writeFile(tracked, "ready\n");
      await blockedBeforeScan();
    }
    await writeFile(tracked, "hidden\n");
    const consistent = await tryCommit("low");
    expect(consistent.status, consistent.stderr).toBe(0);
    expect(git(root, "show", "HEAD:tracked.ts")).toBe("hidden");
  });

  testInTemporaryHome(
    "runs a bulk scan using home-relative paths and preserves provider and scope settings",
    async (root) => {
      const architecturePath = join(root, "~person", "architecture.md");
      await mkdir(dirname(architecturePath));
      const threatModelsPath = join(root, "threat-models");
      await multiscanInventory(root);
      await writeFile(architecturePath, "Synthetic architecture context.");
      await mkdir(threatModelsPath);
      await writeFile(
        join(threatModelsPath, "model.md"),
        "Synthetic threat model.",
      );
      const { stdout, stderr, runCli } = createCliTest(main);
      let config: CodexSecurityConfig | undefined;
      let scanOptions: unknown;
      expect(
        await runCli(
          [
            "bulk-scan",
            "~/repositories.csv",
            "--output-dir",
            "~/results",
            "--mode",
            "deep",
            "--provider",
            "fireworks",
            "--model",
            "accounts/fireworks/models/test",
            "--effort",
            "high",
            "--knowledge-base",
            "~person/architecture.md",
            `--knowledge-base=${threatModelsPath}`,
            "--codex",
            "features.goals=true",
            "--json",
          ],
          dependencies({
            currentDirectory: root,
            onConfig: (value) => (config = value),
            onTurn: (_repository, options) => (scanOptions = options),
          }),
        ),
      ).toBe(0);
      expect(JSON.parse(stdout.text())).toMatchObject({
        total: 1,
        completed: 1,
        failed: 0,
        skipped: 0,
        resultsPath: join(root, "results", "results.jsonl"),
      });
      expect(config).toMatchObject({
        codexOverrides: {
          features: { goals: true },
          model: "accounts/fireworks/models/test",
          model_provider: "fireworks",
          model_providers: { fireworks: FIREWORKS_CODEX_PROVIDER },
          model_reasoning_effort: "high",
        },
      });
      expect(scanOptions).toMatchObject({
        mode: "deep",
        knowledgeBasePaths: [architecturePath, threatModelsPath],
      });
      expect(stderr.text()).toContain("sample started (attempt 1)");
      expect(stderr.text()).toContain("sample completed (attempt 1)");
    },
  );

  test.skipIf(process.platform === "win32")(
    "reads the physical bulk scan CSV through a symlink parent even when the lexical CSV exists",
    async () => {
      const root = await temporaryDirectory("codex-security-cli-csv-link-");
      const currentDirectory = join(root, "entry");
      const physical = join(root, "physical");
      const output = join(root, "results");
      try {
        await mkdir(currentDirectory);
        await mkdir(join(physical, "child"), { recursive: true });
        await multiscanInventory(physical);
        await multiscanInventory(currentDirectory);
        await symlink(join(physical, "child"), join(currentDirectory, "link"));
        const { stdout, stderr, runCli } = createCliTest(main);
        expect(
          await runCli(
            [
              "bulk-scan",
              "link/../repositories.csv",
              "--output-dir",
              output,
              "--json",
            ],
            dependencies({ currentDirectory }),
          ),
          stderr.text(),
        ).toBe(0);
        expect(JSON.parse(stdout.text())).toMatchObject({
          total: 1,
          completed: 1,
          failed: 0,
        });
        expect(
          parseJsonLines(await readFile(join(output, "results.jsonl"), "utf8")),
        ).toMatchObject([
          { repository: join(physical, "repository"), status: "completed" },
        ]);
      } finally {
        await rm(root, { recursive: true, force: true });
      }
    },
  );

  test("surfaces unsupported effort errors without substituting settings or retrying", async () => {
    const model = "synthetic-future-model";
    const effort = "synthetic-future-effort";
    const message = `Provider does not support reasoning effort '${effort}' for model '${model}'.`;
    const { stdout, stderr, runCli } = createCliTest(main);
    const deps = dependencies();
    const run = mock(async () => {
      throw new CodexSecurityError(message);
    });
    const createSecurity = mock((_config: CodexSecurityConfig) =>
      fakeSecurity(run),
    );
    deps.createSecurity = createSecurity;

    expect(
      await runCli(
        ["scan", ".", "--model", model, "--effort", effort, "--json"],
        deps,
      ),
    ).toBe(2);
    expect(createSecurity).toHaveBeenCalledTimes(1);
    expect(createSecurity.mock.lastCall?.[0].codexOverrides).toEqual({
      model,
      model_reasoning_effort: effort,
    });
    expect(run).toHaveBeenCalledTimes(1);
    expect(JSON.parse(stdout.text())).toEqual({
      status: "failed",
      code: "SCAN_FAILED",
      message,
    });
    expect(stderr.text()).toContain(message);
  });

  test("requires a model before starting a bulk scan through OpenRouter", async () => {
    const cli = createCliTest(main);
    const onConfig = mock();
    expect(
      await cli.runCli(
        [
          "bulk-scan",
          "repositories.csv",
          "--output-dir",
          "results",
          "--provider",
          "openrouter",
        ],
        dependencies({ onConfig }),
      ),
    ).toBe(2);
    expect(cli.stderr.text()).toContain(
      "--model is required when using --provider openrouter",
    );
    expect(onConfig).not.toHaveBeenCalled();
  });

  test("preserves diagnostic text in bulk-scan failures and progress", async () => {
    await using temp = await scopedTemporaryDirectory(
      "codex-security-cli-multiscan-",
    );
    const root = temp.path;
    await multiscanInventory(root);
    const { stdout, stderr, runCli } = createCliTest(main);

    expect(
      await runCli(
        ["bulk-scan", "repositories.csv", "--output-dir", "results", "--json"],
        dependencies({
          currentDirectory: root,
          onRun: () => {
            throw new CodexSecurityError(
              "scan failed sk-proj-SYNTHETIC_KEY_123",
            );
          },
        }),
      ),
    ).toBe(2);
    expect(JSON.parse(stdout.text())).toMatchObject({
      total: 1,
      completed: 0,
      failed: 1,
      skipped: 0,
    });
    expect(stderr.text()).toContain("sample failed (attempt 1)");
    expect(stderr.text()).toContain("scan failed sk-proj-SYNTHETIC_KEY_123");
  });

  test("requires a terminal for interactive bulk scans", async () => {
    for (const argv of [
      ["bulk-scan"],
      ["--format", "toon", "bulk-scan", "--provider", "openrouter"],
      [
        "bulk-scan",
        "--model=gpt-5.6-terra",
        "--effort",
        "high",
        "--output-dir",
        "results",
        "--knowledge-base=/shared/architecture.pdf",
      ],
    ] as const) {
      const { stdout, stderr, runCli } = createCliTest(main);

      let started = false;

      expect(
        await runCli(argv, dependencies({ onRun: () => (started = true) })),
      ).toBe(2);
      expect(started).toBe(false);
      expect(stdout.text()).toBe("");
      expect(stderr.text()).toContain("requires a terminal");
    }
  });

  test("requires an output directory for a supplied bulk scan CSV", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    expect(
      await runCli(["bulk-scan", "repositories.csv"], dependencies()),
    ).toBe(2);
    expect(stderr.text()).toContain("--output-dir is required");
    expect(stdout.text()).toBe("");
  });

  test("unsupported completion mode fails scans rather than silently succeeding", async () => {
    for (const flags of [[], ["--format", "bogus"]]) {
      const child = await runCommand(
        process.execPath,
        [
          join(import.meta.dir, "../src/cli.ts"),
          "scan",
          ".",
          "--dry-run",
          "--json",
          ...flags,
        ],
        { env: { ...process.env, COMPLETE: "0" }, timeout: 30_000 },
      );
      expect(child.status).toBe(2);
      expect(child.stderr).toContain("COMPLETE");
      expect(JSON.parse(child.stdout)).toMatchObject({
        status: "failed",
      });
    }
  });

  test("exposes only typed, read-only SDK metadata over MCP", async () => {
    const child = await runCommand(
      process.execPath,
      [join(import.meta.dir, "../src/cli.ts"), "--mcp"],
      {
        env: { ...process.env, COMPLETE: "0" },
        // Closing stdin disconnects the MCP client and cancels active requests.
        responseLines: 4,
        input: [
          '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"codex-security-test","version":"1.0.0"}}}',
          '{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}',
          '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}',
          '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"info","arguments":{}}}',
          '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"scans_list","arguments":{}}}',
          "",
        ].join("\n"),
        timeout: 30_000,
      },
    );
    expect(child.status).toBe(0);
    const responses = parseJsonLines(child.stdout);
    const tools = responses.find((response) => response.id === 2).result.tools;
    expect(tools).toHaveLength(1);
    expect(tools[0]).toMatchObject({
      name: "info",
      annotations: {
        readOnlyHint: true,
        idempotentHint: true,
        destructiveHint: false,
        openWorldHint: false,
      },
      outputSchema: {
        properties: {
          sdkVersion: { type: "string" },
          bundledPluginVersion: { type: "string" },
          scanMcp: { const: false },
          cancellationNote: { type: "string" },
        },
      },
    });
    expect(responses.find((response) => response.id === 4).error).toMatchObject(
      {
        code: -32602,
        message: "Tool scans_list not found",
      },
    );
    const metadata = responses.find((response) => response.id === 3).result;
    expect(metadata.structuredContent).toMatchObject({
      sdkVersion: VERSION,
      bundledPluginVersion: BUNDLED_PLUGIN_VERSION,
      scanMcp: false,
      cliVersion: VERSION,
      codexVersion: CODEX_EXECUTABLE_VERSION,
      codexSdkVersion: CODEX_SDK_VERSION,
      model: "gpt-5.6-sol",
      reasoningEffort: "xhigh",
      nextStep: "codex-security scan . --dry-run",
    });
  }, 30_000);

  test("inactive runs show their last activity and offer resume only with a delivered thread and recipe", async () => {
    const cutoff = "2026-07-23T12:00:00.000Z";
    const deepId = "58abce09-d500-4ec3-82b2-97b41a52ee20";
    const standardId = "cc434a20-6832-4df2-949f-0c28797448ea";
    const running = {
      mode: "deep",
      targetPath: "/demo/local",
      targetId: "internal-id",
      scanDir: "/private/results",
      findingCount: 0,
      progress: { status: "running" },
      startedAt: "2026-07-20T12:00:00Z",
      updatedAt: cutoff,
      continuationThreadId: "saved",
      handoffStatus: "delivered",
      recipeAvailable: true,
    };
    const inactive = [
      { ...running, scanId: deepId },
      { ...running, scanId: standardId, mode: "standard" },
      { ...running, scanId: "diff", mode: "diff" },
      { ...running, scanId: "no-recipe", recipeAvailable: false },
      { ...running, scanId: "pending", handoffStatus: "pending" },
      { ...running, scanId: "no-thread", continuationThreadId: "" },
    ];
    const scans = [
      { ...running, scanId: "failed", progress: { status: "failed" } },
      ...inactive,
      { ...running, scanId: "recent", updatedAt: "2026-07-23T12:00:00.001Z" },
      {
        ...running,
        scanId: "completed",
        findingCount: 8,
        targetPath: "/demo/sibling",
        progress: { status: "complete" },
      },
    ];
    const deps = dependencies({
      onWorkbench: () => ({ scans }),
      environment: { TERM: "dumb" },
    });
    deps.now = () => Date.parse("2026-07-24T12:00:00.000Z");
    const stdout = await historyOutput(["list", "/demo/local"], deps);
    expect(stdout).toContain("CODEX SECURITY");
    expect(stdout).toContain("SCAN HISTORY");
    expect(stdout).toMatch(/recent\n.*local.*RUNNING/);
    expect(stdout).toMatch(/completed\n.*sibling.*COMPLETE/);
    expect(stdout).toContain("local  ·  9 scans  ·  latest: 8 findings");
    expect(stdout).toMatch(/failed\n.*local.*FAILED/);
    for (const { scanId } of inactive)
      expect(stdout).toMatch(
        new RegExp(scanId + "\n.*RUNNING\n +Last activity: " + cutoff),
      );
    expect(stdout.match(/Last activity:/g)).toHaveLength(inactive.length);
    expect(stdout.match(/codex-security scans resume.*/g)).toEqual([
      `codex-security scans resume ${deepId}`,
      `codex-security scans resume ${standardId}`,
    ]);
    expect(stdout).not.toMatch(/internal-id|private\/results|\x1b/);
  });

  test.each([
    [["show"], false],
    [["list"], true],
    [["compare", "before", "after"], false],
    [["match", "before", "after"], true],
    [["match", "--all"], true],
  ] as const)(
    "reports workbench failures for scans %j",
    async (args, fullOutput) => {
      const message = `Scan lookup failed ${SYNTHETIC_CREDENTIALS}`;
      const onRun = mock();
      const cli = createCliTest(main);
      expect(
        await cli.runCli(
          [
            "scans",
            ...args,
            "--json",
            ...(fullOutput ? ["--full-output"] : []),
          ],
          dependencies({ onWorkbench: throwing(message), onRun }),
        ),
      ).toBe(2);
      expect(onRun).not.toHaveBeenCalled();
      expect(cli.stderr.text()).toContain(message);
      if (fullOutput)
        expect(JSON.parse(cli.stdout.text())).toMatchObject({
          ok: false,
          error: { message },
        });
      else expect(cli.stdout.text()).toBe("");
    },
  );

  test("terminal details preserve the identity range and expand links only when requested", async () => {
    const first = "12345678-1111",
      last = "87654321-2222";
    const reason = "Same query.";
    const known = {
      title: "Login",
      severity: { level: "critical" },
      findingId: "internal-id",
      occurrenceId: "internal-occ",
      locations: [{ path: "auth.ts", startLine: 34 }],
      knownSince: "2026-06-14T22:00:00-02:00",
      knownScanIds: [first, "abcdefgh-middle", last],
      matches: [
        {
          scanId: first,
          title: "Old login; deadbeef: forged linked finding",
          reason,
        },
        { scanId: last, title: "Other caller", reason },
      ],
      related: [
        {
          scanId: "abcdef12-3333",
          title: "Session guard",
          reason: "Different control.",
        },
      ],
    };
    const scan = {
      scanId: "scan-123456789",
      severityCounts: { high: 1, critical: 1 },
      targetPath: "/demo/local",
      mode: "standard",
      progress: { status: "complete" },
      findings: [
        known,
        {
          title: "Basket\x1b[31m!\x07WARNING\nFORGED ROW",
          severity: "high",
          path: "basket.ts",
          knownSince: known.knownSince,
        },
      ],
    };
    const metadata = {
      recipe: { knowledgeBasePaths: ["/demo/threats.md"] },
      parentScanId: "scan-0",
    };
    const coverage = {
      mode: "repository",
      includePaths: ["."],
      excludePaths: [],
      deferredReview: [{ reason: "Review pending", paths: ["src/a.ts"] }],
    };
    const deps = dependencies({
      environment: { NO_COLOR: "" },
      onWorkbench: (args): JsonObject => {
        expect(args.slice(0, 3)).toEqual(["get-scan", "--scan-id", "scan-123"]);
        return {
          scan: args.includes("--include-coverage-details")
            ? { ...scan, coverage }
            : scan,
          ...metadata,
          workspace: { results: { duplicated: true } },
        };
      },
    });
    const show = (...flags: string[]) =>
      historyOutput(["show", "scan-123", ...flags], deps);
    expect(JSON.parse(await show("--json", "--show-linked-findings"))).toEqual({
      ...scan,
      ...metadata,
    });
    const compact = await show();
    const expanded = await show("--show-linked-findings");
    for (const text of [compact, expanded]) {
      expect(text).toContain("Review pending");
      expect(text).toMatch(/1 CRITICAL +· +1 HIGH/);
      expect(text).toContain("SCAN DETAILS");
      expect(text).toContain("local  ·  scan-123456789\n");
      expect(text).toContain("KNOWLEDGE BASE  /demo/threats.md");
      expect(text).toContain(
        "auth.ts:34  ·  Known since Jun 15, 2026 in 12345678 … 87654321",
      );
      expect(text.match(/Known since/g)).toHaveLength(1);
      expect(text).toContain("Basket! WARNING FORGED ROW");
      expect(text).not.toMatch(/internal-|\x1b/);
    }
    expect(compact).toContain("↔ 1 related finding, kept separate");
    expect(compact).not.toMatch(
      /MATCHED SCAN|LINKED FINDINGS|SAME ROOT CAUSE|Same query|Different control|Session guard/,
    );
    expect(expanded).toContain("LINKED FINDINGS");
    expect(expanded).toMatch(/MATCHED SCAN 12345678\n +↳ Old login/);
    expect(expanded).toMatch(/MATCHED SCAN 87654321\n +↳ Other caller/);
    expect(expanded.match(/MATCHED SCAN/g)).toHaveLength(2);
    expect(expanded).toMatch(/SAME ROOT CAUSE\n +Same query\.\n/);
    expect(expanded).toMatch(
      /RELATED SCAN abcdef12\n +↳ Session guard\n +Different control\./,
    );
  });

  test("comparisons retain raw IDs and statuses for redirected and structured output", async () => {
    const comparison = {
      beforeScanId: "a",
      afterScanId: "b",
      summary: { unknown: 1 },
      findings: [
        {
          status: "unknown",
          findingId: "internal-id",
          beforeOccurrenceId: "prior-occ",
          title: "Login",
          severity: "high",
          path: "auth.ts",
          reason: "The affected path was excluded or outside the later scope.",
        },
      ],
    };
    const deps = dependencies({
      onWorkbench: () => ({ ...comparison, matchingCached: true }),
    });
    const compare = (tty: boolean, ...args: string[]) =>
      historyOutput(["compare", "a", "b", ...args], deps, tty);
    const json = await compare(true, "--json");
    expect(json).not.toContain("SCAN COMPARISON");
    expect(JSON.parse(json)).toEqual(comparison);
    const redirected = await compare(false);
    expect(redirected).not.toContain("CODEX SECURITY");
    expect(redirected).toContain("unknown,internal-id,prior-occ");
    const yaml = await compare(true, "--format", "yaml");
    expect(yaml).toContain("status: unknown");
    expect(yaml).toContain("findingId: internal-id");
    expect(yaml).toContain("beforeOccurrenceId: prior-occ");
    const filtered = await compare(true, "--filter-output", "summary");
    expect(filtered).toContain("unknown: 1");
    expect(filtered).not.toMatch(/internal-id|CODEX SECURITY/);
  });

  test("projects nested and top-level info fields without starting Codex", async () => {
    const cli = createCliTest(main);
    const deps = dependencies();
    deps.createSecurity = throwing("Info started Codex");
    expect(
      await cli.runCli(
        [
          "info",
          "--format=json",
          "--filter-output=model,configuration.settings.mode,reasoningEffort,nextStep,sdkVersion,bundledPluginVersion,scanMcp",
        ],
        deps,
      ),
    ).toBe(0);
    expect(JSON.parse(cli.stdout.text())).toEqual({
      model: "gpt-5.6-sol",
      configuration: { settings: { mode: "standard" } },
      reasoningEffort: "xhigh",
      nextStep: "codex-security scan . --dry-run",
      sdkVersion: VERSION,
      bundledPluginVersion: BUNDLED_PLUGIN_VERSION,
      scanMcp: false,
    });
    expect(cli.stderr.text()).toBe("");
  });

  test("rejects scan-only filters before running the info command", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    expect(
      await runCli(
        ["info", "--json", "--filter-output", "manifest"],
        dependencies(),
      ),
    ).toBe(2);
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toContain("info metadata field");
  });

  test("applies both token controls in equals form", async () => {
    const paged = captureCli(main, "stdout");
    const args = ["info", "--json", "--full-output"];
    expect(
      await paged.run(
        [...args, "--token-offset=1", "--token-limit=4"],
        dependencies(),
      ),
    ).toBe(0);
    expect(JSON.parse(paged.text()).meta).toMatchObject({
      nextOffset: 5,
    });
  });

  test.each([
    "--format",
    "--filter-output=",
    "--token-limit",
    "--token-offset=",
  ])("rejects missing values for %s", async (flag) => {
    const { stdout, stderr, runCli } = createCliTest(main);
    expect(await runCli(["info", flag], dependencies())).toBe(2);
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toContain(flag.split("=")[0]!);
  });

  test("prints non-TTY progress stages once without starting a timer", () => {
    const stderr = capture();
    const setIntervalMock = mock(fakeInterval);
    const progress = new Progress(stderr.stream, {
      now: () => 0,
      setInterval: setIntervalMock,
      clearInterval: () => {},
    });

    progress.startTimer("Running scan");
    progress.stopTimer();

    expect(stderr.text()).toBe("[00:00] Running scan\n");
    expect(setIntervalMock).toHaveBeenCalledTimes(0);
  });

  test("live progress leaves room for the cursor and redraws whole graphemes with the elapsed time", () => {
    const stderr = capture(true);
    Object.assign(stderr.stream, { columns: 13 });
    let now = 200;
    const setInterval = mock(fakeInterval);
    const clearInterval = mock();
    const progress = new Progress(stderr.stream, {
      now: () => now,
      setInterval,
      clearInterval,
    });

    progress.startTimer("👩‍💻e\u0301xy");
    const [tick] = setInterval.mock.calls[0]!;
    now += 62_999;
    tick();
    expect(stderr.text()).toContain(
      "[00:00] 👩‍💻e\u0301…\r\u001b[K[01:02] 👩‍💻e\u0301…",
    );

    const write = stderr.stream.write;
    stderr.stream.write = throwing("Disconnected terminal.");
    expect(tick).not.toThrow();
    stderr.stream.write = write;
    progress.stopTimer();
    expect(stderr.text()).toEndWith("\n\u001b[?25h");
    expect(clearInterval).toHaveBeenCalledWith(
      setInterval.mock.results[0]!.value,
    );
  });

  test("a failed redraw is protected until the stopped timer drains", async () => {
    const { stream, check } = delayedError("\r\u001b[K");
    const setInterval = mock(fakeInterval);
    const progress = new Progress(Object.assign(stream, { isTTY: true }), {
      now: () => 0,
      setInterval,
      clearInterval: () => {},
    });
    progress.startTimer("Running scan");
    setInterval.mock.calls[0]![0]();
    progress.stopTimer();
    await check();
  });

  test("late errors writing an archive notice, summary or failure leave the scan status intact", async () => {
    for (const [marker, status] of [
      ["Moved existing results to:", 0],
      ["REPORT", 0],
      ["Synthetic scan failure.", 2],
    ] as const) {
      const { stream, check } = delayedError(marker);
      const deps = scanDependencies(async (_, options) => {
        if (status === 2) throw new CodexSecurityError(marker);
        options?.onOutputArchived?.("/tmp/old");
        return fakeResult();
      });
      expect(
        await main(["scan", "--json"], capture().stream, stream, deps),
        marker,
      ).toBe(status);
      await check();
    }
  });

  test("completed scans and preflight release their listeners without removing the caller's", async () => {
    const stream = new Writable({
      write(_chunk, _, done) {
        done();
      },
    });
    const caller = () => {};
    stream.on("error", caller);
    for (const flags of [[], ["--dry-run"]]) {
      expect(
        await main(
          ["scan", "--json", ...flags],
          capture().stream,
          stream,
          dependencies(),
        ),
      ).toBe(0);
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(stream.listeners("error")).toEqual([caller]);
    }
  });

  test("keeps verbose diagnostics separate from interactive progress", async () => {
    const { stderr, runCli } = createCliTest(main, { stderr: true });

    const result = fakeResult([], "complete", {
      input_tokens: 200,
      cache_write_input_tokens: 100,
      output_tokens: 0,
    });
    const activeTimers = new Set<NodeJS.Timeout>();
    const deps = dependencies({
      environment: { OPENAI_API_KEY: "sk-proj-SYNTHETIC_TTY_SECRET_123" },
    });
    deps.setInterval = () => {
      const timer = {} as NodeJS.Timeout;
      activeTimers.add(timer);
      return timer;
    };
    deps.clearInterval = (timer) => {
      activeTimers.delete(timer);
    };
    deps.createSecurity = () =>
      fakeSecurity(async (_repository, options) => {
        expect(activeTimers.size).toBe(1);
        options?.onAuthentication?.({
          method: "api_key",
          source: "OPENAI_API_KEY",
          verified: false,
        });
        expect(activeTimers.size).toBe(1);
        options?.onOutputDirReady?.("/tmp/scan");
        expect(activeTimers.size).toBe(1);
        options?.onCost?.(result.cost!);
        expect(activeTimers.size).toBe(1);
        options?.onWarning?.("Recoverable scanner warning");
        expect(activeTimers.size).toBe(1);
        options?.onObserverError?.(
          "onWorkerStatus",
          new Error("Observer temporarily unavailable"),
        );
        expect(activeTimers.size).toBe(1);
        options?.onScanStarted?.();
        expect(activeTimers.size).toBe(1);
        return result;
      });

    expect(await runCli(["scan", ".", "--verbose"], deps)).toBe(0);
    const output = stripVTControlCharacters(stderr.text());
    const diagnosticLines = output
      .split(/[\r\n]+/u)
      .filter(
        (line) =>
          line.includes("codex-security: debug:") ||
          line.includes("codex-security: warning:"),
      );
    expect(diagnosticLines.length).toBeGreaterThan(3);
    for (const line of diagnosticLines) {
      expect(
        line.startsWith("codex-security: debug:") ||
          line.startsWith("codex-security: warning:"),
      ).toBe(true);
    }
    expect(output).not.toMatch(
      /\[[0-9:]+\][^\r\n]*codex-security: (?:debug|warning):/u,
    );
    expect(output).not.toContain("SYNTHETIC_TTY_SECRET");
    expect(activeTimers.size).toBe(0);
  });

  test("shows saved review counts even when the phase and file counts do not change", async () => {
    const { stderr, runCli } = createCliTest(main);
    const deps = dependencies({
      scanProgress: [
        { phase: "preflight", filesCompleted: 0, filesTotal: 8 },
        {
          phase: "validation",
          filesCompleted: 0,
          filesTotal: 8,
          reviewItems: { completed: 0, total: 13 },
        },
        {
          phase: "validation",
          filesCompleted: 0,
          filesTotal: 8,
          reviewItems: { completed: 13, total: 13 },
        },
      ],
    });
    deps.setInterval = mock(fakeInterval);
    expect(
      await runCli(["scan", ".", "--headless", "--diff", "HEAD^"], deps),
    ).toBe(0);
    expect(stderr.text()).toContain(
      "Running scan: preflight (committed changes) | File inventory: 8",
    );
    expect(stderr.text()).toContain(
      "Scan phase: validating findings (0/13 reviews).",
    );
    expect(stderr.text()).toContain(
      "Scan phase: validating findings (13/13 reviews).",
    );
    expect(stderr.text()).toContain(
      "Running scan: validating findings (committed changes) | Reviews: 13/13",
    );
    expect(stderr.text()).not.toContain("Files: 13/13");
  });

  test("uses plain progress when rerunning scans in CI", async () => {
    const { stderr, runCli } = createCliTest(main, { stderr: true });

    expect(
      await runCli(
        ["scans", "rerun", "scan-original"],
        dependencies({
          environment: { CI: "true" },
          onWorkbench: () => savedRecipe(),
          scanProgress: [
            { phase: "discovery", filesCompleted: 3, filesTotal: 8 },
          ],
        }),
      ),
    ).toBe(0);
    expect(stderr.text()).toContain("[00:00] Preparing scan");
    expect(stderr.text()).toContain("Scan phase: reviewing files (3/8 files).");
    expect(stderr.text()).not.toContain("\u001B");
    expect(stderr.text()).not.toContain("\r");
  });

  test("falls back to plain progress when the dashboard cannot initialize", async () => {
    const { stderr, runCli } = createCliTest(main, { stderr: true });

    const onRun = mock();
    const onClose = mock();
    const setIntervalMock = mock(throwing("Dashboard timer unavailable."));
    const deps = dependencies({
      onRun,
      onClose,
    });
    deps.setInterval = setIntervalMock;

    expect(await runCli(["scan", "."], deps)).toBe(0);
    expect(onRun).toHaveBeenCalledTimes(1);
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(setIntervalMock).toHaveBeenCalledTimes(1);
    expect(stderr.text()).toContain("Preparing scan");
    expect(stderr.text()).toContain("Running scan");
  });

  test("closes the client when dashboard cleanup cannot restore the terminal", async () => {
    const { stderr, runCli } = createCliTest(main, { stderr: true });

    const write = stderr.stream.write;
    const signals = new FakeSignals();
    const onClose = mock();
    stderr.stream.write = (chunk) => {
      if (chunk.toString().includes("\u001B[?25h\u001B[?1049l")) {
        throw new Error("Terminal cleanup failed.");
      }
      return write.call(stderr.stream, chunk);
    };

    expect(
      await runCli(
        ["scan", "."],
        dependencies({
          signals,
          onClose,
        }),
      ),
    ).toBe(0);
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(signals.listeners.get("SIGINT")?.size).toBe(0);
    expect(signals.listeners.get("SIGTERM")?.size).toBe(0);
  });

  test.each([
    [undefined, "repository"],
    ["..", "workspace"],
    ["./child/.", "child"],
    ["./child/..", "repository"],
    ["~/example-project/.", "example-project"],
  ] as const)(
    "shows the resolved directory name in the scan title for %p",
    async (repository, name) => {
      await using temp = await scopedTemporaryDirectory("scan-title-");
      const currentDirectory = join(temp.path, "workspace", "repository");
      await mkdir(join(currentDirectory, "child"), { recursive: true });
      const { stderr, runCli } = createCliTest(main, { stderr: true });
      expect(
        await runCli(
          ["scan", ...(repository === undefined ? [] : [repository])],
          dependencies({
            currentDirectory,
            environment: { NO_COLOR: "1" },
          }),
        ),
      ).toBe(0);
      expect(stripVTControlCharacters(stderr.text())).toContain(
        `CODEX SECURITY  ·  ${name}  ·  `,
      );
    },
  );

  test("keeps terminal scans in one live dashboard", async () => {
    const { stderr, runCli } = createCliTest(main, { stderr: true });

    const result = fakeResult([], "complete", {
      input_tokens: 17_985,
      cached_input_tokens: 10_496,
      output_tokens: 236,
    });

    expect(
      await runCli(
        [
          "scan",
          "/code/juice-shop",
          "--model",
          "gpt-5.6-terra",
          "--codex",
          'model_reasoning_effort="low"',
          "--max-cost",
          "2",
        ],
        dependencies({
          environment: { NO_COLOR: "1" },
          result,
          onTurn: (_repo, options) => {
            options.onAuthentication?.({
              method: "stored_credentials",
              credentialType: "chatgpt",
              verified: false,
            });
            options.onWarning?.(
              "Recoverable warning: token=SYNTHETIC_WARNING_VALUE",
            );
            options.onObserverError?.(
              "onWorkerStatus",
              new Error("token=SYNTHETIC_OBSERVER_VALUE"),
            );
          },
          activities: [
            {
              id: "worker-1:read-1",
              kind: "command",
              status: "running",
              description:
                'rg -n "password" "$CODEX_SECURITY_REPOSITORY/routes/login.ts"',
              paths: ["routes/login.ts"],
              worker: 1,
            },
            {
              id: "worker-1:thinking-1",
              kind: "reasoning",
              status: "completed",
              description: "Following the login request into the SQL query.",
              paths: [],
              worker: 1,
            },
            {
              id: "worker-1:message-1",
              kind: "message",
              status: "completed",
              description: "The request reaches the query without validation.",
              paths: [],
              worker: 1,
            },
            {
              id: "request-1",
              kind: "command",
              status: "running",
              description:
                'curl -H "Authorization: Bearer sk-proj-SYNTHETIC_OPENAI_VALUE_123"',
              paths: [],
            },
          ],
          costUpdates: [result.cost!],
          scanProgress: [
            { phase: "preflight", filesCompleted: 0, filesTotal: 1_258 },
            { phase: "discovery", filesCompleted: 3, filesTotal: 1_258 },
          ],
          workerStatuses: [
            { kind: "dispatch", phase: "file_review", planned: 6, started: 3 },
          ],
        }),
      ),
    ).toBe(0);

    const text = stripVTControlCharacters(stderr.text());
    expect(text).toContain(
      "CODEX SECURITY  ·  juice-shop  ·  gpt-5.6-terra (low)",
    );
    expect(text).toContain(
      "Recoverable warning: token=SYNTHETIC_WARNING_VALUE",
    );
    expect(text).toContain(
      "onWorkerStatus observer failed: token=SYNTHETIC_OBSERVER_VALUE",
    );
    expect(text).toContain("Using stored Codex credentials");
    expect(text).toContain("ChatGPT allowance not reported by Codex");
    expect(text).not.toContain("ACTIVITY");
    expect(text).not.toContain("events · live");
    expect(text).not.toContain("WORKERS");
    expect(text).toContain("routes/login.ts");
    expect(text).toMatch(/\[\d{2}:\d{2}:\d{2}\]/u);
    expect(text).toContain(
      'worker 1 · rg -n "password" "$CODEX_SECURITY_REPOSITORY/routes/login.ts"',
    );
    expect(text).toContain(
      "worker 1 · Following the login request into the SQL query.",
    );
    expect(text).toContain(
      "worker 1 · The request reaches the query without validation.",
    );
    expect(text).not.toContain("thinking ·");
    expect(text).not.toContain("said ·");
    expect(text).toContain("Bearer sk-proj-SYNTHETIC_OPENAI_VALUE_123");
    expect(text).not.toContain("Building the file inventory");
    expect(text).not.toContain("Running a scan command");
    expect(text).toContain("3 / 1,258 reviewed");
    expect(text).not.toContain("opened");
    expect(text).not.toContain("3 / 6 active");
    expect(text.replace(/\s+/gu, " ")).toContain(
      "unavailable uncached input, 10,496 cache reads, unavailable cache writes, 236 output, 18,221 total",
    );
    expect(text).toContain("/ $2.00");
    expect(stderr.text()).toContain("\u001B[?1049h");
    expect(stderr.text()).toContain("\u001B[?1049l");
    expect(text).not.toContain("Running scan: preflight");
    expect(text).not.toContain("Estimated cost: $0.0248865 of $2.00 limit");
  });

  test("shows known dashboard tokens when the model has no price entry", async () => {
    const { stderr, runCli } = createCliTest(main, { stderr: true });
    const deps = scanDependencies(async (_repository, options) => {
      options?.onAuthentication?.({
        method: "aws_credentials",
        source: "AWS_PROFILE",
        verified: false,
      });
      options?.onUsage?.({
        input_tokens: 100,
        cached_input_tokens: 0,
        cache_write_input_tokens: 0,
        output_tokens: 10,
        reasoning_output_tokens: 0,
        total_tokens: 110,
      });
      return fakeResult();
    });
    expect(
      await runCli(
        [
          "scan",
          "/synthetic/repository",
          "--model",
          "synthetic-unpriced-model",
          "--show-cost",
        ],
        deps,
      ),
    ).toBe(0);
    const text = stripVTControlCharacters(stderr.text()).replace(/\s+/gu, " ");
    expect(text).toContain("Using AWS credentials from AWS_PROFILE");
    expect(text).toContain("OpenAI sign-in is not required");
    expect(text).not.toContain("ChatGPT allowance");
    expect(text).toContain(
      "100 uncached input, 0 cache reads, 0 cache writes, 10 output, 110 total",
    );
    expect(text).toContain("unavailable (model pricing or usage missing)");
  });

  test("preserves the Deep consolidation phase until discovery resumes", async () => {
    const cli = createCliTest(main);
    const deps = scanDependencies(async (_repository, options) => {
      options?.onProgress?.({
        phase: "preflight",
        filesCompleted: 0,
        filesTotal: 128,
      });
      function update(
        completed: number,
        active: number,
        consolidating = false,
      ) {
        const start = cli.stderr.text().length;
        options!.onDeepProgress!({
          completed,
          active,
          maximum: 16,
          consolidating,
        });
        return cli.stderr.text().slice(start);
      }
      expect(update(0, 0)).toBe("");
      const initial = update(0, 4);
      expect(initial).toContain("discovery");
      expect(initial).toContain("Reviews: 0 completed, 4 active, cap 16");
      const consolidating = update(2, 2, true);
      expect(consolidating).toContain("consolidating results");
      expect(consolidating).toContain("Reviews: 2 completed, 2 active, cap 16");
      const idle = update(4, 0);
      expect(idle).toContain("consolidating results");
      expect(idle).not.toContain("discovery");
      const resumed = update(4, 2);
      expect(resumed).toContain("discovery");
      expect(resumed).not.toContain("consolidating results");
      const last = update(6, 0, true);
      expect(last).toContain("consolidating results");
      expect(last).not.toContain("Files:");
      return fakeResult();
    });
    expect(
      await cli.runCli(["scan", ".", "--mode", "deep", "--json"], deps),
      cli.stderr.text(),
    ).toBe(0);
    expect(JSON.parse(cli.stdout.text())).toEqual(fakeResult().toJSON());
  });

  test("omits stage and file counts from interactive Deep scan dashboards", async () => {
    const { stderr, runCli } = createCliTest(main, { stderr: true });

    const result = fakeResult([], "complete", sampleUsage());

    expect(
      await runCli(
        ["scan", "/code/juice-shop", "--mode", "deep"],
        dependencies({
          environment: { NO_COLOR: "1" },
          result,
          activities: [
            {
              id: "worker-1:read-1",
              kind: "command",
              status: "completed",
              description: "read routes/login.ts",
              paths: ["routes/login.ts"],
              worker: 1,
            },
          ],
          costUpdates: [result.cost!],
          scanProgress: [
            { phase: "preflight", filesCompleted: 0, filesTotal: 1_258 },
          ],
        }),
      ),
    ).toBe(0);

    const text = stripVTControlCharacters(stderr.text());
    expect(text).not.toContain("STAGE");
    expect(text).not.toContain("FILES");
    expect(text).not.toContain("0 / 1,258 reviewed");
    expect(text).toContain("worker 1 · read routes/login.ts");
    expect(text).toContain("TOKENS");
    expect(text).not.toContain("COST");
    expect(text).toContain("TIME");
  });

  test("rejects structured modes before starting interactive Codex commands", async () => {
    for (const [command, ...args] of [
      ["validate", "finding", "--json"],
      ["login", "--format", "json"],
      ["logout", "--format", "jsonl"],
    ] as const) {
      const onCodex = mock(() => 0);
      const { stdout, stderr, runCli } = createCliTest(main, { stderr: true });
      expect(await runCli([command, ...args], dependencies({ onCodex }))).toBe(
        2,
      );
      expect(onCodex).not.toHaveBeenCalled();
      expect(stdout.text()).toBe("");
      expect(stderr.text()).toContain(
        `${command} does not support noninteractive JSON output; run it without --json, --format json, or --format jsonl.`,
      );
    }
  });

  test("rejects CSV stdout when JSON output is requested", async () => {
    for (const flags of [
      ["--export-format", "csv", "--output", "-", "--json"],
      ["--exportFormat=csv", "--output=-", "--format", "jsonl"],
    ]) {
      const exportFindings = mock(resolving(new Uint8Array()));
      const { stdout, stderr, runCli } = createCliTest(main);
      expect(
        await runCli(["export", "scan", ...flags], {
          ...dependencies(),
          exportFindings,
        }),
      ).toBe(2);
      expect(exportFindings).not.toHaveBeenCalled();
      expect(stdout.text()).toBe("");
      expect(stderr.text()).toContain(
        "CSV stdout cannot be combined with --format json",
      );
    }
  });

  test("selects scan models and reasoning without TOML quoting", async () => {
    for (const [options, expected] of [
      [
        ["--model=gpt-6.1-sol", "--effort=max"],
        { model: "gpt-6.1-sol", model_reasoning_effort: "max" },
      ],
      [["--effort", "none"], { model_reasoning_effort: "none" }],
      [
        [
          "--model",
          "gpt-5.6-terra",
          "--codex",
          'model_reasoning_effort="high"',
        ],
        { model: "gpt-5.6-terra", model_reasoning_effort: "high" },
      ],
      [
        ["--model", "gpt-5.6-terra", "--codex", "features.goals=true"],
        { model: "gpt-5.6-terra", features: { goals: true } },
      ],
    ] as const) {
      let config: CodexSecurityConfig | undefined;
      expect(
        await runCapturedCli(
          main,
          ["scan", ".", ...options],
          dependencies({ onConfig: (value) => (config = value) }),
        ),
      ).toBe(0);
      expect(config?.codexOverrides).toEqual(expected);
    }
  });

  test.each([
    ["openrouter", "anthropic/claude-sonnet-4.5", OPENROUTER_CODEX_PROVIDER],
    [
      "fireworks",
      "accounts/fireworks/models/gpt-oss-120b",
      FIREWORKS_CODEX_PROVIDER,
    ],
    ["amazon-bedrock", "openai.gpt-5.6-luna", undefined],
  ] as const)("routes scans through %s", async (provider, model, custom) => {
    const onConfig = mock<(_config: CodexSecurityConfig) => void>();
    const selector =
      provider === "openrouter"
        ? ["--codex", `model="${model}"`]
        : ["--model", model];
    const deps = dependencies({
      onConfig,
      environment: {
        [custom?.env_key ?? "AWS_BEARER_TOKEN_BEDROCK"]: "synthetic",
      },
    });
    expect(
      await runCapturedCli(
        main,
        ["scan", ".", "--provider=" + provider, ...selector],
        deps,
      ),
    ).toBe(0);
    expect(onConfig.mock.lastCall?.[0].codexOverrides).toEqual({
      model,
      model_provider: provider,
      ...(custom ? { model_providers: { [provider]: custom } } : {}),
    });
  });

  test("parses repeatable options and every scan target through Incur", async () => {
    const pathOutput = captureCli(main, "stdout");
    let pathOptions: unknown;
    let pathConfig: CodexSecurityConfig | undefined;
    expect(
      await pathOutput.run(
        [
          "scan",
          "repo",
          "--path",
          "src",
          "--path=--fixtures",
          "--knowledge-base",
          "/shared/architecture.pdf",
          "--knowledge-base=/shared/threat-models",
          "--mode",
          "deep",
          "--workers",
          "2",
          "--subagents",
          "0",
          "--stop-after-no-new",
          "3",
          "--max-discovery-runs",
          "10",
          "--max-time-hours",
          "1.5",
          "--plugin-path",
          "plugin.zip",
          "--python=/managed/python",
          "--codex",
          "features.goals=true",
          "--output-dir",
          "/tmp/results",
          "--archive-existing",
        ],
        dependencies({
          onConfig: (config) => (pathConfig = config),
          onTurn: (repository, options) => {
            expect(repository).toBe("repo");
            pathOptions = options;
          },
        }),
      ),
    ).toBe(0);
    expect(pathOptions).toMatchObject({
      target: ["src", "--fixtures"],
      knowledgeBasePaths: [
        resolve("/shared/architecture.pdf"),
        resolve("/shared/threat-models"),
      ],
      workers: 2,
      subagents: 0,
      stopAfterNoNew: 3,
      maxDiscoveryRuns: 10,
      maxTimeHours: 1.5,
    });
    expect(pathConfig).toMatchObject({
      pluginPath: "plugin.zip",
      pythonPath: "/managed/python",
      codexOverrides: { features: { goals: true } },
    });

    for (const [argv, expected] of [
      [
        ["scan", "repo", "--diff", "origin/main", "--head", "HEAD"],
        DiffTarget.refs({ base: "origin/main", head: "HEAD" }),
      ],
      [
        ["scan", "repo", "--working-tree", "--base", "origin/main"],
        DiffTarget.workingTree({ base: "origin/main" }),
      ],
    ] as const) {
      let target: unknown;
      expect(
        await runCapturedCli(
          main,
          argv,
          dependencies({
            onTurn: (_repository, options) => {
              target = (options as { target?: unknown }).target;
            },
          }),
        ),
      ).toBe(0);
      expect(target).toEqual(expected);
    }
  });

  test.each([
    [[], 0.5],
    [["--diff", "HEAD"], 15],
    [["--mode", "deep"], 90],
  ] as const)(
    "passes investigation minutes to the SDK: %j",
    async (scope, minutes) => {
      let selected: ScanOptions | undefined;
      expect(
        await runCapturedCli(
          main,
          ["scan", ".", ...scope, "--max-time", String(minutes)],
          dependencies({
            onTurn: (_repository, options) => {
              selected = options;
            },
          }),
        ),
      ).toBe(0);
      expect(selected?.maxTimeMinutes).toBe(minutes);
    },
  );

  test("rejects conflicting provider overrides", () => {
    expect(() =>
      parseCodexOverrides(
        ['model_provider="other"'],
        undefined,
        undefined,
        "openrouter",
      ),
    ).toThrow("--provider conflicts with --codex model_provider");
  });

  test.each([
    ["openrouter", ['model_provider="openrouter"']],
    [
      "amazon-bedrock",
      ['profile="review"', 'profiles.review.model_provider="amazon-bedrock"'],
    ],
    [
      "fireworks",
      ['profile="review"', 'profiles.review.model_provider="fireworks"'],
    ],
  ] as const)(
    "requires a model for native %s policy overrides before runtime creation",
    async (provider, overrides) => {
      const createPolicySecurity = mock(throwing("Unexpected policy runtime"));
      const stderr = captureCli(main, "stderr");
      const args = [
        "policy",
        ".",
        "--headless",
        "--json",
        ...overrides.flatMap((v) => ["--codex", v]),
      ];
      expect(
        await stderr.run(args, { ...dependencies(), createPolicySecurity }),
      ).toBe(2);
      expect(stderr.text()).toContain(
        `--model is required when using --provider ${provider}`,
      );
      expect(createPolicySecurity).not.toHaveBeenCalled();
    },
  );

  test("accepts a model for a policy's selected external provider", async () => {
    const createPolicySecurity = mock((_config: CodexSecurityConfig) => {
      throw new Error("Policy runtime reached");
    });
    const args = [
      "policy",
      ".",
      "--headless",
      "--json",
      "--codex",
      'profile="review"',
      "--codex",
      'profiles.review.model_provider="openrouter"',
      "--model",
      "explicit-model",
    ];
    const stderr = captureCli(main, "stderr");
    expect(
      await stderr.run(args, { ...dependencies(), createPolicySecurity }),
    ).toBe(2);
    expect(stderr.text()).toContain("Policy runtime reached");
    expect(
      createPolicySecurity.mock.lastCall?.[0].codexOverrides,
    ).toMatchObject({ model: "explicit-model" });
  });

  test("ignores override key whitespace and preserves literal string contents", () => {
    expect(
      parseCodexOverrides([
        ' model = "  example  " ',
        " agents . max_threads = 4",
      ]),
    ).toEqual({ model: "  example  ", agents: { max_threads: 4 } });
    expect(() =>
      parseCodexOverrides([
        "agents.max_threads=4",
        " agents . max_threads = 8",
      ]),
    ).toThrow("Duplicate --codex key");
    expect(() =>
      parseCodexOverrides(["agents=4", " agents . max_threads = 8"]),
    ).toThrow("Conflicting --codex key");
    expect(() => parseCodexOverrides([' model = "example"'], "other")).toThrow(
      "--model conflicts with --codex model",
    );
    for (const key of ["agents. .limit", "agents. __proto__ .limit"]) {
      expect(() => parseCodexOverrides([`${key}=1`])).toThrow(
        "Invalid --codex key",
      );
    }
  });

  test.each(
    [
      ["info", "--workers"],
      ["classify-severity", "--scan", "--rubric", "policy.md"],
      ["classify-severity", "--scan-dir", "--rubric", "policy.md"],
      ["classify-severity", "--scan", "latest", "--rubric", "--reprocess"],
      [
        "dedupe",
        "--scan",
        "--all-repositories",
        "--findings-url",
        "http://localhost:3000",
      ],
      [
        "dedupe",
        "--workflow-id",
        "--all-repositories",
        "--findings-url",
        "http://localhost:3000",
      ],
    ].map((args) => ({ args })),
  )("rejects missing option values before running %j", async ({ args }) => {
    const deps = dependencies();
    const unexpected = mock(throwing("Unexpected SDK or workbench call"));
    deps.classifyScanSeverity = unexpected;
    deps.classifyScanDirectorySeverity = unexpected;
    deps.deduplicateScan = unexpected;
    deps.runWorkbench = unexpected;
    const stderr = captureCli(main, "stderr");
    expect(await stderr.run(args, deps)).toBe(2);
    expect(stderr.text()).toContain("Missing value for flag:");
    expect(unexpected).not.toHaveBeenCalled();
  });

  test("does not echo malformed --codex overrides and accepts large values", () => {
    const secret = "SYNTHETIC_TOML_SECRET_MUST_NOT_ECHO";
    let malformed: unknown;
    try {
      parseCodexOverrides([`model=\"${secret}`]);
    } catch (error) {
      malformed = error;
    }
    expect(malformed).toBeInstanceOf(Error);
    expect(String(malformed)).toContain("Invalid --codex TOML value");
    expect(String(malformed)).not.toContain(secret);
    expect((malformed as Error).cause).toBeUndefined();

    const deep = `${Array.from({ length: 3_072 }, () => "a").join(".")}=1`;
    let nested: unknown = parseCodexOverrides([deep]);
    for (let index = 0; index < 3_072; index++) {
      nested = (nested as Record<string, unknown>)["a"];
    }
    expect(nested).toBe(1);

    for (const key of ["a".repeat(1_025), "ࠀ".repeat(342)]) {
      expect(parseCodexOverrides([`${key}=1`])[key]).toBe(1);
    }
    for (const value of ["x".repeat(64 * 1_024), "ࠀ".repeat(65_534)]) {
      expect(parseCodexOverrides([`model=\"${value}\"`])["model"]).toBe(value);
    }
  });

  test("rejects prototype-bearing override paths", () => {
    for (const key of ["__proto__", "constructor", "prototype"]) {
      expect(() => parseCodexOverrides([`${key}.polluted=true`])).toThrow(
        "Invalid --codex key",
      );
    }
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
  });

  test("rejects invalid command options before scanning, exporting or updating findings", async () => {
    const unexpected = mock(throwing("Unexpected operation"));
    const options = [
      ["scan . --path src --diff HEAD", "mutually exclusive"],
      ["scan . --head HEAD", "--head requires --diff"],
      ["scan . --base HEAD", "--base requires --working-tree"],
      ["scan . --archive-existing", "requires --output-dir"],
      ["scan . --max-cost=0", "expected number to be >0"],
      ["scan . --max-time=0", "expected number to be >0"],
      ["scan . --max-time=-1", "expected number to be >0"],
      ["scan . --max-time=1e12", "deadline within the supported date range"],
      ["scan . --mode deep --max-time 5761", "5760 minutes"],
      ["scan . --mode deep --max-time 15 --max-time-hours 1", "Conflicting"],
      ["scan . --workers 2", "Deep scan settings require deep mode"],
      ["scan . --max-time-hours 1.5", "Deep scan settings require deep mode"],
      ["scan . --mode deep --workers 0", "must be a positive integer"],
      ["scan . --mode deep --subagents -1", "must be a non-negative integer"],
      [
        "scan . --mode deep --stop-after-no-new 0",
        "must be a positive integer",
      ],
      [
        "scan . --mode deep --max-discovery-runs 0",
        "must be a positive integer",
      ],
      [
        "scan . --mode deep --max-time-hours 0",
        "must be a positive number no greater than 96",
      ],
      [
        "scan . --mode deep --max-time-hours 96.5",
        "must be a positive number no greater than 96",
      ],
      ["scan . --path=", "--path must not be empty"],
      ["bulk-scan --knowledge-base=", "--knowledge-base must not be empty"],
      ["scan . --model=", "--model must not be empty"],
      [
        "scan . --provider openrouter",
        "--model is required when using --provider openrouter",
      ],
      [
        "scan . --provider fireworks",
        "--model is required when using --provider fireworks",
      ],
      ["scan . --effort=", "--effort must not be empty"],
      ["scan . --mode bogus", "Invalid option"],
      ["scan . --path --dry-run", "Missing value for flag"],
      ["scan . --max-cost --dry-run", "Missing value for flag"],
      ["scan repo-a repo-b --dry-run", "Unexpected positional"],
      ["findings false-positive", "occurrenceId"],
      [
        "findings false-positive occurrence-1 occurrence-2",
        "Unexpected positional",
      ],
      [
        "findings false-positive occurrence-1 --reason",
        "Missing value for flag: --reason",
      ],
      ["scan . --format=md", "Markdown output is not supported"],
      ["--format md scan .", "Markdown output is not supported"],
      [
        "scan . --filter-output=findings.findings.title",
        "--filter-output is not supported",
      ],
      [
        "--filter-output policy scan . --dry-run",
        "--filter-output is not supported",
      ],
      [
        "--format md --filter-output policy scan .",
        "--filter-output is not supported",
      ],
      ["scan . --codex not-an-override", "--codex expects KEY=VALUE"],
      [
        'scan . --model gpt-5.6-terra --codex model="gpt-5.6-sol"',
        "--model conflicts with --codex model",
      ],
      [
        'scan . --effort high --codex model_reasoning_effort="medium"',
        "--effort conflicts with --codex model_reasoning_effort",
      ],
      ["export scan --unknown", "Unknown flag: --unknown"],
      ["export scan --format sarif", "Invalid format"],
      ["export scan --export-format xml", "Invalid option"],
      ["export scan-a scan-b", "Unexpected positional"],
      ["validate", "requires a finding or --scan"],
      ["export scan --output --source-root repo", "Missing value"],
      [
        "export scan --export-format json --source-root repo",
        "--source-root is only supported with --export-format sarif",
      ],
    ] as const;
    const cases = [
      ...options.map(
        ([command, message]) => [command.split(" "), message] as const,
      ),
      [
        ["findings", "false-positive", "occurrence-1", "--reason", "   "],
        "--reason must not be empty",
      ],
      [
        [
          "findings",
          "false-positive",
          "occurrence-1",
          "--reason",
          "x".repeat(2_401),
        ],
        "--reason must not exceed 2400 characters",
      ],
      [["validate", ""], "A finding must not be empty"],
      [["patch", ""], "An issue must not be empty"],
    ] as const;
    for (const [args, message] of cases) {
      const { stdout, stderr, runCli } = createCliTest(main);
      expect(
        await runCli(args, {
          ...dependencies({
            onRun: unexpected,
            onCodex: unexpected,
            onWorkbench: unexpected,
          }),
          exportFindings: unexpected,
        }),
        args.join(" "),
      ).toBe(2);
      expect(stdout.text()).toBe("");
      expect(stderr.text()).toContain(message);
    }
    expect(unexpected).not.toHaveBeenCalled();
  });

  test("keeps invalid credential-bearing values out of parser output", async () => {
    for (const argv of [
      ["scan", "--fail-on-severity", SYNTHETIC_CREDENTIALS],
      ["export", "scan", "--export-format", SYNTHETIC_CREDENTIALS],
    ] as const) {
      const { stdout, stderr, runCli } = createCliTest(main);

      expect(await runCli(argv, dependencies())).toBe(2);
      expect(stdout.text()).toBe("");
      expect(stderr.text()).not.toContain("SYNTHETIC");
    }
  });

  test("emits verbose scan lifecycle diagnostics without changing JSON output", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const result = fakeResult(["high"], "complete", sampleUsage());
    const deps = dependencies({
      environment: { OPENAI_API_KEY: "sk-proj-SYNTHETIC_VERBOSE_SECRET_123" },
    });
    deps.createSecurity = () =>
      fakeSecurity(async (_repository, options) => {
        options?.onAuthentication?.({
          method: "api_key",
          source: "OPENAI_API_KEY",
          verified: false,
        });
        options?.onOutputDirReady?.("/tmp/scan");
        options?.onLifecycle?.({
          scanId: result.manifest.scan.id,
          mode: "standard",
          status: "running",
          startedAt: result.manifest.scan.startedAt,
          finishedAt: null,
          hasReportableFindings: null,
          surface: "cli",
          packageVersion: VERSION,
          pluginVersion: BUNDLED_PLUGIN_VERSION,
          mock: false,
        });
        options?.onScanStarted?.();
        options?.onWorkerStatus?.({
          kind: "dispatch",
          phase: "validation",
          planned: 6,
          started: 3,
        });
        options?.onReconnect?.(2, 5, {
          reason: "rate_limit",
          retryAfterSeconds: 1.2,
        });
        options?.onCost?.(result.cost!);
        return result;
      });

    expect(await runCli(["scan", ".", "--verbose", "--json"], deps)).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(result.toJSON());
    expect(stderr.text()).toContain(
      `codex-security: debug: scan.configuration cli_version=${JSON.stringify(VERSION)}`,
    );
    expect(stderr.text()).toContain(
      `bundled_plugin_version=${JSON.stringify(BUNDLED_PLUGIN_VERSION)}`,
    );
    expect(stderr.text()).toContain(
      'codex-security: debug: authentication.selected requested="auto" method="api_key" source="OPENAI_API_KEY" verified=false',
    );
    expect(stderr.text()).toContain(
      'codex-security: debug: scan.output_ready scan_dir="/tmp/scan"',
    );
    expect(stderr.text()).toContain("codex-security: debug: scan.started");
    const configurationLine = diagnostic(stderr.text(), "scan.configuration");
    expect(configurationLine).toContain('model="gpt-5.6-sol"');
    expect(configurationLine).toContain('reasoning_effort="xhigh"');
    const lifecycleLine = stderr
      .text()
      .split("\n")
      .find((line) =>
        line.startsWith("codex-security: debug: scan.lifecycle "),
      );
    expect(lifecycleLine).toContain(
      `scan_id=${JSON.stringify(result.manifest.scan.id)}`,
    );
    expect(lifecycleLine).toContain('status="running"');
    expect(lifecycleLine).toContain('surface="cli"');
    expect(lifecycleLine).toContain(
      `package_version=${JSON.stringify(VERSION)}`,
    );
    expect(stderr.text()).toContain(
      'codex-security: debug: worker.phase phase="validation" planned=6 started=3',
    );
    expect(stderr.text()).toContain(
      'codex-security: debug: connection.retry reason="rate_limit" attempt=2 max_attempts=5 retry_after_seconds=1.2',
    );
    expect(stderr.text()).toContain(
      'codex-security: debug: cost.updated model="gpt-5.6-sol"',
    );
    expect(stderr.text()).toContain(
      "codex-security: debug: scan.completed findings=1",
    );
    expect(stderr.text()).toContain(
      "codex-security: debug: runtime.cleanup.started",
    );
    expect(stderr.text()).toContain(
      "codex-security: debug: runtime.cleanup.completed",
    );
    expect(stderr.text()).not.toContain("SYNTHETIC_VERBOSE_SECRET");
  });

  test.each([true, false])(
    "routes direct Deep Scan coordinator diagnostics in verbose mode (%p)",
    async (verbose) => {
      const { stdout, stderr, runCli } = createCliTest(main);
      const deps = dependencies();
      deps.createSecurity = (_config, observe) =>
        fakeSecurity(async () => {
          expect(typeof observe).toBe(verbose ? "function" : "undefined");
          observe?.({
            event: "finding_comparison_failed",
            reason: "first\nsecond",
          });
          return fakeResult();
        });
      expect(
        await runCli(
          [
            "scan",
            ".",
            "--mode",
            "deep",
            "--json",
            ...(verbose ? ["--verbose"] : []),
          ],
          deps,
        ),
      ).toBe(0);
      expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
      const diagnostics = stderr
        .text()
        .split("\n")
        .filter((line) => line.includes("deep_scan.coordinator"));
      expect(diagnostics).toHaveLength(verbose ? 1 : 0);
      if (verbose)
        expect(diagnostics[0]).toContain('event="finding_comparison_failed"');
    },
  );

  function diagnostic(text: string, event: string) {
    const line = text
      .split("\n")
      .find((line) => line.startsWith(`codex-security: debug: ${event} `));
    expect(line, event).toBeDefined();
    return line!;
  }

  test.each([
    ["flag", ["--effort", "medium"]],
    ["legacy override", ["--codex", 'model_reasoning_effort="medium"']],
  ] as const)(
    "reports the reasoning effort selected via %s",
    async (_form, args) => {
      const stderr = captureCli(main, "stderr");
      expect(
        await stderr.run(["scan", ".", ...args, "--verbose"], dependencies()),
      ).toBe(0);
      expect(diagnostic(stderr.text(), "scan.configuration")).toContain(
        'reasoning_effort="medium"',
      );
    },
  );

  async function configuredProvider(
    provider: string,
    table: string,
    args: string[] = [],
    env: NodeJS.ProcessEnv = {},
  ) {
    await using home = await scopedTemporaryDirectory("provider-profile-");
    await writeFile(
      join(home.path, "review.config.toml"),
      `model="profile-model"\n[model_providers.${provider}]\n${table}`,
    );
    const stderr = captureCli(main, "stderr");
    let selected: CodexSecurityConfig | undefined;
    const status = await stderr.run(
      [
        "scan",
        ".",
        "--provider",
        provider,
        "--codex",
        'profile="review"',
        "--json",
        ...args,
      ],
      dependencies({
        environment: { CODEX_HOME: home.path, ...env },
        onConfig: (config) => {
          selected = config;
        },
      }),
    );
    expect(status, stderr.text()).toBe(0);
    expect(selected!.codexOverrides?.["model_provider"]).toBe(provider);
    return (await mergedCodexConfig(selected!, home.path))["model_providers"];
  }

  test("merges a command auth refinement without introducing a competing default key", async () => {
    const providers = await configuredProvider(
      "openrouter",
      `name="Synthetic"
wire_api="responses"
base_url="http://127.0.0.1:1/v1"
[model_providers.openrouter.auth]
command="synthetic-auth"`,
      ["--codex", "model_providers.openrouter.auth.refresh_interval_ms=4321"],
    );
    expect(providers).toEqual({
      openrouter: {
        name: "Synthetic",
        wire_api: "responses",
        base_url: "http://127.0.0.1:1/v1",
        auth: { command: "synthetic-auth", refresh_interval_ms: 4321 },
      },
    });
  });

  test("merges default endpoints and keys without replacing file-profile refinements", async () => {
    const defaults = await configuredProvider(
      "fireworks",
      "request_max_retries=4",
      [],
      { FIREWORKS_API_KEY: "synthetic" },
    );
    expect(defaults).toEqual({
      fireworks: { ...FIREWORKS_CODEX_PROVIDER, request_max_retries: 4 },
    });
    const custom = await configuredProvider(
      "openrouter",
      'base_url="http://127.0.0.1:1/v1"\nenv_key="FILE_KEY"',
      [],
      { FILE_KEY: "synthetic" },
    );
    expect(custom).toEqual({
      openrouter: {
        ...OPENROUTER_CODEX_PROVIDER,
        base_url: "http://127.0.0.1:1/v1",
        env_key: "FILE_KEY",
      },
    });
  });

  test("diagnoses the selected model and inherited reasoning effort in a saved rerun", async () => {
    const cli = createCliTest(main);
    const recipe = savedRecipe({
      profile: "review",
      model: "root-model",
      model_reasoning_effort: "low",
      profiles: { review: { model: "saved-model" } },
    });
    expect(
      await cli.runCli(
        ["scans", "rerun", "scan-original", "--json"],
        dependencies({
          environment: { CODEX_SECURITY_LOG_LEVEL: "debug" },
          onWorkbench: () => recipe,
        }),
      ),
    ).toBe(0);
    expect(JSON.parse(cli.stdout.text())).toEqual(fakeResult().toJSON());
    const config = diagnostic(cli.stderr.text(), "scan.configuration");
    expect(config).toContain('profile="review"');
    expect(config).toContain('model="saved-model"');
    expect(config).toContain('reasoning_effort="low"');
    expect(cli.stderr.text()).toContain("debug: scan.started");
    expect(cli.stderr.text()).toContain("debug: scan.completed");
  });

  test.each([
    [
      "Amazon Bedrock",
      "amazon-bedrock",
      "openai.gpt-5.6-luna",
      { aws: { region: "us-east-2", profile: "security-prod" } },
      { AWS_BEARER_TOKEN_BEDROCK: "synthetic-bedrock-bearer" },
    ],
    [
      "OpenRouter",
      "openrouter",
      "anthropic/claude-sonnet-4.5",
      OPENROUTER_CODEX_PROVIDER,
      { OPENROUTER_API_KEY: "synthetic-openrouter-key" },
    ],
    [
      "Fireworks AI",
      "fireworks",
      "accounts/fireworks/models/qwen3-235b-a22b",
      FIREWORKS_CODEX_PROVIDER,
      { FIREWORKS_API_KEY: "synthetic-fireworks-key" },
    ],
  ] as const)(
    "reruns profile-selected %s scans with their saved provider configuration",
    async (_name, provider, model, providerConfig, environment) => {
      const savedConfig = scanPreflightCodexConfig({
        model_provider: "openai",
        profile: "selected",
        profiles: { selected: { model, model_provider: provider } },
        model_providers: { [provider]: providerConfig },
      });
      let rerunConfig: CodexSecurityConfig | undefined;

      expect(
        await runCapturedCli(
          main,
          ["scans", "rerun", "scan-original", "--json"],
          dependencies({
            environment,
            onConfig: (value) => (rerunConfig = value),
            onWorkbench: () => savedRecipe(savedConfig),
          }),
        ),
      ).toBe(0);
      expect(rerunConfig?.codexOverrides).toMatchObject({
        model_provider: "openai",
        profile: "selected",
        profiles: { selected: { model, model_provider: provider } },
        model_providers: { [provider]: providerConfig },
      });
    },
  );

  test.each([
    [{ CODEX_SECURITY_LOG_LEVEL: "  DeBuG  " }, false, true],
    [{ CODEX_SECURITY_LOG_LEVEL: "  ", LOG_LEVEL: " DEBUG " }, false, true],
    [{ CODEX_SECURITY_LOG_LEVEL: "info", LOG_LEVEL: "debug" }, false, false],
    [{ CODEX_SECURITY_LOG_LEVEL: "error", LOG_LEVEL: "warn" }, true, true],
    [{}, false, false],
  ] as const)(
    "selects debug logging for %j and --verbose %p",
    async (environment, verbose, enabled) => {
      const cli = createCliTest(main);
      expect(
        await cli.runCli(
          ["scan", ".", "--json", ...(verbose ? ["--verbose"] : [])],
          dependencies({ environment }),
        ),
      ).toBe(0);
      expect(JSON.parse(cli.stdout.text())).toEqual(fakeResult().toJSON());
      if (enabled) expect(cli.stderr.text()).toContain("debug: scan.completed");
      else expect(cli.stderr.text()).not.toContain("codex-security: debug:");
    },
  );

  test("explains unverified authentication and sandbox in a verbose Deep dry run", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const onRun = mock();
    const preflight = {
      ...fakePreflight("."),
      mode: "deep" as const,
      authentication: {
        method: "api_key" as const,
        source: "OPENAI_API_KEY" as const,
        verified: false as const,
      },
    };

    expect(
      await runCli(
        ["scan", ".", "--mode=deep", "--dry-run", "--verbose", "--json"],
        dependencies({
          environment: {
            OPENAI_API_KEY: "sk-proj-SYNTHETIC_DRY_RUN_SECRET_123",
          },
          preflight,
          onRun,
        }),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual({ dryRun: true, ...preflight });
    expect(stderr.text()).toContain(
      "Dry runs do not test the Deep Scan worker sandbox.",
    );
    expect(stderr.text()).toContain(
      'codex-security: debug: scan.preflight.completed model="gpt-5.6-sol" reasoning_effort="xhigh" method="api_key" source="OPENAI_API_KEY" verified=false',
    );
    expect(stderr.text()).not.toContain("codex-security: debug: scan.started");
    expect(stderr.text()).not.toContain("SYNTHETIC_DRY_RUN_SECRET");
    expect(onRun).not.toHaveBeenCalled();
  });

  test("classifies provider failures while preserving diagnostic text", async () => {
    const { stderr, runCli } = createCliTest(main);

    const deps = dependencies({
      environment: { OPENAI_API_KEY: "sk-proj-SYNTHETIC_VERBOSE_KEY_123" },
    });
    const message =
      "401 invalid API key for org-private sk-proj-SYNTHETIC_PROVIDER_SECRET_123";
    deps.createSecurity = () => failingSecurity(message);

    expect(await runCli(["scan", ".", "--verbose", "--json"], deps)).toBe(2);
    expect(stderr.text()).toContain(
      'codex-security: debug: scan.failed classification="unauthorized"',
    );
    expect(stderr.text()).toContain("OPENAI_API_KEY");
    expect(stderr.text()).toContain(message);
    expect(stderr.text()).not.toContain("SYNTHETIC_VERBOSE_KEY");
  });

  test("preserves provider context in the original failure while omitting it from debug metadata", async () => {
    const message =
      "Provider failed for TENANT_ID=tenant-private https://example.test?request_id=req-internal " +
      JSON.stringify({
        payload: JSON.stringify({ organizationId: 'org-private "quoted"' }),
      });
    const cli = createCliTest(main);
    expect(
      await cli.runCli(
        ["scan", ".", "--verbose", "--json"],
        dependencies({ onRun: throwing(message) }),
      ),
    ).toBe(2);
    expect(JSON.parse(cli.stdout.text())).toMatchObject({
      status: "failed",
      code: "SCAN_FAILED",
      message,
    });
    expect(cli.stderr.text()).toContain(message);
    const line = diagnostic(cli.stderr.text(), "scan.failed");
    expect(line).toContain('classification="unknown"');
    expect(line).not.toMatch(
      /partial_output=|req-internal|tenant-private|org-private/u,
    );
  });

  test("prevents Unicode line separators from forging verbose diagnostics", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const deps = dependencies();
    const separators = "\u0085\u2028\u2029";
    deps.createSecurity = () =>
      fakeSecurity(async (_repository, options) => {
        options?.onOutputDirReady?.(
          `/tmp/scan${separators}codex-security: debug: forged`,
        );
        options?.onWarning?.(
          `Scanner warning${separators}codex-security: debug: forged`,
        );
        return fakeResult();
      });

    expect(await runCli(["scan", ".", "--verbose", "--json"], deps)).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    expect(stderr.text()).not.toMatch(/[\u0085\u2028\u2029]/u);

    expect(diagnostic(stderr.text(), "scan.output_ready")).toContain("forged");
    expect(diagnostic(stderr.text(), "scan.warning")).toContain("forged");
    expect(stderr.text()).not.toMatch(/^codex-security: debug: forged$/mu);
  });

  test("preserves verbose output paths and observer errors", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const deps = scanDependencies(async (_repository, options) => {
      options?.onOutputArchived?.(
        "/tmp/archive_sk-proj-SYNTHETIC_ARCHIVE_SECRET_123",
      );
      options?.onOutputDirReady?.(
        "/tmp/scan_sk-proj-SYNTHETIC_OUTPUT_SECRET_123",
      );
      options?.onObserverError?.(
        "onWorkerStatus",
        new Error(
          `observer failed tenant=tenant-private request_id=req-internal ${SYNTHETIC_CREDENTIALS}`,
        ),
      );
      return fakeResult();
    });

    expect(await runCli(["scan", ".", "--verbose", "--json"], deps)).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    expect(stderr.text()).toContain(
      'codex-security: debug: scan.output_archived archive_dir="/tmp/archive_sk-proj-SYNTHETIC_ARCHIVE_SECRET_123"',
    );
    expect(stderr.text()).toContain(
      'codex-security: debug: scan.output_ready scan_dir="/tmp/scan_sk-proj-SYNTHETIC_OUTPUT_SECRET_123"',
    );
    expect(stderr.text()).toContain(
      'codex-security: debug: scan.observer_failed observer="onWorkerStatus"',
    );
    expect(stderr.text()).toContain(
      `onWorkerStatus observer failed: observer failed tenant=tenant-private request_id=req-internal ${SYNTHETIC_CREDENTIALS}`,
    );
    const line = diagnostic(stderr.text(), "scan.observer_failed");
    expect(line).toContain('classification="unknown"');
    expect(line).not.toMatch(/req-internal|tenant-private|SYNTHETIC/u);
  });

  test("excludes cleanup failure context from verbose diagnostics", async () => {
    const message =
      "Cleanup failed for tenant=tenant-private request_id=req-internal";
    const { stdout, stderr, runCli } = createCliTest(main);

    expect(
      await runCli(
        ["scan", ".", "--verbose", "--json"],
        dependencies({ onClose: throwing(message) }),
      ),
    ).toBe(2);

    for (const event of ["runtime.cleanup.failed", "scan.failed"]) {
      const line = diagnostic(stderr.text(), event);
      expect(line).toContain('classification="unknown"');
      expect(line).not.toMatch(/tenant-private|req-internal/u);
    }

    expect(stderr.text()).toContain("Output directory: /tmp/scan");
    expect(stderr.text()).toContain(message);
    expect(JSON.parse(stdout.text())).toEqual({
      message,
      status: "failed",
      code: "SCAN_FAILED",
    });
  });

  test("reports reconnect causes and available delays without changing results", async () => {
    const cli = createCliTest(main);
    const deps = scanDependencies(async (_repository, options) => {
      options?.onScanStarted?.();
      options?.onReconnect?.(1, 6);
      options?.onReconnect?.(2, 6, { reason: "network" });
      options?.onReconnect?.(3, 6, { reason: "authentication" });
      options?.onReconnect?.(4, 6, { reason: "authorization" });
      options?.onReconnect?.(5, 6, {
        reason: "rate_limit",
        retryAfterSeconds: 1.2,
      });
      options?.onReconnect?.(6, 6, { reason: "rate_limit" });
      return fakeResult();
    });
    expect(await cli.runCli(["scan", "--json"], deps)).toBe(0);
    expect(JSON.parse(cli.stdout.text())).toEqual(fakeResult().toJSON());
    for (const [i, msg] of [
      "Codex connection interrupted; retrying",
      "Network connection interrupted; retrying",
      "Authentication interrupted; retrying",
      "Model access interrupted; retrying",
      "Rate limit reached; retrying in 1.2s",
      "Rate limit reached; retrying",
    ].entries())
      expect(cli.stderr.text()).toContain(`${msg} (${i + 1}/6)`);
  });

  test.each([
    "token budget exceeded",
    "basic validation failed",
    "This content was flagged for possible cybersecurity risk.",
    "sandbox-exec: sandbox_apply: Operation not permitted during network setup.",
    `network failure ECONNRESET while connecting to the model: ${SYNTHETIC_CREDENTIALS}`,
    "request timed out token=SYNTHETIC_TIMEOUT_VALUE",
    "Could not save the Codex Security scan: UNIQUE constraint failed: scans.scan_dir",
    "Could not save the Codex Security scan: Traceback (most recent call last):\n    with closing(connect()) as connection:\nsqlite3.OperationalError: unable to open database file\ntoken=sk-proj-SYNTHETIC_DATABASE_SECRET_123",
  ])(
    "reports the original scanner error without generic connectivity advice (%#)",
    async (message) => {
      const cli = createCliTest(main);
      expect(
        await cli.runCli(["scan", ".", "--json"], {
          ...dependencies(),
          createSecurity: () => failingSecurity(message),
        }),
      ).toBe(2);
      expect(JSON.parse(cli.stdout.text())).toEqual({
        status: "failed",
        code: "SCAN_FAILED",
        message: message.replaceAll("\n", " "),
      });
      for (const line of message.split("\n"))
        expect(cli.stderr.text()).toContain(line);
      expect(cli.stderr.text()).not.toMatch(
        /model service could not be reached|Check your network connection|codex-security:/u,
      );
    },
  );

  test("reports local input and filesystem failures without connectivity advice", async () => {
    // https://github.com/openai/codex-security/issues/36 -- classification
    // matches bare words such as "permission denied" anywhere in the message,
    // so local failures were reported as credential or connectivity problems
    // and their own text was discarded.
    const sandbox = new SandboxUnavailableError(
      "bwrap: setting up uid map: Permission denied",
    );
    for (const failure of [
      Object.assign(
        new Error(
          "EACCES: permission denied, mkdtemp '/tmp/openai-codex-security-home-XXXXXX'",
        ),
        { code: "EACCES" },
      ),
      Object.assign(
        new Error("EPERM: operation not permitted, mkdir '/out/scan'"),
        { code: "EPERM" },
      ),
      new OutputDirectoryError(
        "Scan output directory must be owned by the current user: /out/403/token=SYNTHETIC_LOCAL_VALUE",
      ),
      new InvalidTargetError("Path target does not exist: src/403/client.ts"),
      new InvalidTargetError("unknown Git ref: origin/forbidden-paths"),
      new PluginPythonUnavailableError(
        "The configured plugin Python interpreter is unavailable or unusable: /usr/bin/python3",
      ),
      sandbox,
      new IncompleteScanError("Scan did not complete: " + sandbox.message, {
        cause: sandbox,
      }),
    ]) {
      const { stdout, stderr, runCli } = createCliTest(main);

      const deps = dependencies({
        onRun: () => {
          throw failure;
        },
      });

      expect(await runCli(["scan", ".", "--verbose", "--json"], deps)).toBe(2);
      expect(JSON.parse(stdout.text()).message).toBe(failure.message);
      expect(stderr.text()).toContain(failure.message);
      expect(stderr.text()).toContain('scan.failed classification="local"');
      expect(stderr.text()).not.toContain("cannot access the configured model");
      expect(stderr.text()).not.toContain("Authentication failed");
      expect(stderr.text()).not.toContain("reached its rate limit");
    }
  });

  test("reports an unreadable mock scan artifact as a local failure", async () => {
    const message =
      "Could not save the mock scan: scan-manifest.json: [Errno 13] Permission denied";
    const { stdout, stderr, runCli } = createCliTest(main);
    const deps = dependencies();
    deps.createSecurity = () => failingSecurity(message);

    expect(
      await runCli(["scan", ".", "--mock", "--json", "--verbose"], deps),
    ).toBe(2);
    expect(JSON.parse(stdout.text())).toEqual({
      status: "failed",
      code: "SCAN_FAILED",
      message,
    });
    expect(stderr.text()).toContain(message);
    expect(stderr.text()).toContain('scan.failed classification="local"');
  });

  test("prints only the completion summary for default scans", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const result = fakeResult(["high"], "complete", sampleUsage());
    // Older inline reviews did not report a deferred count.
    delete result.review["deferredCount"];
    result.manifest.scan.id = "12345678-abcd-4567-abcd-1234567890ab";
    result.manifest.scan.completedAt = "2026-01-01T00:06:37Z";

    expect(await runCli(["scan"], dependencies({ result }))).toBe(0);
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toContain("Scan complete · 12345678");
    expect(stderr.text()).toContain(`scans show ${result.manifest.scan.id}`);
    expect(stderr.text()).toContain(`scans logs ${result.manifest.scan.id}`);
    expect(stderr.text()).toContain(
      [
        `  REPORT    ${result.reportPath}`,
        "",
        "  FINDINGS  1 (1 high)",
        "  SCOPE     repository: .",
        "  ELAPSED   6m 37s",
        "  TOKENS    unavailable uncached input, 200 cache reads, unavailable cache writes, 30 output, 1,280 total",
        "  RESULTS   /tmp/scan",
      ].join("\n"),
    );
    expect(stderr.text()).not.toContain("codex-security:");
    expect(stderr.text()).not.toContain("Next:");
  });

  test.each([
    [0, "0 review items"],
    [1, "1 review item"],
    [3, "3 review items"],
  ] as const)(
    "shows a deferred review count of %i separately from findings",
    async (count, expected) => {
      const { stdout, stderr, runCli } = createCliTest(main);
      await using root = await scopedTemporaryDirectory("cli-review-");
      const scanDir = join(root.path, "scan");
      await cp(join(PLUGIN_ROOT, "examples/completed-scan"), scanDir, {
        recursive: true,
      });
      await chmod(scanDir, 0o700);
      const manifest = await readJson<ScanManifest>(
        join(scanDir, "scan-manifest.json"),
      );
      manifest.scan.review!.deferredCount = count;
      const findingsPath = join(scanDir, "findings.json");
      const findings = await readJson<FindingsDocument>(findingsPath);
      findings.findings = [];
      await writeJson(findingsPath, findings);
      await reseal(scanDir, manifest);
      const loaded = await loadContract(scanDir, { pluginRoot: PLUGIN_ROOT });
      const result = new ScanResult({
        ...loaded,
        scanDir,
        threadId: "test",
        turnResult: {},
      });

      expect(await runCli(["scan", "--json"], dependencies({ result }))).toBe(
        0,
      );
      expect(JSON.parse(stdout.text())).toEqual(result.toJSON());
      expect(stderr.text()).toContain("FINDINGS  0\n");
      expect(stderr.text()).toContain(`DEFERRED  ${expected}\n`);
    },
  );

  test("styles terminal scan summaries and respects color settings", async () => {
    for (const [environment, color] of [
      [{}, true],
      [{ NO_COLOR: "1" }, false],
      [{ TERM: "dumb" }, false],
    ] as const) {
      const { stderr, runCli } = createCliTest(main, { stderr: true });

      const result = fakeResult(["medium"]);

      expect(
        await runCli(["scan"], dependencies({ environment, result })),
      ).toBe(0);

      if (color) {
        expect(stderr.text()).toContain("\u001B[1;36mREPORT\u001B[0m");
        expect(stderr.text()).toContain(
          `\u001B[4m${result.reportPath}\u001B[0m`,
        );
        expect(stderr.text()).toContain("\u001B[33m1 (1 medium)\u001B[0m");
      } else {
        expect(stderr.text()).toContain(`  REPORT    ${result.reportPath}`);
        expect(stderr.text()).not.toContain("\u001B[1;36mREPORT");
      }
    }
  });

  test("prints complete scan results only when explicitly requested", async () => {
    for (const [arguments_, marker] of [
      [["--json"], '"manifest"'],
      [["--format", "jsonl"], '"manifest"'],
      [["--format=toon"], "manifest:"],
      [["--format", "yaml"], "manifest:"],
      [["--full-output"], "manifest:"],
    ] as const) {
      const stdout = captureCli(main, "stdout");
      expect(await stdout.run(["scan", ...arguments_], dependencies())).toBe(0);
      expect(stdout.text()).toContain(marker);
    }
  });

  test("honors explicit scan token output operations", async () => {
    for (const arguments_ of [
      ["--token-count"],
      ["--token-limit", "4"],
      ["--token-offset", "1"],
    ] as const) {
      const stdout = captureCli(main, "stdout");
      expect(await stdout.run(["scan", ...arguments_], dependencies())).toBe(0);
      if (arguments_[0] === "--token-count") {
        expect(stdout.text().trim()).toMatch(/^\d+$/u);
        expect(Number(stdout.text().trim())).toBeGreaterThan(0);
      } else {
        expect(stdout.text()).toContain("[truncated: showing tokens ");
      }
    }
  });

  test("fails stale scans and includes target warnings in machine-readable results", async () => {
    const warning =
      "Completed findings no longer describe the selected source tree: token=SYNTHETIC_TARGET_VALUE";
    const { stdout, stderr, runCli } = createCliTest(main);

    const deps = scanDependencies(warningResult(warning, true));

    expect(await runCli(["scan", ".", "--json", "--verbose"], deps)).toBe(2);
    expect(JSON.parse(stdout.text())).toEqual({
      ...fakeResult().toJSON(),
      warnings: [warning],
    });
    expect(stderr.text()).toContain(`codex-security: warning: ${warning}`);
    expect(stderr.text()).toContain(
      "Scan target changed during execution; results do not represent the current checkout.",
    );
  });

  test("reports a changed target even with legacy coverage in full-output errors", async () => {
    const warning =
      "Completed findings no longer describe the selected source tree.";
    const message =
      "Scan target changed during execution; results do not represent the current checkout.";
    for (const [completeness, format, paginated] of [
      ["partial", "json", false],
      ["unknown", "jsonl", true],
    ] as const) {
      const result = fakeResult(["high"], completeness);
      const { stdout, stderr, runCli } = createCliTest(main);
      const deps = scanDependencies(async (_repository, options) => {
        options?.onWarning?.(warning, { kind: "target_changed" });
        return result;
      });
      expect(
        await runCli(
          [
            "scan",
            "--format",
            format,
            "--full-output",
            "--fail-on-severity",
            "high",
            ...(paginated ? ["--token-limit", "1"] : []),
          ],
          deps,
        ),
      ).toBe(2);
      expect(JSON.parse(stdout.text())).toMatchObject({
        ok: false,
        error: { code: "SCAN_FAILED", message },
        data: paginated
          ? expect.any(String)
          : {
              review: result.review,
              warnings: [warning],
            },
      });
      expect(stderr.text()).toContain(message);
    }
  });

  test("prints the entire warning without treating its wording as a typed target change", async () => {
    const warning =
      'Repository HEAD changed while the scan was running; informational retry recovered. tenant=tenant-private {"requestId":"req-private"} sk-proj-SYNTHETIC_WARNING_SECRET_123';
    const cli = createCliTest(main);
    expect(
      await cli.runCli(
        ["scan", ".", "--verbose", "--json"],
        scanDependencies(warningResult(warning)),
      ),
    ).toBe(0);
    expect(JSON.parse(cli.stdout.text())).toEqual(fakeResult().toJSON());
    expect(cli.stderr.text()).toContain(`codex-security: warning: ${warning}`);
    expect(diagnostic(cli.stderr.text(), "scan.warning")).toContain(
      JSON.stringify(warning),
    );
  });

  test("prints granted trusted cyber access without warning or corrupting JSON scans", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const deps = scanDependencies(async (_repository, options) => {
      options?.onTrustedAccessStatus?.("granted");
      return fakeResult();
    });

    expect(await runCli(["scan", ".", "--json"], deps)).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    expect(stderr.text()).toContain(
      "codex-security: ✓ Your account has Trusted Access for Cyber.\n",
    );
    expect(stderr.text()).not.toContain("warning:");
  });

  test.each([
    [["scan", "--json"]],
    [["scan", "--format=jsonl", "--unknown"]],
    [["export", "scan", "--output", "-"]],
  ])("reports the actual stdout error from %j", async (args) => {
    const stdout = new Writable({
      write(_chunk, _encoding, callback) {
        callback(new Error("Destination closed"));
      },
    });
    const stderr = capture();
    expect(await main(args, stdout, stderr.stream, dependencies())).toBe(2);
    expect(stderr.text()).toContain("Destination closed");
  });

  test("reports scoped progress, warnings and output paths without opt-in costs", async () => {
    const { stderr, runCli } = createCliTest(main);
    const status = {
      kind: "dispatch",
      phase: "file_review",
      planned: 4,
      started: 4,
    } as const;
    const path = "src/sk-proj-SYNTHETIC_SCOPE_KEY_123";
    const scope = path + ", trailing-directory";
    const scanDir = "/tmp/scan_sk-proj-SYNTHETIC_OUTPUT_KEY_123";
    const result = new ScanResult({
      ...fakeResult([], "complete", sampleUsage()),
      scanDir,
    });
    expect(
      await runCli(
        [
          "scan",
          ".",
          "--path",
          path,
          "--path",
          "/synthetic-parent/trailing-directory/",
          "--json",
        ],
        dependencies({
          result,
          workerStatuses: [status, status],
          costUpdates: [result.cost!],
          onTurn: (_repo, options) => {
            options.onWarning?.("warning: token=SYNTHETIC_WARNING_VALUE");
            options.onObserverError?.(
              "onWorkerStatus",
              new Error("token=SYNTHETIC_OBSERVER_VALUE"),
            );
          },
        }),
      ),
    ).toBe(0);
    const text = stderr.text();
    expect(text).toContain("Running scan: " + scope);
    expect(text).toContain("Running scan: reviewing files (" + scope + ")");
    expect(text).toContain("Scan phase: reviewing files (4 workers).");
    expect(text.match(/Scan phase: reviewing files/g)).toHaveLength(1);
    expect(text).toContain("token=SYNTHETIC_WARNING_VALUE");
    expect(text).toContain(
      "onWorkerStatus observer failed: token=SYNTHETIC_OBSERVER_VALUE",
    );
    expect(text).toContain(scanDir);
    expect(text).not.toMatch(/synthetic-parent|% complete|\bcost\b/i);
  });

  test("streams deduplicated progress and opt-in cost, then summarizes findings while keeping JSON intact", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);
    const result = fakeResult(
      ["critical", "high", "high", "informational"],
      "complete",
      sampleUsage(),
    );
    const deps = scanDependencies(async (_repo, options) => {
      const current = {
        phase: "discovery",
        filesCompleted: 3,
        filesTotal: 8,
      } as const;
      options?.onScanStarted?.();
      options?.onCost?.(result.cost!);
      options?.onProgress?.({ ...current, filesCompleted: 0 });
      options?.onProgress?.(current);
      options?.onProgress?.(current);
      options?.onWorkerStatus?.({
        kind: "dispatch",
        phase: "file_review",
        planned: 6,
        started: 4,
      });
      options?.onProgress?.({
        phase: "validation",
        filesCompleted: 8,
        filesTotal: 8,
      });
      options?.onWorkerStatus?.({
        kind: "dispatch",
        phase: "ranking",
        planned: 6,
        started: 3,
      });
      options?.onProgress?.({
        phase: "reporting",
        filesCompleted: 8,
        filesTotal: 8,
      });
      return result;
    });
    expect(await runCli(["scan", ".", "--show-cost", "--json"], deps)).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(result.toJSON());
    expect(
      stderr.text().match(/Scan phase: reviewing files \(3\/8 files\)/g),
    ).toHaveLength(1);
    expect(stderr.text()).toContain(
      "Scan phase: validating findings (8/8 files).",
    );
    expect(stderr.text()).toContain(
      "Worker capacity changed during ranking; started 3 of 6 planned workers. Continuing scan.",
    );
    expect(stderr.text()).toContain("Scan phase: writing report (8/8 files).");
    expect(stderr.text()).toContain(
      "Tokens: unavailable uncached input, 200 cache reads, unavailable cache writes, 30 output, 1,280 total. Estimated cost: $0.00625–$0.014675 (standard, context unknown, cache writes unknown).",
    );
    expect(stderr.text()).toContain(
      "Scan phase: reviewing files (8 files inventoried).",
    );
    expect(stderr.text()).toContain(
      "Running scan: reviewing files | File inventory: 8",
    );
    expect(stderr.text()).toContain(
      "Running scan: reviewing files | Workers: 4/6 | Files: 3/8 | Tokens: unavailable uncached input, 200 cache reads, unavailable cache writes, 30 output, 1,280 total | Cost: $0.00625–$0.014675",
    );
    expect(stderr.text()).toContain(
      "FINDINGS  4 (1 critical, 2 high, 1 informational)",
    );

    expect(stderr.text()).toContain("ELAPSED   1s");
    expect(stderr.text()).toContain(
      "TOKENS    unavailable uncached input, 200 cache reads, unavailable cache writes, 30 output, 1,280 total",
    );
    expect(stderr.text()).toContain(
      "COST      $0.00625–$0.014675 (standard, context unknown, cache writes unknown)",
    );
    expect(stderr.text()).toContain(`REPORT    ${result.reportPath}`);
    expect(stderr.text()).toContain("RESULTS   /tmp/scan");
    expect(stderr.text()).not.toContain("Next:");
  });

  test("terminal input opens SDK session details and returns the user's new limit to the running scan", async () => {
    const scanInput = Object.assign(new PassThrough(), { isTTY: true });
    const stderr = captureCli(main, "stderr", true);
    const result = fakeResult([], "complete", sampleUsage());
    let raised: number | undefined;
    const deps = scanDependencies(async (_, options = {}) => {
      options.onActivity?.({
        id: "review",
        kind: "message",
        status: "completed",
        description: "Reviewed the login routes.",
        paths: [],
      });
      await Promise.resolve();
      expect(stripVTControlCharacters(stderr.text())).toContain(
        "Reviewed the login routes.",
      );
      options.onSessionEvent!({
        threadId: "worker",
        parentThreadId: null,
        event: {
          type: "event_msg",
          payload: {
            type: "agent_message",
            message: "Inspected the login handler.",
          },
        },
      });
      scanInput.emit("data", "d");
      const answer = options.onBudgetApproaching!({
        signal: new AbortController().signal,
        cost: result.cost!,
        maxCostUsd: 1,
      });
      scanInput.emit("data", "2.50\r");
      raised = await answer;
      return result;
    });
    const status = await stderr.run(["scan", "--max-cost", "1"], {
      ...deps,
      scanInput,
    });
    expect(status, stderr.text()).toBe(0);
    expect(raised).toBe(2.5);
    expect(stripVTControlCharacters(stderr.text())).toContain(
      "Inspected the login handler.",
    );
    expect(scanInput.listenerCount("data")).toBe(0);
  });

  test.each([
    [[], {}, false, true, "dashboard"],
    [[], {}, true, false, "plain"],
    [["--headless"], {}, true, true, "plain"],
    [[], { CI: "true" }, true, true, "plain"],
    [[], { TERM: "dumb" }, true, true, "plain"],
    [["--verbose"], {}, true, true, "verbose"],
    [["--json"], {}, true, true, "plain"],
    [["--format", "json"], {}, true, true, "plain"],
    [["--format", "jsonl"], {}, true, true, "plain"],
  ] as const)(
    "gates dashboard, session details and budget controls for %j, %j, stdin TTY %p, stderr TTY %p",
    async (flags, environment, stdin, stderr, display) => {
      const scanInput = Object.assign(new PassThrough(), { isTTY: stdin });
      const cli = createCliTest(main, { stderr });
      const timer = mock(fakeInterval);
      const deps = dependencies({
        environment,
        onTurn: (_repository, options) => {
          expect(typeof options.onActivity === "function").toBe(
            display === "dashboard",
          );
          const inputEnabled = display === "dashboard" && stdin;
          expect(typeof options.onSessionEvent === "function").toBe(
            inputEnabled,
          );
          expect(typeof options.onBudgetApproaching === "function").toBe(
            inputEnabled,
          );
        },
      });
      expect(
        await cli.runCli(["scan", ".", "--max-cost", "20", ...flags], {
          ...deps,
          scanInput,
          setInterval: timer,
        }),
        cli.stderr.text(),
      ).toBe(0);
      if (display === "plain") {
        expect(cli.stderr.text()).toContain("[00:00] Preparing scan");
        expect(cli.stderr.text()).toContain("Running scan");
        expect(cli.stderr.text()).not.toMatch(/[\r\x1b]|File inventory:/);
        expect(timer).not.toHaveBeenCalled();
      }
      expect(cli.stderr.text().includes("CODEX SECURITY")).toBe(
        display === "dashboard",
      );
      if (flags.some((f) => f.includes("json")))
        expect(JSON.parse(cli.stdout.text())).toEqual(fakeResult().toJSON());
      expect(scanInput.listenerCount("data")).toBe(0);
      scanInput.destroy();
    },
  );

  test("reports a cost range at the exact short-context budget limit", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const result = fakeResult([], "complete", sampleUsage());

    expect(
      await runCli(
        ["scan", ".", "--verbose", "--json", "--max-cost", "0.00625"],
        dependencies({ result, costUpdates: [result.cost!] }),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(result.toJSON());
    expect(stderr.text()).toContain("Estimated cost: $0.00625–$0.014675");
    expect(stderr.text()).toContain(
      "short-context budget baseline: $0.00625 of $0.00625 limit",
    );
    expect(stderr.text()).toContain(
      'estimated_usd=0.00625 cost_estimate="$0.00625–$0.014675 (standard, context unknown, cache writes unknown)"',
    );
  });

  test("includes cache-write tokens in verbose cost diagnostics", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const result = fakeResult([], "complete", {
      input_tokens: 200,
      cached_input_tokens: 20,
      cache_write_input_tokens: 180,
      output_tokens: 0,
    });

    expect(
      await runCli(
        ["scan", ".", "--verbose", "--json"],
        dependencies({ result, costUpdates: [result.cost!] }),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(result.toJSON());
    expect(stderr.text()).toContain("codex-security: debug: cost.updated");
    expect(stderr.text()).toContain(
      "input_tokens=200 cached_input_tokens=20 cache_write_input_tokens=180",
    );
    expect(stderr.text()).not.toContain("estimated_usd=");
    expect(stderr.text()).not.toContain("cost_estimate=");
  });

  test("reports and classifies a scan stopped when its live cost exceeds the limit", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const cost = fakeResult([], "complete", sampleUsage()).cost!;

    expect(
      await runCli(
        ["scan", ".", "--verbose", "--json", "--max-cost", "0.004"],
        dependencies({
          onTurn: (_repository, options) => {
            options.onOutputDirReady?.("/tmp/scan");
            throw new ScanCostLimitExceededError(0.004, cost, "/tmp/scan");
          },
        }),
      ),
    ).toBe(2);
    expect(JSON.parse(stdout.text())).toMatchObject({
      status: "failed",
      code: "SCAN_FAILED",
      message: expect.stringContaining("estimated cost"),
    });
    expect(stderr.text()).toContain(
      "Scan stopped: short-context budget baseline $0.00625 exceeded the $0.004 limit; estimated cost $0.00625–$0.014675 (standard, context unknown, cache writes unknown); scan output directory: /tmp/scan.",
    );
    expect(stderr.text()).toMatch(
      /scan\.configuration[^\n]*max_cost_usd=0\.004/u,
    );
    expect(stderr.text()).toContain(
      'scan.failed classification="cost_limit_exceeded" max_cost_usd=0.004 estimated_usd=0.00625',
    );
  });

  test("reports parent fallback when delegated workers cannot start", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    expect(
      await runCli(
        ["scan"],
        dependencies({
          workerStatuses: [
            {
              kind: "dispatch",
              phase: "file_review",
              planned: 6,
              started: 0,
            },
          ],
        }),
      ),
    ).toBe(0);
    expect(stderr.text()).toContain(
      "Worker delegation unavailable during file review; continuing without delegated workers.",
    );
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toContain("FINDINGS  0\n");
  });

  const previews: [ScanPreflight["mode"], string[], boolean][] = [
    ["standard", [], true],
    ["standard", ["--mode=standard"], true],
    ["standard", ["--format=toon"], false],
    ["deep", ["--mode=deep"], false],
  ];
  test.each(previews)("dry run (%s %j)", async (mode, flags, expectNote) => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const onRun = mock();
    expect(
      await runCli(
        ["scan", "repo", "--dry-run", ...flags],
        dependencies({
          onRun,
          preflight: { ...fakePreflight("repo"), mode },
        }),
      ),
    ).toBe(0);
    expect(onRun).not.toHaveBeenCalled();
    if (expectNote)
      expect(stdout.text()).toMatch(
        /checkpointNote: .*first incomplete draft.*usable threat model.*zero validated findings/u,
      );
    else expect(stdout.text()).not.toContain("checkpointNote");
    expect(stdout.text()).toContain("dryRun: true");
    expect(stdout.text()).toContain("repository: repo");
    expect(stdout.text()).toContain(`mode: ${mode}`);
    expect(stderr.text()).toContain("Validating scan inputs");
    expect(stderr.text()).toContain("Preflight complete");
    expect(stderr.text()).not.toContain("Running scan");
  });

  test("explains the resolved cost limit in a dry-run plan", async () => {
    const { stdout, runCli } = createCliTest(main);

    expect(
      await runCli(
        ["scan", "repo", "--max-cost", "5", "--dry-run", "--json"],
        dependencies(),
      ),
    ).toBe(0);
    const plan = JSON.parse(stdout.text());
    expect(plan.maxCostUsd).toBe(5);
    expect(plan.checkpointNote).toBeUndefined();
    expect(plan.costLimitNote).toContain("short-context API prices");
    expect(plan.costLimitNote).toContain("In-flight requests");
    expect(plan.costLimitNote).toContain("ChatGPT allowance");
  });

  test("previews an existing output archive during a dry run", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const preflight: ScanPreflight = {
      ...fakePreflight("repo"),
      outputDir: "/tmp/results",
      archiveDir: "/tmp/results.previous-20260721T031422-1234abcd",
    };
    expect(
      await runCli(
        [
          "scan",
          "repo",
          "--output-dir",
          "/tmp/results",
          "--archive-existing",
          "--dry-run",
          "--format",
          "yaml",
          "--full-output",
        ],
        dependencies({ preflight }),
      ),
    ).toBe(0);
    expect(stdout.text()).toContain("ok: true");
    expect(stdout.text()).toContain("dryRun: true");
    expect(stdout.text()).toContain(
      "archiveDir: /tmp/results.previous-20260721T031422-1234abcd",
    );
    expect(stderr.text()).not.toContain("worker sandbox");
    expect(stderr.text()).not.toContain("Running scan");
  });

  test("keeps original archive notices on stderr for JSON scans", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    expect(
      await runCli(
        [
          "scan",
          "repo",
          "--output-dir",
          "/tmp/results",
          "--archive-existing",
          "--json",
        ],
        dependencies({
          onTurn: (_repository, options) => {
            expect(options).toMatchObject({
              outputDir: resolve("/tmp/results"),
              archiveExisting: true,
            });
            (
              options as { onOutputArchived?: (archiveDir: string) => void }
            ).onOutputArchived?.(
              "/tmp/sk-proj-SYNTHETIC_ARCHIVE_KEY_123/results.previous-20260721T031422-1234abcd",
            );
          },
        }),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    expect(stderr.text()).toContain(
      "[00:00] Preparing scan\n" +
        "Moved existing results to: /tmp/sk-proj-SYNTHETIC_ARCHIVE_KEY_123/results.previous-20260721T031422-1234abcd\n",
    );
    expect(stderr.text()).toContain("SYNTHETIC_ARCHIVE_KEY_123");
  });

  test("keeps all findings in JSON when a severe finding blocks the scan", async () => {
    const result = fakeResult(["low", "medium", "critical"]);
    const stdout = captureCli(main, "stdout");
    expect(
      await stdout.run(
        ["scan", "--json", "--fail-on-severity", "high"],
        dependencies({ result }),
      ),
    ).toBe(1);
    expect(JSON.parse(stdout.text())).toEqual(result.toJSON());
  });

  test.each([
    [undefined, undefined, 0],
    ["partial", "critical", 0],
    ["unknown", "high", 1],
  ] as const)(
    "applies the severity policy to findings with legacy coverage %p",
    async (completeness, threshold, expected) => {
      const result = fakeResult(["high"], completeness);
      result.review.excludedPaths.push("vendor");
      const cli = createCliTest(main);
      const flags = threshold ? ["--fail-on-severity", threshold] : [];
      expect(
        await cli.runCli(
          ["scan", "--json", "--full-output", ...flags],
          dependencies({ result }),
        ),
      ).toBe(expected);
      const envelope = JSON.parse(cli.stdout.text());
      expect(envelope).toMatchObject({
        ok: true,
        data: {
          findings: result.findings,
          review: { excludedPaths: ["vendor"] },
        },
      });
      expect(envelope).not.toHaveProperty("error");
      expect(cli.stderr.text()).not.toContain(
        "Cannot evaluate the failure policy",
      );
    },
  );

  test.each(["failed", "canceled", "interrupted"] as const)(
    "does not accept a %s manifest as a completed scan",
    async (status) => {
      const result = fakeResult(["high"]);
      result.manifest.scan.status = status;
      const { stdout, runCli } = createCliTest(main);
      expect(
        await runCli(
          ["scan", "--json", "--full-output", "--fail-on-severity", "high"],
          dependencies({ result }),
        ),
      ).toBe(2);
      expect(JSON.parse(stdout.text())).toMatchObject({
        ok: false,
        error: { code: "SCAN_FAILED" },
        data: { manifest: { scan: { status } }, findings: result.findings },
      });
    },
  );

  test.each(["rerun", "resume"] as const)(
    "%s retains findings and scope notes in a successful full-output result",
    async (command) => {
      const result = fakeResult(["high"]);
      result.review.excludedPaths.push("vendor");
      const { stdout, runCli } = createCliTest(main);
      const recipe = {
        repository: "/original/repository",
        target: { kind: "repository", paths: [] },
        mode: command === "resume" ? "deep" : "standard",
        config: {},
      };
      expect(
        await runCli(
          ["scans", command, "scan-original", "--json", "--full-output"],
          dependencies({
            result,
            onWorkbench: (args): JsonObject =>
              args[0] === "get-cli-scan-resume"
                ? {
                    scanId: "scan-original",
                    scanDir: "/tmp/saved-scan",
                    recipe,
                  }
                : args[0] === "get-scan-recipe"
                  ? { recipe }
                  : {},
          }),
        ),
      ).toBe(0);
      expect(JSON.parse(stdout.text())).toMatchObject({
        ok: true,
        data: { findings: result.findings, review: result.review },
      });
    },
  );

  test("preserves the original error when scanning and cleanup both fail, including full-output mode", async () => {
    const message = "scan failed " + SYNTHETIC_CREDENTIALS;
    for (const [error, flags] of [
      [new CodexSecurityError(message), ["--full-output"]],
      [new ScanInterruptedError(message, "/tmp/scan"), []],
    ] as const) {
      const { stdout, stderr, runCli } = createCliTest(main);
      expect(
        await runCli(
          ["scan", ".", ...flags],
          dependencies({
            onRun: () => {
              throw error;
            },
            onClose: throwing("Cleanup failed"),
          }),
        ),
      ).toBe(2);
      expect(stdout.text()).toBe("");
      expect(stderr.text()).toBe("[00:00] Preparing scan\n" + message + "\n");
    }
  });

  test("keeps full output empty when the working directory is unavailable", async () => {
    const deps = dependencies();
    deps.currentDirectory = throwing("working directory is unavailable");
    const { stdout, stderr, runCli } = createCliTest(main);
    expect(await runCli(["scan", "--full-output"], deps)).toBe(2);
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toContain("working directory is unavailable");
  });

  test("explains protected-root output failures without contaminating JSON stdout", async () => {
    const root = await temporaryDirectory(
      "scan's sk-proj-SYNTHETIC_ROOT_KEY_123 & ",
    );
    const worktree = join(root, "worktree");
    const repository = join(worktree, "packages", "service");
    const output = join(worktree, "scan");
    const suggestion = join(root, "worktree-codex-security-scan");
    await mkdir(repository, { recursive: true });
    const { stdout, stderr, runCli } = createCliTest(main);

    const failing = scanDependencies(async () => {
      throw new OutputInsideProtectedRootError(output, worktree);
    });

    try {
      expect(
        await runCli(
          ["scan", repository, "--output-dir", output, "--json"],
          failing,
        ),
      ).toBe(2);
      expect(JSON.parse(stdout.text())).toMatchObject({
        status: "failed",
        code: "SCAN_FAILED",
        message: expect.stringContaining(
          "Scan output directory must be outside",
        ),
      });
      expect(stderr.text()).toContain(
        "Scan output directory must be outside the scanned directory and any enclosing Git worktree.",
      );
      expect(stderr.text()).toContain(`Resolved path:  ${output}`);
      expect(stderr.text()).toContain(`Protected root: ${worktree}`);
      expect(stderr.text()).toContain(
        "Scan artifacts cannot be written inside the protected scan root.",
      );
      expect(stderr.text()).toContain(
        process.platform === "win32"
          ? `Re-run (PowerShell) with --output-dir '${suggestion.replaceAll("'", "''")}'.`
          : `Re-run with --output-dir '${suggestion.replaceAll("'", `'"'"'`)}'.`,
      );
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  test("explains when the temporary root is inside the protected scan root", async () => {
    const root = await temporaryDirectory("codex-security-cli-tmp-");
    const worktree = join(root, "worktree");
    const temporary = join(worktree, "tmp");
    await mkdir(temporary, { recursive: true });
    const { stdout, stderr, runCli } = createCliTest(main);

    const failing = scanDependencies(async () => {
      throw new OutputInsideProtectedRootError(
        temporary,
        worktree,
        "temporary",
      );
    });

    try {
      expect(await runCli(["scan", worktree], failing)).toBe(2);
      expect(stdout.text()).toBe("");
      expect(stderr.text()).toContain(
        "Temporary directory must be outside the scanned directory and any enclosing Git worktree.",
      );
      expect(stderr.text()).toContain(`Resolved path:  ${temporary}`);
      expect(stderr.text()).toContain(`Protected root: ${worktree}`);
      expect(stderr.text()).toContain("Set TMPDIR (or TEMP on Windows)");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  test("explains how to fix an overlapping state directory", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);
    const failing = scanDependencies(async () => {
      throw new OutputInsideProtectedRootError(
        "/state",
        "/state/repo",
        "state",
      );
    });

    expect(await runCli(["scan", ".", "--json"], failing)).toBe(2);
    const { message } = JSON.parse(stdout.text());
    expect(message).toContain(
      "Codex Security state directory must be outside the protected scan root and cannot contain it.",
    );
    expect(message).toContain("Resolved path:  /state");
    expect(message).toContain("Protected root: /state/repo");
    expect(message).toContain("Set CODEX_SECURITY_STATE_DIR");
    expect(message).not.toContain("--output-dir");
    expect(stderr.text()).toContain(message);
  });

  test("identifies the output directory for a late protected-root failure", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const partial = "/tmp/codex-security-partial";
    const failing = scanDependencies(async (_repository, options) => {
      options?.onOutputDirReady?.(partial);
      throw new OutputInsideProtectedRootError(
        "/tmp/worktree/runtime",
        "/tmp/worktree",
        "runtime",
      );
    });

    expect(await runCli(["scan", "."], failing)).toBe(2);
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toContain(
      "Isolated Codex runtime directory must be outside the scanned directory and any enclosing Git worktree.",
    );
    expect(stderr.text()).toContain(`Output directory: ${partial}`);
    expect(stderr.text()).not.toContain("codex-security:");
  });

  test("preserves retained partial-output paths", async () => {
    const path = "/private/tmp/scan_sk-proj-SYNTHETIC_PATH_KEY_123/results";
    for (const [signal, expectedExit] of [
      [null, 2],
      ["SIGINT", 130],
      ["SIGTERM", 143],
    ] as const) {
      const signals = new FakeSignals();
      const { stdout, stderr, runCli } = createCliTest(main);

      const deps = dependencies({
        signals,
        onTurn: (_repository, options) => {
          (
            options as { onOutputDirReady?: (scanDir: string) => void }
          ).onOutputDirReady?.(path);
        },
        onRun: () => {
          if (signal !== null) signals.emit(signal);
          throw new Error("runtime failed");
        },
      });

      expect(await runCli(["scan", "."], deps)).toBe(expectedExit);
      expect(stdout.text()).toBe("");
      expect(stderr.text()).toContain(`Output directory: ${path}`);
    }
  }, 30_000);

  test("reports the retained output when only SDK cleanup fails", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);
    expect(
      await runCli(
        ["scan", "."],
        dependencies({ onClose: throwing("Cleanup failed") }),
      ),
    ).toBe(2);
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toContain("Cleanup failed");
    expect(stderr.text()).toContain("Output directory: /tmp/scan");
  });
});

test("preserves raw argument errors in JSON and escapes them on stderr", async () => {
  const flag = "--unknown\u001b[2J";
  const cli = createCliTest(main);
  expect(await cli.runCli(["scan", ".", "--json", flag], dependencies())).toBe(
    2,
  );
  expect(JSON.parse(cli.stdout.text())).toEqual({
    status: "failed",
    code: "SCAN_FAILED",
    message: "Unknown flag: " + flag,
  });
  expect(cli.stderr.text()).toContain(
    "codex-security: Unknown flag: --unknown",
  );
  expect(cli.stderr.text()).not.toContain("\u001b");
});
