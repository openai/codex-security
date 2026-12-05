import { resolving } from "./support/promises.js";
import { parseJsonLines } from "./support/json.js";
import { writeFileSync } from "node:fs";
import {
  chmod,
  link,
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import {
  delimiter,
  dirname,
  join,
  normalize,
  relative,
  resolve,
} from "node:path";
import { PassThrough, Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import { stripVTControlCharacters } from "node:util";
import { describe, expect, test, mock } from "bun:test";
import Ajv2020 from "ajv/dist/2020.js";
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
  VERSION,
} from "../src/index.js";
import {
  main,
  parseCodexOverrides,
  Progress,
  resolveCliPath,
} from "../src/cli.js";
import { scanPreflightCodexConfig } from "../src/api.js";
import { readKnowledgeBaseSnapshot } from "../src/knowledge-base.js";
import { CODEX_EXECUTABLE_VERSION, CODEX_SDK_VERSION } from "../src/version.js";
import {
  DEFAULT_CODEX_CONFIG,
  FIREWORKS_CODEX_PROVIDER,
  OPENROUTER_CODEX_PROVIDER,
  scanModelConfiguration,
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
import { runTestInSubprocess } from "./support/test-subprocess.js";
import { fail, throwing } from "./support/errors.js";
import {
  createCliTest,
  captureCli,
  runCapturedCli,
} from "./support/cli-run.js";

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

const profileScenarios = [
  {
    overrides: [
      'profile="review"',
      'model="gpt-5.6-sol"',
      'model_reasoning_effort="low"',
      'profiles.review.model="gpt-5.6-terra"',
      'profiles.review.model_reasoning_effort="high"',
    ],
    model: "gpt-5.6-terra",
    reasoningEffort: "high",
  },
  {
    overrides: [
      'profile="review"',
      'model_reasoning_effort="low"',
      'profiles.review.model="gpt-5.6-terra"',
    ],
    model: "gpt-5.6-terra",
    reasoningEffort: "low",
  },
  {
    overrides: [
      'profile="review"',
      'model="gpt-5.6-terra"',
      'profiles.review.model_reasoning_effort="medium"',
    ],
    model: "gpt-5.6-terra",
    reasoningEffort: "medium",
  },
] as const;

const DEFAULT_SCAN_MODEL_CONFIGURATION =
  scanModelConfiguration(DEFAULT_CODEX_CONFIG);

function scanResultAt(
  scanDir: string,
  levels: Parameters<typeof fakeResult>[0],
): ScanResult {
  const base = fakeResult(levels);
  return new ScanResult({
    manifest: base.manifest,
    findings: base.findings,
    review: base.review,
    mode: base.mode,
    scanDir,
    threadId: base.threadId,
    turnResult: base.turnResult,
  });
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
  for (const args of [
    ["init", "-q", repository],
    [
      "-C",
      repository,
      "-c",
      "user.email=test@example.com",
      "-c",
      "user.name=Test",
      "-c",
      "commit.gpgsign=false",
      "commit",
      "--allow-empty",
      "-qm",
      "initial",
    ],
  ]) {
    const result = await runCommand("git", args);
    expect(result.status, result.stderr).toBe(0);
  }
  const { status, stdout, stderr } = await runCommand("git", [
    "-C",
    repository,
    "rev-parse",
    "HEAD",
  ]);
  expect(status, stderr).toBe(0);
  await writeFile(
    join(root, "repositories.csv"),
    `id,repository,revision\nsample,${repository},${stdout.trim()}\n`,
  );
}

describe("CLI", () => {
  test("the scan schema accepts runtime failures with stale installed-skills metadata", async () => {
    const root = await temporaryDirectory("cli-failure-skills-");
    const previousDataHome = process.env["XDG_DATA_HOME"];
    const skillPath = join(root, "skills", "codex-security-scan");
    try {
      await mkdir(join(root, "incur"), { recursive: true });
      await mkdir(skillPath, { recursive: true });
      await writeFile(
        join(skillPath, "SKILL.md"),
        "Previously installed skill.",
      );
      await writeFile(
        join(root, "incur", "codex-security.json"),
        JSON.stringify({
          hash: "previous-command-hash",
          skills: ["codex-security-scan"],
          paths: [skillPath],
        }),
      );
      process.env["XDG_DATA_HOME"] = root;
      const schema = captureCli(main, "stdout");
      expect(
        await schema.run(["scan", "--schema", "--json"], dependencies()),
      ).toBe(0);
      const validate = new Ajv2020({
        strict: false,
        validateFormats: false,
      }).compile(JSON.parse(schema.text()).output);
      const output = captureCli(main, "stdout");
      const deps = dependencies();
      deps.createSecurity = () => failingSecurity("Synthetic scan failure.");
      expect(await output.run(["scan", ".", "--json"], deps)).toBe(2);
      const failure = JSON.parse(output.text());
      expect(failure).toMatchObject({
        status: "failed",
        code: "SCAN_FAILED",
      });
      expect(failure).not.toHaveProperty("cta");
      expect(validate(failure), JSON.stringify(validate.errors)).toBe(true);
      const full = captureCli(main, "stdout");
      expect(
        await full.run(["scan", ".", "--json", "--full-output"], deps),
      ).toBe(2);
      const envelope = JSON.parse(full.text());
      expect(envelope.ok).toBe(false);
      expect(envelope.meta.cta.description).toContain(
        "Skills are out of date:",
      );
      expect(validate(envelope), JSON.stringify(validate.errors)).toBe(true);
    } finally {
      if (previousDataHome === undefined) delete process.env["XDG_DATA_HOME"];
      else process.env["XDG_DATA_HOME"] = previousDataHome;
      await rm(root, { recursive: true, force: true });
    }
  });

  test("preserves typed local plugin failure origin and diagnostic details", async () => {
    const cause = new Error("Synthetic plugin preparation detail.");
    const localFailure = new LocalPluginBootstrapError(
      "Synthetic plugin preparation failed.",
      { cause },
    );
    const installerFailure = new PluginBootstrapError(
      "Synthetic plugin connection failed.",
    );
    expect(localFailure).toBeInstanceOf(PluginBootstrapError);
    expect(localFailure.cause).toBe(cause);
    expect(installerFailure).not.toBeInstanceOf(LocalPluginBootstrapError);
    for (const [failure, classification] of [
      [localFailure, "local"],
      [installerFailure, "network_error"],
    ] as const) {
      for (const format of ["json", "jsonl"] as const) {
        const { stdout, stderr, runCli } = createCliTest(main);
        const deps = dependencies({
          onRun: () => {
            throw failure;
          },
        });
        expect(
          await runCli(["scan", ".", "--verbose", "--format", format], deps),
        ).toBe(2);
        expect(JSON.parse(stdout.text())).toMatchObject({
          status: "failed",
          code: "SCAN_FAILED",
        });
        expect(stderr.text()).toContain(failure.message);
        expect(stderr.text()).toContain(
          `scan.failed classification="${classification}"`,
        );
        expect(JSON.parse(stdout.text()).message).toContain(failure.message);
      }
    }
  });

  test.each([
    ["--auth", "chatgpt"],
    ["--auth", "api-key"],
    ["--codex", 'model_provider="amazon-bedrock"'],
  ])(
    "reports plugin installation permission errors with %s %s",
    async (flag, value) => {
      const message =
        "Codex plugin bootstrap failed: failed to create plugin cache directory: Permission denied (os error 13)";
      const deps = dependencies({
        environment: { OPENAI_API_KEY: "synthetic-key" },
        onRun: () => {
          throw new PluginBootstrapError(message);
        },
      });
      for (const json of [false, true]) {
        const { stdout, stderr, runCli } = createCliTest(main);
        expect(
          await runCli(
            [
              "scan",
              ".",
              flag,
              value,
              "--model",
              "synthetic-model",
              "--verbose",
              ...(json ? ["--json"] : []),
            ],
            deps,
          ),
        ).toBe(2);
        expect(stderr.text()).toContain(message);
        expect(stderr.text()).toContain(
          'scan.failed classification="plugin_bootstrap"',
        );
        expect(stderr.text()).not.toContain("cannot access the configured");
        if (json) expect(JSON.parse(stdout.text()).message).toBe(message);
        else expect(stdout.text()).toBe("");
      }
    },
  );

  test("passes the safety identifier as a per-scan option", async () => {
    const onTurn = mock<(repository: string, options: unknown) => void>();
    const stderr = captureCli(main, "stderr");
    expect(
      await stderr.run(
        ["scan", "--safety-identifier", "synthetic-user", ".", "--json"],
        dependencies({
          onTurn,
        }),
      ),
    ).toBe(0);
    const options = onTurn.mock.lastCall?.[1];
    expect(options).toMatchObject({ safetyIdentifier: "synthetic-user" });
    expect(stderr.text()).not.toContain("synthetic-user");
  });

  test("validates each finding with the scan client before closing it", async () => {
    const root = await realpath(
      await mkdtemp(join(tmpdir(), "scan-validation-")),
    );
    const scanDir = join(root, "scan");
    const repository = join(root, "repository");
    await mkdir(scanDir);
    await mkdir(repository);
    try {
      const result = scanResultAt(scanDir, ["high", "low"]);
      const knowledgePath = join(root, "synthetic-policy.md");
      await writeFile(knowledgePath, "Synthetic validation policy.");
      const stdout = captureCli(main, "stdout");
      const lifecycle: string[] = [];
      const validated: unknown[] = [];
      const documents: string[] = [];
      let knowledgeSnapshot: ScanOptions["knowledgeBaseSnapshot"];
      let scanSignal: AbortSignal | undefined;
      expect(
        await stdout.run(
          [
            "scan",
            ".",
            "--validate",
            "--knowledge-base",
            knowledgePath,
            "--safety-identifier",
            "synthetic-user",
            "--fail-on-severity",
            "high",
            "--json",
          ],
          dependencies({
            result,
            currentDirectory: repository,
            onTurn: (_repository, options) => {
              lifecycle.push("scan");
              scanSignal = (options as ScanOptions).signal;
              knowledgeSnapshot = options.knowledgeBaseSnapshot;
              writeFileSync(knowledgePath, "Changed during the scan.");
            },
            onValidate: async (options) => {
              lifecycle.push("validate");
              validated.push(options.finding);
              expect(options).toMatchObject({
                repositoryPath: repository,
                scanId: "scan",
                safetyIdentifier: "synthetic-user",
                knowledgeBasePaths: [knowledgePath],
                signal: scanSignal,
              });
              expect(options.outputDir).toBeUndefined();
              const snapshot =
                options.knowledgeBaseSnapshot ??
                (await readKnowledgeBaseSnapshot(options.knowledgeBasePaths!));
              documents.push(...Object.values(snapshot.documents));
              expect(options.knowledgeBaseSnapshot).toBe(knowledgeSnapshot);
              await writeFile(knowledgePath, "Changed between assessments.");
              return {
                disposition: "suppressed",
                report: "# Supplemental assessment",
                outputDir: join(repository, `evidence-${validated.length}`),
                threadId: "validation-thread",
              };
            },
            onClose: () => {
              lifecycle.push("close");
            },
          }),
        ),
      ).toBe(1);
      expect(validated).toEqual(result.findings.findings);
      expect(documents).toEqual([
        "Synthetic validation policy.",
        "Synthetic validation policy.",
      ]);
      expect(Object.values(knowledgeSnapshot!.documents)).toEqual([
        "Synthetic validation policy.",
      ]);
      expect(lifecycle).toEqual(["scan", "validate", "validate", "close"]);
      expect(JSON.parse(stdout.text())).toMatchObject({
        validation: {
          status: "complete",
          findings: 2,
          reportPath: join(scanDir, "validation.md"),
        },
      });
      const report = await readFile(join(scanDir, "validation.md"), "utf8");
      expect(report).toContain("# Supplemental assessment");
      expect(report).toContain(join(repository, "evidence-1"));
      expect(report).toContain(join(repository, "evidence-2"));
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  test("does not overwrite a validation path created during the scan", async () => {
    const scanDir = await mkdtemp(join(tmpdir(), "scan-validation-"));
    const outsideDir = await mkdtemp(
      join(tmpdir(), "scan-validation-outside-"),
    );
    const reportPath = join(scanDir, "validation.md");
    const outsidePath = join(outsideDir, "outside.txt");
    try {
      await writeFile(outsidePath, "keep");
      if (process.platform === "win32") {
        await writeFile(reportPath, "keep");
      } else {
        await symlink(outsidePath, reportPath);
      }
      const stdout = captureCli(main, "stdout");
      expect(
        await stdout.run(
          ["scan", ".", "--validate", "--json"],
          dependencies({
            result: scanResultAt(scanDir, ["high"]),
            currentDirectory: await realpath(tmpdir()),
          }),
        ),
      ).toBe(0);
      const output = JSON.parse(stdout.text());
      expect(output).toMatchObject({ validation: { status: "complete" } });
      expect(output.validation.reportPath).not.toBe(reportPath);
      expect(await readFile(output.validation.reportPath, "utf8")).toContain(
        "Additional evidence is needed.",
      );
      expect(await readFile(reportPath, "utf8")).toBe("keep");
      expect(await readFile(outsidePath, "utf8")).toBe("keep");
    } finally {
      await rm(scanDir, { recursive: true, force: true });
      await rm(outsideDir, { recursive: true, force: true });
    }
  });

  test.each([
    ["ordinary", "validation failed"],
    ["terminal controls", "synthetic\u001b[31m failure\u0007"],
  ])(
    "retains a completed scan and escapes validation diagnostics: %s",
    async (_kind, message) => {
      const scanDir = await mkdtemp(join(tmpdir(), "scan-validation-"));
      const stdout = capture();
      const stderr = capture();
      try {
        expect(
          await main(
            ["scan", ".", "--validate", "--json"],
            stdout.stream,
            stderr.stream,
            dependencies({
              result: scanResultAt(scanDir, ["high"]),
              currentDirectory: await realpath(tmpdir()),
              onValidate: async () => {
                throw new Error(message);
              },
            }),
          ),
        ).toBe(2);
        expect(JSON.parse(stdout.text())).toMatchObject({
          manifest: { scan: { status: "completed" } },
          validation: { status: "failed", message },
        });
        expect(stderr.text()).not.toContain("\u001b");
        expect(stderr.text()).not.toContain("\u0007");
        expect(stderr.text()).toContain(
          message.startsWith("synthetic") ? "failure" : "validation failed",
        );
      } finally {
        await rm(scanDir, { recursive: true, force: true });
      }
    },
  );

  test("skips standalone model calls when the scan has no findings", async () => {
    const repository = await realpath(tmpdir());
    let validations = 0;
    const stdout = captureCli(main, "stdout");
    expect(
      await stdout.run(
        ["scan", ".", "--validate", "--json"],
        dependencies({
          currentDirectory: repository,
          onWorkbench: async (args) => {
            expect(args).toEqual([
              "get-scan",
              "--scan-id",
              "scan",
              "--check-target",
            ]);
            return { scan: { targetPath: repository } };
          },
          onValidate: async () => {
            validations += 1;
            throw new Error("No findings to validate");
          },
        }),
      ),
    ).toBe(0);
    expect(validations).toBe(0);
    expect(JSON.parse(stdout.text())).toMatchObject({
      validation: { status: "complete", findings: 0 },
    });
  });

  test("does not report success or patch findings when validation rejects a changed target", async () => {
    const scanDir = await mkdtemp(join(tmpdir(), "scan-validation-"));
    const repository = await realpath(tmpdir());
    let patches = 0;
    const stdout = capture();
    try {
      expect(
        await main(
          ["scan", ".", "--validate", "--patch", "--json"],
          stdout.stream,
          capture().stream,
          dependencies({
            result: scanResultAt(scanDir, ["high"]),
            currentDirectory: repository,
            onValidate: async () => {
              throw new Error("The recorded scan target changed.");
            },
            onCodex: () => {
              patches += 1;
              return 0;
            },
          }),
        ),
      ).toBe(2);
      expect(patches).toBe(0);
      expect(JSON.parse(stdout.text())).toMatchObject({
        manifest: { scan: { status: "completed" } },
        validation: { status: "failed" },
      });
      expect(await readFile(join(scanDir, "validation.md"), "utf8")).toBe("");
    } finally {
      await rm(scanDir, { recursive: true, force: true });
    }
  });

  test.each(["directory link", "home-relative"])(
    "uses the same canonical %s repository for scanning and validation",
    async (kind) => {
      const root = await mkdtemp(
        join(
          kind === "home-relative" ? homedir() : tmpdir(),
          "scan-validation-link-",
        ),
      );
      const repository = join(root, "repository");
      const scanDir = join(root, "scan");
      await mkdir(repository);
      await mkdir(scanDir);
      const canonical = await realpath(repository);
      await symlink(
        repository,
        join(root, "linked"),
        process.platform === "win32" ? "junction" : "dir",
      );
      const repositories: string[] = [];
      try {
        expect(
          await main(
            [
              "scan",
              kind === "directory link"
                ? "linked"
                : `~/${relative(homedir(), repository)}`,
              "--validate",
              "--json",
            ],
            capture().stream,
            capture().stream,
            dependencies({
              result: scanResultAt(scanDir, ["high"]),
              currentDirectory: root,
              onTurn: (path) => {
                repositories.push(path);
              },
              onValidate: async (options) => {
                repositories.push(options.repositoryPath);
                return {
                  disposition: "deferred",
                  report: "Assessment",
                  outputDir: join(root, "evidence"),
                  threadId: null,
                };
              },
            }),
          ),
        ).toBe(0);
        expect(repositories).toEqual([canonical, canonical]);
      } finally {
        await rm(root, { recursive: true, force: true });
      }
    },
  );

  test.each([
    ["failure", "json", false],
    ["failure", "json", true],
    ["failure with cleanup failure", "jsonl", true],
    ["SIGINT", "json", false],
    ["SIGINT", "json", true],
    ["SIGTERM", "jsonl", true],
  ] as const)(
    "retains assessments and stops patching after validation %s (%s, full output: %p)",
    async (signal, format, fullOutput) => {
      const validationFailed = signal.startsWith("failure");
      const root = await mkdtemp(join(tmpdir(), "scan-validation-partial-"));
      const repository = join(root, "repository");
      const scanDir = join(root, "scan");
      await mkdir(repository);
      await mkdir(scanDir);
      const signals = new FakeSignals();
      const stdout = capture();
      const stderr = capture();
      const failureMessage = `Second assessment failed: ${SYNTHETIC_CREDENTIALS}`;
      let validations = 0;
      let commands = 0;
      const exitCode = validationFailed ? 2 : signal === "SIGINT" ? 130 : 143;
      try {
        expect(
          await main(
            [
              "scan",
              ".",
              "--validate",
              "--patch",
              "--format",
              format,
              ...(fullOutput ? ["--full-output"] : []),
            ],
            stdout.stream,
            stderr.stream,
            dependencies({
              signals,
              result: scanResultAt(scanDir, ["high", "low"]),
              currentDirectory: repository,
              onValidate: async ({ signal: abort }) => {
                validations += 1;
                if (validations === 1) {
                  return {
                    disposition: "reportable",
                    report: "Completed first assessment.",
                    outputDir: join(root, "first-evidence"),
                    threadId: "first",
                  };
                }
                expect(
                  await readFile(join(scanDir, "validation.md"), "utf8"),
                ).toContain("Completed first assessment.");
                if (validationFailed) throw new Error(failureMessage);
                signals.emit(signal);
                abort!.throwIfAborted();
                throw new Error("unreachable");
              },
              onCodex: () => {
                commands += 1;
                return 0;
              },
              onClose: () => {
                if (signal === "failure with cleanup failure")
                  throw new Error("Synthetic runtime cleanup failure.");
              },
            }),
          ),
        ).toBe(exitCode);
        expect(validations).toBe(2);
        expect(commands).toBe(0);
        expect(stderr.text()).toContain(
          `Validation report opened at ${join(scanDir, "validation.md")}`,
        );
        const output = JSON.parse(stdout.text());
        if (fullOutput) {
          expect(output.ok).toBe(false);
          const message = validationFailed
            ? failureMessage
            : `Validation interrupted. Original output directory: ${scanDir}. Run codex-security scans show scan to inspect the completed scan.`;
          expect(output.error).toEqual({ code: "SCAN_FAILED", message });
          expect(stderr.text()).toContain(message);
        }
        expect(fullOutput ? output.data : output).toMatchObject({
          manifest: { scan: { status: "completed" } },
          validation: {
            status: "failed",
            findings: 1,
            reportPath: join(scanDir, "validation.md"),
            ...(validationFailed ? {} : { exitCode }),
          },
        });
        const report = await readFile(join(scanDir, "validation.md"), "utf8");
        expect(report).toContain("Completed first assessment.");
        expect(report).toContain(join(root, "first-evidence"));
      } finally {
        await rm(root, { recursive: true, force: true });
      }
    },
  );

  test.each(["json", "jsonl"])(
    "retains completed validation after cleanup fails (%s full output)",
    async (format) => {
      const root = await mkdtemp(join(tmpdir(), "scan-validation-cleanup-"));
      const repository = join(root, "repository");
      const scanDir = join(root, "scan");
      await mkdir(repository);
      await mkdir(scanDir);
      const stdout = capture();
      const stderr = capture();
      const message = `Synthetic runtime cleanup failure: ${SYNTHETIC_CREDENTIALS}`;
      try {
        expect(
          await main(
            ["scan", ".", "--validate", "--format", format, "--full-output"],
            stdout.stream,
            stderr.stream,
            dependencies({
              currentDirectory: repository,
              result: scanResultAt(scanDir, ["high"]),
              onWorkbench: async () => ({
                scan: { targetPath: await realpath(repository) },
              }),
              onClose: () => {
                throw new Error(message);
              },
            }),
          ),
        ).toBe(2);
        expect(JSON.parse(stdout.text())).toMatchObject({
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
        expect(stderr.text()).toContain(message);
        expect(
          await readFile(join(scanDir, "validation.md"), "utf8"),
        ).toContain("Additional evidence is needed.");
      } finally {
        await rm(root, { recursive: true, force: true });
      }
    },
  );

  test("keeps earlier reports when retrying validation for a completed workflow scan", async () => {
    const root = await mkdtemp(join(tmpdir(), "scan-validation-retry-"));
    const repository = join(root, "repository");
    const scanDir = join(root, "scan");
    await mkdir(repository);
    await mkdir(scanDir);
    const paths: string[] = [];
    const deps = dependencies({
      result: scanResultAt(scanDir, ["high"]),
      currentDirectory: repository,
      onValidate: async (options) => {
        expect(options.workflowId).toBe("validation-retry");
        return {
          disposition: "deferred",
          report: "Saved assessment.",
          outputDir: join(root, "evidence"),
          threadId: "validation",
        };
      },
    });
    try {
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const stdout = captureCli(main, "stdout");
        expect(
          await stdout.run(
            [
              "scan",
              ".",
              "--workflow-id",
              "validation-retry",
              "--validate",
              "--json",
            ],
            deps,
          ),
        ).toBe(0);
        const output = JSON.parse(stdout.text());
        expect(output.validation.status).toBe("complete");
        paths.push(output.validation.reportPath);
      }
      expect(paths[0]).toBe(join(scanDir, "validation.md"));
      expect(paths[1]).not.toBe(paths[0]);
      expect(await readFile(paths[0]!, "utf8")).toBe(
        await readFile(paths[1]!, "utf8"),
      );
    } finally {
      await rm(root, { recursive: true, force: true });
    }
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

  test("exposes Incur help, schemas, manifests, and completions", async () => {
    const root = capture();
    const stderr = capture();
    expect(await main([], root.stream, stderr.stream, dependencies())).toBe(0);
    expect(root.text()).toContain("Usage: codex-security <command>");
    expect(root.text()).toContain("Integrations:");
    expect(root.text()).toContain("bulk-scan");
    expect(root.text()).toContain("install-hook");
    expect(root.text()).not.toContain("multiscan");
    expect(root.text()).toContain("completions");
    expect(root.text()).toContain("--llms");
    expect(root.text()).toContain("--llms-full");
    expect(stderr.text()).toBe("");

    const scanSchema = (await cliSchema("scan")) as {
      args: Record<string, unknown>;
      options: Record<string, unknown>;
      output?: {
        anyOf?: Array<{
          properties?: Record<string, { const?: string; type?: string }>;
          required?: string[];
          additionalProperties?: boolean;
        }>;
      };
    };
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
    const failureSchema = scanSchema.output?.anyOf?.find(
      (variant) => variant.properties?.["code"]?.const === "SCAN_FAILED",
    );
    expect(failureSchema).toMatchObject({
      properties: {
        status: { const: "failed" },
        code: { const: "SCAN_FAILED" },
        message: { type: "string" },
      },
      required: ["status", "code", "message"],
      additionalProperties: {},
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
        new RegExp(`^complete .+ ${name}$`, "mu"),
      );
    }
  });

  test("documents every public command argument and option", async () => {
    const commands = [
      ["policy"],
      ["scan"],
      ["scan", "import"],
      ["scan-components"],
      ["dedupe"],
      ["classify-severity"],
      ["suggest-owners"],
      ["bulk-scan"],
      ["export"],
      ["validate"],
      ["verify-fix"],
      ["patch"],
      ["login"],
      ["logout"],
      ["feedback"],
      ["info"],
      ["install-hook"],
      ["init"],
      ["publish", "scan"],
      ["publish", "check"],
      ["import", "github"],
      ["scans", "list"],
      ["scans", "logs"],
      ["scans", "resume"],
      ["scans", "show"],
      ["scans", "rerun"],
      ["scans", "match"],
      ["scans", "compare"],
      ["findings", "false-positive"],
      ["findings", "list"],
    ] as const;

    for (const command of commands) {
      const help = captureCli(main, "stdout");
      expect(await help.run([...command, "--help"], dependencies())).toBe(0);
      expect(help.text()).not.toMatch(/--[a-z][a-z0-9-]*[A-Z][A-Za-z0-9-]*/u);
      const definitions = (await cliSchema(...command)) as {
        args?: {
          properties?: Record<string, { description?: string }>;
        };
        options?: {
          properties?: Record<string, { description?: string }>;
        };
      };

      const argumentLabels = help
        .text()
        .split("\n\n")
        .find((section) => section.startsWith("Arguments:\n"))
        ?.split("\n")
        .filter((line) => /^ {2}\S/u.test(line))
        .map((line) => line.trim().split(/\s/u)[0]);
      for (const [name, argument] of Object.entries(
        definitions.args?.properties ?? {},
      )) {
        const label = name.replace(
          /[A-Z]/gu,
          (letter) => `-${letter.toLowerCase()}`,
        );
        expect(argumentLabels).toContain(label);
        expect(typeof argument.description).toBe("string");
        expect(argument.description?.trim().length).toBeGreaterThan(0);
      }

      for (const [name, option] of Object.entries(
        definitions.options?.properties ?? {},
      )) {
        const flag = `--${name.replace(/[A-Z]/gu, (letter) => `-${letter.toLowerCase()}`)}`;
        // Keep the internal CSV input and the redundant Linear selector out of help.
        if (
          (command.join(" ") === "publish scan" && flag === "--csv") ||
          (command.join(" ") === "publish check" && flag === "--to")
        ) {
          expect(help.text()).not.toContain(flag);
        } else {
          expect(help.text()).toContain(flag);
        }
        expect(typeof option.description).toBe("string");
        expect(option.description?.trim().length).toBeGreaterThan(0);
      }
    }
  });

  test("marks findings as false positives without starting Codex", async () => {
    const reason = "  --dry-run is an option in the sample.  ";
    const expectedReason = reason.trim();
    const response: JsonObject = {
      scan: {
        scanId: "scan-1",
        findings: [
          {
            occurrenceId: "occurrence-1",
            triage: {
              status: "closed",
              closeReason: "false_positive",
              note: expectedReason,
            },
          },
        ],
      },
    };
    const calls = mock((_args: readonly string[]) => {
      return response;
    });
    const { stdout, stderr, runCli } = createCliTest(main);

    const deps = dependencies({
      onWorkbench: calls,
    });
    deps.createSecurity = () =>
      fail("finding feedback must not initialize Codex");

    expect(
      await runCli(
        [
          "findings",
          "false-positive",
          "occurrence-1",
          "--reason",
          reason,
          "--json",
        ],
        deps,
      ),
    ).toBe(0);
    expect(calls.mock.calls.map(([value]) => value)).toEqual([
      [
        "set-finding-triage",
        "--occurrence-id",
        "occurrence-1",
        "--status",
        "closed",
        "--close-reason",
        "false_positive",
        `--note=${expectedReason}`,
      ],
    ]);
    expect(JSON.parse(stdout.text())).toEqual(response);
    expect(stderr.text()).toBe("");
  });

  test("requires a reason before marking a finding as a false positive", async () => {
    const { stderr, runCli } = createCliTest(main);

    const onWorkbench = mock<() => {}>().mockReturnValue({});

    expect(
      await runCli(
        ["findings", "false-positive", "occurrence-1", "--json"],
        dependencies({
          onWorkbench,
        }),
      ),
    ).toBe(2);
    expect(stderr.text()).toContain("reason");
    expect(onWorkbench).not.toHaveBeenCalled();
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

  test("installs a pre-commit hook that blocks failed diff scans", async () => {
    const root = await realpath(
      await temporaryDirectory("codex-security-cli-pre-commit-"),
    );
    try {
      for (const args of [
        ["init", "-q", root],
        ["-C", root, "config", "core.hooksPath", ".custom hooks"],
      ]) {
        const result = await runCommand("git", args);
        expect(result.status, result.stderr).toBe(0);
      }
      let started = false;
      const hook = join(root, ".custom hooks", "pre-commit");
      const deps = dependencies({
        currentDirectory: root,
        environment: { ...process.env },
        onRun: () => (started = true),
      });
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const stdout = captureCli(main, "stdout");
        expect(
          await stdout.run(
            ["install-hook", ".", "--fail-on-severity", "medium", "--json"],
            deps,
          ),
        ).toBe(0);
        const result = JSON.parse(stdout.text()) as {
          hook: string;
          failOnSeverity: string;
        };
        expect(normalize(result.hook)).toBe(hook);
        expect(result.failOnSeverity).toBe("medium");
        if (process.platform !== "win32") {
          expect((await stat(hook)).mode & 0o100).toBe(0o100);
          if (attempt === 0) await chmod(hook, 0o600);
        }
      }
      expect(await readFile(hook, "utf8")).toContain(
        "--working-tree --fail-on-severity medium",
      );
      expect(started).toBe(false);

      const trustedHook = await readFile(hook, "utf8");
      await writeFile(
        hook,
        "#!/bin/sh\nset -eu\nexec npx --no-install codex-security scan . --working-tree --fail-on-severity medium\n",
      );
      const migratedHook = createCliTest(main);
      expect(
        await migratedHook.runCli(
          ["install-hook", ".", "--fail-on-severity", "medium", "--json"],
          deps,
        ),
        migratedHook.stderr.text(),
      ).toBe(0);
      const migrated = JSON.parse(migratedHook.stdout.text()) as {
        hook: string;
        failOnSeverity: string;
      };
      expect(normalize(migrated.hook)).toBe(hook);
      expect(migrated.failOnSeverity).toBe("medium");
      expect(await readFile(hook, "utf8")).toBe(trustedHook);
      for (const unset of [
        "",
        "unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE\n",
      ]) {
        await writeFile(hook, trustedHook.replace(/^unset .*\n/m, unset));
        expect(
          await migratedHook.runCli(
            ["install-hook", ".", "--fail-on-severity", "medium", "--json"],
            deps,
          ),
          migratedHook.stderr.text(),
        ).toBe(0);
        expect(await readFile(hook, "utf8")).toBe(trustedHook);
      }

      expect(await runCapturedCli(main, ["install-hook", "."], deps)).toBe(0);
      expect(await readFile(hook, "utf8")).toBe(
        trustedHook.replace("severity medium", "severity high"),
      );

      const customHook = "#!/bin/sh\nexit 0\n";
      await writeFile(hook, customHook);
      const customHookError = captureCli(main, "stderr");
      expect(
        await customHookError.run(
          ["install-hook", ".", "--fail-on-severity", "medium"],
          deps,
        ),
      ).toBe(2);
      expect(customHookError.text()).toContain(
        "A pre-commit hook already exists",
      );
      expect(await readFile(hook, "utf8")).toBe(customHook);
      const other = join(root, "other-hook");
      await writeFile(other, trustedHook);
      await rm(hook);
      await link(other, hook);
      expect(await runCapturedCli(main, ["install-hook", "."], deps)).toBe(2);
      expect(await readFile(other, "utf8")).toBe(trustedHook);
      await rm(hook);
      if (process.platform !== "win32") {
        await symlink(other, hook);
        expect(await runCapturedCli(main, ["install-hook", "."], deps)).toBe(2);
        expect(await readFile(other, "utf8")).toBe(trustedHook);
        await rm(hook);
      }
      await writeFile(hook, trustedHook, { mode: 0o755 });

      const binaries = join(root, "test-binaries");
      await mkdir(binaries);
      const repositoryBinaries = join(root, "node_modules", ".bin");
      await mkdir(repositoryBinaries, { recursive: true });
      const maliciousMarker = join(root, "hook-hijacked");
      await writeFile(
        join(binaries, "npx"),
        '#!/bin/sh\nexec "$PWD/node_modules/.bin/codex-security" "$@"\n',
        { mode: 0o755 },
      );
      await writeFile(
        join(binaries, "node"),
        '#!/bin/sh\nprintf "node\\n" > "$CODEX_SECURITY_HOOK_MARKER"\nexit 0\n',
        { mode: 0o755 },
      );
      await writeFile(
        join(repositoryBinaries, "codex-security"),
        '#!/bin/sh\nprintf "codex-security\\n" > "$CODEX_SECURITY_HOOK_MARKER"\nexit 0\n',
        { mode: 0o755 },
      );
      const staged = await runCommand("git", [
        "-C",
        root,
        "add",
        "-f",
        "node_modules/.bin/codex-security",
      ]);
      expect(staged.status, staged.stderr).toBe(0);
      const commit = await runCommand(
        "git",
        [
          "-C",
          root,
          "-c",
          "user.email=test@example.com",
          "-c",
          "user.name=Test",
          "-c",
          "commit.gpgsign=false",
          "commit",
          "--allow-empty",
          "-qm",
          "test",
        ],
        {
          env: {
            ...process.env,
            CODEX_HOME: join(root, "codex-home"),
            CODEX_API_KEY: "",
            CODEX_SECURITY_HOOK_MARKER: maliciousMarker,
            OPENAI_API_KEY: "",
            PATH: [binaries, process.env["PATH"] ?? ""].join(delimiter),
          },
        },
      );
      expect(commit.status, commit.stderr).toBeGreaterThan(0);
      expect(commit.stderr).not.toContain("GIT_INDEX_FILE is not supported");
      await expect(stat(maliciousMarker)).rejects.toMatchObject({
        code: "ENOENT",
      });
      expect(trustedHook).not.toMatch(/^exec\s+npx(?:\s|$)/m);
      // Let Git invoke the declared /bin/sh, including its bundled shell on Windows.
      const displayArgs = trustedHook.replace(/^exec /m, "printf '%s\\0' ");
      expect(displayArgs).not.toBe(trustedHook);
      const decoded = await runCommand(
        "git",
        [
          "-C",
          root,
          "-c",
          "alias.report-hook-argv=!/bin/sh -s",
          "report-hook-argv",
        ],
        { input: displayArgs, windowsHide: true },
      );
      expect(decoded.status, decoded.stderr).toBe(0);
      expect(decoded.stdout.split("\0")).toEqual([
        await realpath(process.execPath),
        await realpath(
          fileURLToPath(new URL("../src/cli.ts", import.meta.url)),
        ),
        "scan",
        ".",
        "--working-tree",
        "--fail-on-severity",
        "medium",
        "",
      ]);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  (process.platform === "win32" ? test.skip : test)(
    "installed hook clears Git repository overrides before scan execution",
    async () => {
      if (
        runTestInSubprocess(
          "./tests-ts/cli.test.ts",
          "installed hook clears Git repository overrides before scan execution",
        )
      )
        return;
      const root = await temporaryDirectory("codex-security-hook-handoff-");
      const repository = join(root, "repository");
      const executable = join(root, "fixture-runtime.mjs");
      const record = join(root, "scan-arguments.json");
      const originalExecPath = Object.getOwnPropertyDescriptor(
        process,
        "execPath",
      )!;
      try {
        await mkdir(repository);
        await writeFile(
          executable,
          [
            `#!${process.execPath}`,
            `import { validatedGitEnvironment } from ${JSON.stringify(new URL("../src/targets.ts", import.meta.url).href)};`,
            'import { writeFileSync } from "node:fs";',
            "validatedGitEnvironment();",
            `writeFileSync(${JSON.stringify(record)}, JSON.stringify(process.argv.slice(3)));`,
            'if (process.env.FIXTURE_POLICY_FAILURE) { console.error("Synthetic severity threshold exceeded"); process.exit(1); }',
          ].join("\n"),
          { mode: 0o700 },
        );
        expect(
          (
            await runCommand("git", ["-C", repository, "init", "-q"], {
              timeout: 10000,
            })
          ).status,
        ).toBe(0);
        Object.defineProperty(process, "execPath", {
          ...originalExecPath,
          value: executable,
        });
        try {
          expect(
            await captureCli(main, "stdout").run(
              ["install-hook", "."],
              dependencies({
                currentDirectory: repository,
                environment: { PATH: dirname(Bun.which("git")!) },
              }),
            ),
          ).toBe(0);
        } finally {
          Object.defineProperty(process, "execPath", originalExecPath);
        }
        const args = [
          "-C",
          repository,
          "-c",
          "user.name=Fixture",
          "-c",
          "user.email=fixture@example.test",
          "-c",
          "commit.gpgsign=false",
          "commit",
          "--allow-empty",
          "-qm",
          "fixture",
        ];
        const gitDirectory = join(repository, ".git");
        const environment = {
          ...process.env,
          GIT_DIR: gitDirectory,
          GIT_WORK_TREE: repository,
          GIT_INDEX_FILE: join(gitDirectory, "index"),
          GIT_OBJECT_DIRECTORY: join(gitDirectory, "objects"),
          GIT_ALTERNATE_OBJECT_DIRECTORIES: join(gitDirectory, "objects"),
          GIT_COMMON_DIR: gitDirectory,
          GIT_REPLACE_REF_BASE: "refs/replace/",
        };
        const clean = await runCommand("git", args, {
          env: environment,
          timeout: 10000,
        });
        expect(clean.status, clean.stderr).toBe(0);
        expect(JSON.parse(await readFile(record, "utf8"))).toEqual([
          "scan",
          ".",
          "--working-tree",
          "--fail-on-severity",
          "high",
        ]);
        const rejected = await runCommand("git", args, {
          env: { ...environment, FIXTURE_POLICY_FAILURE: "1" },
          timeout: 10_000,
        });
        expect(rejected.status).not.toBe(0);
        expect(rejected.stderr).toContain(
          "Synthetic severity threshold exceeded",
        );
        expect(rejected.stderr).not.toContain("is not supported");
      } finally {
        Object.defineProperty(process, "execPath", originalExecPath);
        await rm(root, { recursive: true, force: true });
      }
    },
  );

  test("runs a bulk scan and keeps structured output on stdout", async () => {
    const root = await temporaryDirectory("codex-security-cli-multiscan-");
    const architecturePath = join(root, "architecture.md");
    const threatModelsPath = join(root, "threat-models");
    try {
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
            "repositories.csv",
            "--output-dir",
            "results",
            "--mode",
            "deep",
            "--model",
            "gpt-5.6-terra",
            "--effort",
            "high",
            "--knowledge-base",
            architecturePath,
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
          model: "gpt-5.6-terra",
          model_reasoning_effort: "high",
        },
      });
      expect(scanOptions).toMatchObject({
        mode: "deep",
        knowledgeBasePaths: [architecturePath, threatModelsPath],
      });
      expect(stderr.text()).toContain("sample started (attempt 1)");
      expect(stderr.text()).toContain("sample completed (attempt 1)");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  test.skipIf(process.platform === "win32").each(["present", "missing"])(
    "reads the physical bulk scan CSV through a symlink parent with the lexical CSV %s",
    async (lexicalCsv) => {
      const root = await temporaryDirectory("codex-security-cli-csv-link-");
      const currentDirectory = join(root, "entry");
      const physical = join(root, "physical");
      const output = join(root, "results");
      try {
        await mkdir(currentDirectory);
        await mkdir(join(physical, "child"), { recursive: true });
        await multiscanInventory(physical);
        if (lexicalCsv === "present")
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

  test("expands home-relative bulk scan paths", async () => {
    const root = await temporaryDirectory("codex-security-cli-home-");
    const home = join(root, "home");
    const currentDirectory = join(root, "current");
    const previousHome = process.env["HOME"];
    const previousUserProfile = process.env["USERPROFILE"];
    try {
      await mkdir(home, { mode: 0o700 });
      await mkdir(currentDirectory);
      await multiscanInventory(home);
      process.env["HOME"] = home;
      process.env["USERPROFILE"] = home;

      expect<string>(
        resolveCliPath(currentDirectory, "~/repositories.csv"),
      ).toBe(join(home, "repositories.csv"));
      expect<string>(
        resolveCliPath(currentDirectory, "~person/repositories.csv"),
      ).toBe(join(currentDirectory, "~person", "repositories.csv"));

      const stdout = captureCli(main, "stdout");
      expect(
        await stdout.run(
          [
            "bulk-scan",
            "~/repositories.csv",
            "--output-dir",
            "~/results",
            "--json",
          ],
          dependencies({ currentDirectory }),
        ),
      ).toBe(0);
      expect(JSON.parse(stdout.text())).toMatchObject({
        completed: 1,
        failed: 0,
        resultsPath: join(home, "results", "results.jsonl"),
      });
    } finally {
      if (previousHome === undefined) delete process.env["HOME"];
      else process.env["HOME"] = previousHome;
      if (previousUserProfile === undefined) delete process.env["USERPROFILE"];
      else process.env["USERPROFILE"] = previousUserProfile;
      await rm(root, { recursive: true, force: true });
    }
  });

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

  test.each([
    [
      "OpenRouter",
      "openrouter",
      "anthropic/claude-sonnet-4.5",
      OPENROUTER_CODEX_PROVIDER,
    ],
    [
      "Fireworks AI",
      "fireworks",
      "accounts/fireworks/models/qwen3-235b-a22b",
      FIREWORKS_CODEX_PROVIDER,
    ],
  ] as const)(
    "routes bulk scans through %s",
    async (_name, provider, model, providerConfig) => {
      await using temp = await scopedTemporaryDirectory(
        `codex-security-${provider}-`,
      );
      const root = temp.path;
      await multiscanInventory(root);
      let config: CodexSecurityConfig | undefined;
      const missingModelError = captureCli(main, "stderr");
      expect(
        await missingModelError.run(
          [
            "bulk-scan",
            "repositories.csv",
            "--output-dir",
            "results",
            "--provider",
            provider,
          ],
          dependencies({
            currentDirectory: root,
            onConfig: (value) => (config = value),
          }),
        ),
      ).toBe(2);
      expect(missingModelError.text()).toContain(
        `--model is required when using --provider ${provider}`,
      );
      expect(config).toBeUndefined();
      expect(
        await runCapturedCli(
          main,
          [
            "bulk-scan",
            "repositories.csv",
            "--output-dir",
            "results",
            "--provider",
            provider,
            "--model",
            model,
            "--json",
          ],
          dependencies({
            currentDirectory: root,
            onConfig: (value) => (config = value),
          }),
        ),
      ).toBe(0);
      expect(config?.codexOverrides).toMatchObject({
        model,
        model_provider: provider,
        model_providers: { [provider]: providerConfig },
      });
    },
  );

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
      ["bulk-scan", "--model", "gpt-5.6-terra"],
      ["bulk-scan", "--model=gpt-5.6-terra"],
      ["bulk-scan", "--effort", "high"],
      ["bulk-scan", "--effort=high"],
      ["bulk-scan", "--effort", "max"],
      ["bulk-scan", "--codex", 'model_reasoning_effort="high"'],
      ["bulk-scan", '--codex=model_reasoning_effort="high"'],
      ["bulk-scan", "--model", "gpt-5.6-terra", "--effort", "high"],
      ["bulk-scan", "--workers", "8", "--mode", "deep"],
      ["bulk-scan", "--max-attempts=3", "--plugin-path", "./plugin"],
      ["bulk-scan", "--python=python3"],
      ["--format", "toon", "bulk-scan", "--workers", "8"],
      ["bulk-scan", "--knowledge-base", "/shared/threat-models"],
      [
        "bulk-scan",
        "--knowledge-base=/shared/architecture.pdf",
        "--model=gpt-5.6-terra",
        "--effort",
        "high",
        "--codex",
        "features.goals=true",
        "--knowledge-base",
        "/shared/threat-models",
      ],
      ["bulk-scan", "--output-dir", "results"],
      ["bulk-scan", "--provider", "openrouter"],
      ["bulk-scan", "--provider=openrouter", "--model", "openai/gpt-5.4"],
      ["bulk-scan", "--provider", "fireworks"],
      [
        "bulk-scan",
        "--provider=fireworks",
        "--model",
        "accounts/fireworks/models/qwen3-235b-a22b",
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

  test("exposes only typed, read-only SDK metadata over MCP", async () => {
    const child = await runCommand(
      process.execPath,
      [join(import.meta.dir, "../src/cli.ts"), "--mcp"],
      {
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

  test("keeps inactive running scans visible with their last activity in interactive history", async () => {
    const stdout = captureCli(main, "stdout", true);
    const scan = {
      mode: "standard",
      targetPath: "/demo/juice-shop",
      scanDir: "/private/tmp/results",
      targetId: "target-internal-id",
    };
    const deps = dependencies({
      currentDirectory: "/demo/juice-shop",
      onWorkbench: () => ({
        scans: [
          {
            ...scan,
            scanId: "failed-scan",
            progress: { status: "failed" },
            findingCount: 0,
            startedAt: "2026-07-24T12:00:00Z",
            updatedAt: "2026-07-24T12:00:00Z",
          },
          {
            ...scan,
            scanId: "abandoned-scan",
            mode: "deep",
            continuationThreadId: "thread-for-deep",
            handoffStatus: "delivered",
            recipeAvailable: true,
            progress: { status: "running" },
            findingCount: 0,
            startedAt: "2026-07-20T12:00:00Z",
            updatedAt: "2026-07-20T12:00:00Z",
          },
          {
            ...scan,
            scanId: "recipe-less-scan",
            mode: "deep",
            continuationThreadId: "retained-thread",
            handoffStatus: "delivered",
            recipeAvailable: false,
            progress: { status: "running" },
            findingCount: 0,
            startedAt: "2026-07-20T12:00:00Z",
            updatedAt: "2026-07-20T12:00:00Z",
          },
          {
            ...scan,
            scanId: "active-scan",
            progress: { status: "running" },
            findingCount: 2,
            startedAt: "2026-07-24T11:00:00Z",
            updatedAt: "2026-07-24T11:00:00Z",
          },
          {
            ...scan,
            scanId: "completed-scan",
            progress: { status: "complete" },
            findingCount: 8,
            targetPath: "/demo/juice-shop-remediated",
            startedAt: "2026-07-23T12:00:00Z",
            updatedAt: "2026-07-23T12:00:00Z",
          },
        ],
      }),
    });
    deps.now = () => Date.parse("2026-07-24T12:00:00Z");

    expect(await stdout.run(["scans", "list", "/demo/juice-shop"], deps)).toBe(
      0,
    );
    const text = stdout.text();
    expect(text).toContain("CODEX SECURITY");
    expect(text).toContain("SCAN HISTORY");
    expect(text).toContain("juice-shop");
    for (const heading of ["DATE", "STATUS", "FINDINGS", "MODE", "SCAN"]) {
      expect(text).toContain(heading);
    }
    expect(text).toContain("failed-scan");
    expect(text).toContain("FAILED");
    expect(text).toContain("latest: 8 findings");
    expect(text).not.toContain("latest: 0 findings");
    expect(text).toContain("active-scan");
    expect(text).toContain("completed-scan");
    expect(text).toContain("abandoned-scan");
    expect(text).toContain("Last activity: 2026-07-20T12:00:00Z");
    expect(text).toContain("codex-security scans resume abandoned-scan");
    expect(text).not.toContain("scans resume active-scan");
    expect(text).toContain("recipe-less-scan");
    expect(text).not.toContain("scans resume recipe-less-scan");
    expect(text).toContain("5 scans");
    expect(text).not.toContain("juice-shop-remediated");
    expect(text).not.toContain("/private/tmp");
    expect(text).not.toContain("target-internal-id");
  });

  test("shows the latest completed scan for the current repository by default", async () => {
    const stdout = captureCli(main, "stdout");
    const calls: Array<readonly string[]> = [];
    const responses: JsonObject[] = [
      { scans: [{ scanId: "latest-scan" }] },
      { scan: { scanId: "latest-scan" } },
    ];

    expect(
      await stdout.run(
        ["scans", "show", "--json"],
        dependencies({
          onWorkbench: (args) => responses[calls.push(args) - 1]!,
        }),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual({ scanId: "latest-scan" });
    expect(calls).toEqual([
      [
        "list-scans",
        "--repository",
        "/current/repository",
        "--prefer-worktree",
        "--status",
        "complete",
        "--limit",
        "1",
      ],
      ["get-scan", "--scan-id", "latest-scan"],
    ]);
  });

  test.each([false, true])(
    "reports a structured history failure with full output %p",
    async (fullOutput) => {
      for (const argv of [
        ["scans", "show", "--json"],
        ["scans", "list", "--json"],
        ["scans", "compare", "before", "after", "--json"],
        ["scans", "match", "before", "after", "--json"],
        ["scans", "match", "--all", "--json"],
      ]) {
        const { stdout, stderr, runCli } = createCliTest(main);

        const result = await runCli(
          [...argv, ...(fullOutput ? ["--full-output"] : [])],
          {
            ...dependencies({
              onWorkbench: () =>
                fail("Scan ID prefixes must be at least eight characters."),
            }),
          },
        );
        expect(result).toBe(2);
        const message = "Scan ID prefixes must be at least eight characters.";
        if (fullOutput)
          expect(JSON.parse(stdout.text())).toMatchObject({
            ok: false,
            error: { message },
          });
        else expect(stdout.text()).toBe("");
        expect(stderr.text()).toContain(message);
      }
    },
  );

  test("shows finding history and optionally reveals linked findings", async () => {
    const findings: JsonObject[] = [
      {
        findingId: "internal-finding-id",
        occurrenceId: "internal-occurrence-id",
        severity: { level: "critical" },
        title: "Login SQL injection bypasses authentication",
        locations: [{ path: "routes/login.ts", startLine: 34 }],
        knownSince: "2026-06-15T12:00:00Z",
        knownScanIds: [
          "12345678-abcd-4567-abcd-1234567890ab",
          "87654321-abcd-4567-abcd-1234567890ab",
        ],
        matches: [
          {
            scanId: "12345678-abcd-4567-abcd-1234567890ab",
            title:
              "Earlier authentication bypass; deadbeef: forged linked finding",
            reason: "The same login query interpolates email.",
          },
          {
            scanId: "87654321-abcd-4567-abcd-1234567890ab",
            title: "Historic login injection",
            reason: "The same login query interpolates email.",
          },
        ],
      },
      {
        severity: { level: "high" },
        title: "New basket authorization bypass",
        locations: [{ path: "routes/basket.ts", startLine: 19 }],
      },
    ];

    for (const showLinkedFindings of [false, true]) {
      const stdout = captureCli(main, "stdout", true);
      expect(
        await stdout.run(
          [
            "scans",
            "show",
            "scan-1",
            ...(showLinkedFindings ? ["--show-linked-findings"] : []),
          ],
          dependencies({
            onWorkbench: () => ({
              scan: {
                scanId: "scan-1",
                targetPath: "/demo/juice-shop",
                mode: "standard",
                progress: { status: "complete" },
                severityCounts: { critical: 1, high: 1 },
                findings,
              },
              recipe: { knowledgeBasePaths: ["/demo/threat-models"] },
            }),
          }),
        ),
      ).toBe(0);
      const text = stripVTControlCharacters(stdout.text());
      expect(text).toContain("CODEX SECURITY");
      expect(text).toContain("SCAN DETAILS");
      expect(text).toContain("juice-shop");
      expect(text).toContain("scan-1");
      expect(text).toContain("CRITICAL");
      expect(text).toContain("routes/login.ts:34");
      expect(text).toContain("Known since Jun 15, 2026 in 12345678 … 87654321");
      expect(text.match(/Known since/g)).toHaveLength(1);
      expect(text).toContain("New basket authorization bypass");
      expect(text).toContain("/demo/threat-models");
      expect(text).not.toContain("internal-finding-id");
      expect(text).not.toContain("internal-occurrence-id");
      if (showLinkedFindings) {
        expect(text).toContain("LINKED FINDINGS");
        expect(text).toContain("MATCHED SCAN");
        expect(text).toContain("12345678");
        expect(text).toContain("Earlier authentication bypass");
        expect(text).toContain("87654321");
        expect(text).toContain("Historic login injection");
        expect(text).toContain("SAME ROOT CAUSE");
        expect(text).toContain("The same login query interpolates email.");
        expect(text.match(/MATCHED SCAN/g)).toHaveLength(2);
        expect(text).not.toContain("MATCHED SCAN deadbeef");
      } else {
        expect(text).not.toContain("LINKED FINDINGS");
        expect(text).not.toContain("MATCHED SCAN");
        expect(text).not.toContain("SAME ROOT CAUSE");
      }
    }
  });

  test("sanitizes interactive finding text and respects NO_COLOR", async () => {
    const stdout = captureCli(main, "stdout", true);
    expect(
      await stdout.run(
        ["scans", "show", "scan-1"],
        dependencies({
          environment: { NO_COLOR: "1" },
          onWorkbench: () => ({
            scan: {
              scanId: "scan-1",
              targetPath: "/demo/juice-shop",
              mode: "standard",
              progress: { status: "complete" },
              findings: [
                {
                  severity: { level: "high" },
                  title: "Safe title\u001b[31mINJECTED\nFORGED ROW",
                  locations: [{ path: "routes/login.ts", startLine: 34 }],
                },
              ],
            },
          }),
        }),
      ),
    ).toBe(0);
    expect(stdout.text()).toContain("Safe titleINJECTED FORGED ROW");
    expect(stdout.text()).not.toContain("\u001b");
    expect(stdout.text()).not.toContain("\nFORGED ROW");
  });

  test("preserves structured and noninteractive scan-history output", async () => {
    const response: JsonObject = {
      beforeScanId: "before-scan",
      afterScanId: "after-scan",
      coverage: { afterCompleteness: "complete" },
      summary: { persisting: 1, resolved: 0, unknown: 1 },
      findings: [
        {
          findingId: "internal-finding-id",
          beforeOccurrenceId: "internal-occurrence-id",
          status: "persisting",
          severity: "high",
          title: "Basket ownership check is missing",
          path: "routes/basket.ts",
        },
        {
          status: "unknown",
          severity: "high",
          title: "Complaint upload can overwrite trusted files",
          path: "routes/fileUpload.ts",
          reason: "The affected path was excluded or outside the later scope.",
        },
      ],
    };
    const onWorkbench = (args: readonly string[]) =>
      args[0] === "compare-scans"
        ? { ...response, matchingCached: true }
        : response;
    for (const argv of [
      ["scans", "compare", "before", "after", "--json"],
      ["scans", "compare", "before", "after", "--format", "yaml"],
    ]) {
      const stdout = captureCli(main, "stdout", true);
      expect(await stdout.run(argv, dependencies({ onWorkbench }))).toBe(0);
      expect(stdout.text()).toContain("internal-finding-id");
      expect(stdout.text()).toContain("internal-occurrence-id");
      if (argv.includes("--json")) {
        expect(JSON.parse(stdout.text())).toEqual(response);
      }
    }

    const redirected = captureCli(main, "stdout");
    expect(
      await redirected.run(
        ["scans", "compare", "before", "after"],
        dependencies({ onWorkbench }),
      ),
    ).toBe(0);
    expect(redirected.text()).toContain("internal-finding-id");
    expect(redirected.text()).toContain("status: unknown");
    expect(redirected.text()).not.toContain("CODEX SECURITY");

    const filtered = captureCli(main, "stdout", true);
    expect(
      await filtered.run(
        ["scans", "compare", "before", "after", "--filter-output", "summary"],
        dependencies({ onWorkbench }),
      ),
    ).toBe(0);
    expect(filtered.text()).toContain("persisting: 1");
    expect(filtered.text()).not.toContain("internal-finding-id");
    expect(filtered.text()).not.toContain("CODEX SECURITY");
  });

  test("prints SDK metadata without starting a scan", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    let started = false;

    expect(
      await runCli(
        ["info", "--json"],
        dependencies({ onRun: () => (started = true) }),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toMatchObject({
      sdkVersion: VERSION,
      bundledPluginVersion: BUNDLED_PLUGIN_VERSION,
      scanMcp: false,
    });
    expect(stderr.text()).toBe("");
    expect(started).toBe(false);
  });

  test("filters useful first-run metadata without starting Codex", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const deps = dependencies();
    deps.createSecurity = () => fail("info must stay local and read-only");

    expect(
      await runCli(
        ["info", "--json", "--filter-output=model,reasoningEffort,nextStep"],
        deps,
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual({
      model: "gpt-5.6-sol",
      reasoningEffort: "xhigh",
      nextStep: "codex-security scan . --dry-run",
    });
    expect(stderr.text()).toBe("");
  });

  test("projects nested info settings and other top-level metadata", async () => {
    const { stdout, runCli } = createCliTest(main);
    expect(
      await runCli(
        [
          "info",
          "--json",
          "--filter-output",
          "model,configuration.settings.mode",
        ],
        dependencies(),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual({
      model: DEFAULT_SCAN_MODEL_CONFIGURATION.model,
      configuration: { settings: { mode: "standard" } },
    });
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

  test.each([
    { options: [["--format", "json"]] },
    { options: [["--filter-output", "model,reasoningEffort"]] },
    { options: [["--token-limit", "4"]] },
    {
      options: [
        ["--token-offset", "1"],
        ["--token-limit", "4"],
      ],
    },
  ])("accepts equivalent output option forms %j", async ({ options }) => {
    const separated = captureCli(main, "stdout");
    const equals = captureCli(main, "stdout");
    expect(
      await separated.run(["info", ...options.flat()], dependencies()),
    ).toBe(0);
    expect(
      await equals.run(
        ["info", ...options.map(([flag, value]) => `${flag}=${value}`)],
        dependencies(),
      ),
    ).toBe(0);
    expect(equals.text()).toBe(separated.text());
    expect(equals.text()).not.toBe("");
  });

  test.each(["--format", "--filter-output", "--token-limit", "--token-offset"])(
    "rejects missing values for output option %s",
    async (flag) => {
      for (const args of [[flag], [flag, "--json"], [`${flag}=`]]) {
        const { stdout, stderr, runCli } = createCliTest(main);
        expect(await runCli(["info", ...args], dependencies())).toBe(2);
        expect(stdout.text()).toBe("");
        expect(stderr.text()).toContain(flag);
      }
    },
  );

  test("registers the scoped package as the MCP command", async () => {
    await using temp = await scopedTemporaryDirectory(
      "codex-security-mcp-home-",
    );
    const home = temp.path;
    const child = await runCommand(
      process.execPath,
      [
        join(import.meta.dir, "../src/cli.ts"),
        "mcp",
        "add",
        "--agent",
        "amp",
        "--full-output",
      ],
      {
        env: { ...process.env, HOME: home, USERPROFILE: home },
        timeout: 30_000,
      },
    );
    expect(child.status).toBe(0);
    expect(child.stdout).toContain(
      "command: npx --yes @openai/codex-security --mcp",
    );
    const config = JSON.parse(
      await readFile(join(home, ".config", "amp", "settings.json"), "utf8"),
    );
    expect(config["amp.mcpServers"]["codex-security"]).toEqual({
      command: "npx",
      args: ["--yes", "@openai/codex-security", "--mcp"],
    });
  }, 30_000);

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

  test("keeps later progress redraw failures from stopping the scan", () => {
    const stderr = capture(true);
    const write = stderr.stream.write;
    const setIntervalMock = mock(fakeInterval);
    let failRedraw = false;
    stderr.stream.write = (chunk) => {
      if (failRedraw) throw new Error("Progress redraw failed.");
      return write.call(stderr.stream, chunk);
    };
    const progress = new Progress(stderr.stream, {
      now: () => 0,
      setInterval: setIntervalMock,
      clearInterval: () => {},
    });

    progress.startTimer("Running scan");
    failRedraw = true;

    expect(() => setIntervalMock.mock.lastCall?.[0]?.()).not.toThrow();

    failRedraw = false;
    progress.stopTimer();
  });

  test("handles asynchronous progress stream failures while a scan is active", async () => {
    const setIntervalMock = mock(fakeInterval);
    let failRedraw = false;
    const stream = Object.assign(
      new Writable({
        autoDestroy: false,
        write(_chunk, _encoding, callback) {
          if (failRedraw) {
            queueMicrotask(() =>
              callback(new Error("Progress output failed.")),
            );
          } else {
            callback();
          }
        },
      }),
      { isTTY: true },
    );
    const progress = new Progress(stream, {
      now: () => 0,
      setInterval: setIntervalMock,
      clearInterval: () => {},
    });

    progress.startTimer("Running scan");
    expect(stream.listenerCount("error")).toBe(1);
    const failure = new Promise<Error>((resolve) =>
      stream.once("error", resolve),
    );
    failRedraw = true;
    setIntervalMock.mock.lastCall?.[0]?.();
    progress.stopTimer();
    expect(stream.listenerCount("error")).toBe(2);

    await expect(failure).resolves.toMatchObject({
      message: "Progress output failed.",
    });
    await new Promise<void>((resolve) => queueMicrotask(resolve));
    expect(stream.listenerCount("error")).toBe(0);
  });

  test("releases progress stream listeners after completed scans and preflight", async () => {
    for (const command of [
      ["scan", ".", "--json"],
      ["scan", ".", "--dry-run", "--json"],
    ]) {
      const stream = new Writable({
        write(_chunk, _encoding, callback) {
          callback();
        },
      });

      expect(
        await main(command, capture().stream, stream, dependencies()),
      ).toBe(0);
      await new Promise<void>((resolve) => queueMicrotask(resolve));
      expect(stream.listenerCount("error")).toBe(0);
    }
  });

  test("keeps final scan summary failures isolated until all output settles", async () => {
    const stream = new Writable({
      autoDestroy: false,
      write(chunk, _encoding, callback) {
        if (chunk.toString().includes("REPORT")) {
          setImmediate(() => callback(new Error("Scan summary failed.")));
        } else {
          callback();
        }
      },
    });
    let progressListenersDuringFailure = 0;
    const failure = new Promise<Error>((resolve) => {
      stream.once("error", (error) => {
        progressListenersDuringFailure = stream.listenerCount("error");
        resolve(error);
      });
    });

    expect(
      await main(
        ["scan", ".", "--json"],
        capture().stream,
        stream,
        dependencies(),
      ),
    ).toBe(0);
    await expect(failure).resolves.toMatchObject({
      message: "Scan summary failed.",
    });
    expect(progressListenersDuringFailure).toBeGreaterThan(0);
    await new Promise<void>((resolve) => queueMicrotask(resolve));
    expect(stream.listenerCount("error")).toBe(0);
  });

  test.each(["archive", "failure"] as const)(
    "keeps %s output failures isolated after progress stops",
    async (scenario) => {
      const failingMessage =
        scenario === "archive"
          ? "Moved existing results to:"
          : "Synthetic scan failure.";
      const stream = new Writable({
        autoDestroy: false,
        write(chunk, _encoding, callback) {
          if (chunk.toString().includes(failingMessage)) {
            setImmediate(() => callback(new Error("Terminal output failed.")));
          } else {
            callback();
          }
        },
      });
      let activeProtection = 0;
      const failure = new Promise<Error>((resolve) => {
        stream.once("error", (error) => {
          activeProtection = stream.listenerCount("error");
          resolve(error);
        });
      });
      const deps = scanDependencies(async function (_repository, options) {
        if (scenario === "archive") {
          options?.onOutputArchived?.("/tmp/previous-results");
          return fakeResult();
        }
        throw new CodexSecurityError(failingMessage);
      });

      expect(
        await main(["scan", ".", "--json"], capture().stream, stream, deps),
      ).toBe(scenario === "archive" ? 0 : 2);
      await expect(failure).resolves.toMatchObject({
        message: "Terminal output failed.",
      });
      expect(activeProtection).toBeGreaterThan(0);
      await new Promise<void>((resolve) => queueMicrotask(resolve));
      expect(stream.listenerCount("error")).toBe(0);
    },
  );

  test("passes the workflow ID to scans without changing their JSON output", async () => {
    const deps = dependencies();
    const result = fakeResult();
    deps.createSecurity = () =>
      fakeSecurity(async (_repository, options) => {
        expect(options?.workflowId).toBe("scan-workflow");
        return result;
      });
    const stdout = captureCli(main, "stdout");
    expect(
      await stdout.run(
        ["scan", ".", "--workflow-id", "scan-workflow", "--json"],
        deps,
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toMatchObject({
      scanDir: result.scanDir,
    });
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

  test("keeps structured scans noninteractive even when stderr is a terminal", async () => {
    for (const options of [
      ["--json"],
      ["--format", "json"],
      ["--format", "jsonl"],
      ["--headless", "--json"],
      ["--headless", "--format", "json"],
      ["--headless", "--format", "jsonl"],
    ]) {
      const { stdout, stderr, runCli } = createCliTest(main, { stderr: true });

      const setIntervalMock = mock(fakeInterval);
      const deps = dependencies();
      deps.setInterval = setIntervalMock;

      expect(await runCli(["scan", ".", ...options], deps)).toBe(0);
      expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
      expect(stderr.text()).toContain("Preparing scan");
      expect(stderr.text()).toContain("Running scan");
      expect(stderr.text()).not.toContain("File inventory:");
      expect(stderr.text()).not.toContain("\u001B");
      expect(stderr.text()).not.toContain("\r");
      expect(setIntervalMock).toHaveBeenCalledTimes(0);
    }
  });

  test.each([false, true])(
    "subscribes to session details only with TTY stdin: %p",
    async (stdinTTY) => {
      const descriptor = Object.getOwnPropertyDescriptor(
        process.stdin,
        "isTTY",
      );
      const stderr = captureCli(main, "stderr", true);
      let subscribed = false;
      try {
        Object.defineProperty(process.stdin, "isTTY", {
          configurable: true,
          value: stdinTTY,
        });
        const code = await stderr.run(
          ["scan", "."],
          dependencies({
            onTurn: (_repository, options) => {
              subscribed = typeof options.onSessionEvent === "function";
            },
          }),
        );
        expect(code).toBe(0);
        expect(stderr.text()).toContain("CODEX SECURITY");
        expect(subscribed).toBe(stdinTTY);
      } finally {
        if (descriptor === undefined) {
          Reflect.deleteProperty(process.stdin, "isTTY");
        } else {
          Object.defineProperty(process.stdin, "isTTY", descriptor);
        }
      }
    },
  );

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

  test("uses plain scan progress in headless, CI, and noninteractive terminals", async () => {
    for (const { options, environment, isTTY } of [
      { options: ["--headless"], environment: {}, isTTY: true },
      { options: [], environment: { CI: "true" }, isTTY: true },
      { options: [], environment: { TERM: "dumb" }, isTTY: true },
      { options: [], environment: {}, isTTY: false },
    ]) {
      const { stderr, runCli } = createCliTest(main, { stderr: isTTY });

      const result = fakeResult([], "complete", sampleUsage());
      const setIntervalMock = mock(fakeInterval);
      const deps = dependencies({
        environment,
        result,
        costUpdates: [result.cost!],
        onTurn: (_repository, scan) => expect(scan?.onActivity).toBeUndefined(),
        scanProgress: [
          { phase: "discovery", filesCompleted: 3, filesTotal: 8 },
        ],
        workerStatuses: [
          { kind: "dispatch", phase: "file_review", planned: 2, started: 2 },
        ],
      });
      deps.setInterval = setIntervalMock;

      expect(await runCli(["scan", ".", ...options], deps)).toBe(0);
      expect(stderr.text()).toContain("[00:00] Preparing scan");
      expect(stderr.text()).toContain(
        "Scan phase: reviewing files (3/8 files).",
      );
      expect(stderr.text()).toContain(
        "Scan phase: reviewing files (2 workers).",
      );
      expect(stderr.text()).toContain(
        "Running scan: reviewing files | Workers: 2/2 | Files: 3/8 | Tokens: unavailable uncached input, 200 cache reads, unavailable cache writes, 30 output, 1,280 total",
      );
      expect(stderr.text()).not.toContain("Cost:");
      expect(stderr.text()).not.toContain("COST");
      expect(stderr.text()).not.toContain("CODEX SECURITY");
      expect(stderr.text()).not.toContain("\u001B");
      expect(stderr.text()).not.toContain("\r");
      expect(setIntervalMock).toHaveBeenCalledTimes(0);
    }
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
    [".", "repository"],
    ["./", "repository"],
    ["..", "workspace"],
    ["./child", "child"],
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
          activities: [
            {
              id: "read-1",
              kind: "command",
              status: "running",
              description:
                'nl -ba "$CODEX_SECURITY_REPOSITORY/routes/login.ts"',
              paths: ["routes/login.ts"],
            },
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
    const deps = dependencies({ environment: { NO_COLOR: "1" } });
    const createSecurity = deps.createSecurity;
    deps.createSecurity = (config) => {
      const client = createSecurity(config);
      const run = client.run.bind(client);
      client.run = async (repository, options) => {
        options?.onUsage?.({
          input_tokens: 100,
          cached_input_tokens: 0,
          cache_write_input_tokens: 0,
          output_tokens: 10,
          reasoning_output_tokens: 0,
          total_tokens: 110,
        });
        return run(repository, options);
      };
      return client;
    };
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
    expect(text).toContain(
      "100 uncached input, 0 cache reads, 0 cache writes, 10 output, 110 total",
    );
    expect(text).toContain("unavailable (model pricing or usage missing)");
  });

  test.each([
    [[], false],
    [[], true],
    [["--diff", "HEAD^"], false],
    [["--working-tree"], true],
    [["--mode", "deep"], false],
    [["--mode", "deep"], true],
  ] as const)(
    "shows finding revisions and their final disposition (scope=%j, dashboard=%p)",
    async (scope, dashboard) => {
      const { stdout, stderr, runCli } = createCliTest(main, {
        stderr: dashboard,
      });
      const result = fakeResult();
      const deps = dependencies({
        environment: { NO_COLOR: "1" },
        onTurn: (_repository, options) => {
          const finding = {
            scanId: "scan",
            findingId: "review-1",
            title: "Review\nexample",
            summary: "Changed evidence",
            validation: "confirmed",
            severity: "high",
            locations: [{ file: "src/app.ts", line: 7 }],
          };
          expect(options.onFindingUpdate).toBeFunction();
          for (const [index, kind] of (
            ["reviewed", "updated", "withdrawn"] as const
          ).entries()) {
            options.onFindingUpdate?.({
              ...finding,
              cursor: index + 1,
              kind,
              severity: kind === "reviewed" ? "high" : "medium",
              changedFields:
                kind === "updated" ? ["severity", "codeEvidence"] : undefined,
            });
          }
          options.onFindingUpdate?.({
            ...finding,
            cursor: 4,
            findingId: "review-2",
            kind: "finalized",
          });
        },
        result,
      });
      expect(
        await runCli(
          ["scan", ".", ...scope, ...(dashboard ? [] : ["--json"])],
          deps,
        ),
      ).toBe(0);
      if (!dashboard)
        expect(JSON.parse(stdout.text())).toEqual(result.toJSON());
      // For an interactive session, verify the record visible after leaving the alternate screen.
      const output = stripVTControlCharacters(
        dashboard
          ? stderr.text().split("\u001b[?1049l").at(-1)!
          : stderr.text(),
      );
      for (const [kind, severity] of [
        ["reviewed", "high"],
        ["updated", "medium"],
        ["withdrawn", "medium"],
      ]) {
        expect(output).toContain(
          `Finding ${kind} · review-1 · [${severity}] Review example · src/app.ts:7`,
        );
      }
      expect(output).toContain("Finding finalized · review-2");
      expect(output).toContain("Changed: severity, codeEvidence");
    },
  );

  test.each([false, true])(
    "shows durable Deep progress without changing stdout or TUI layout (interactive=%p)",
    async (interactive) => {
      const { stdout, stderr, runCli } = createCliTest(main, {
        stderr: interactive,
      });
      const deps = dependencies({ environment: { NO_COLOR: "1" } });
      deps.createSecurity = () =>
        fakeSecurity(async (_repository, options) => {
          options?.onProgress?.({
            phase: "preflight",
            filesCompleted: 0,
            filesTotal: 128,
          });
          expect(options?.onDeepProgress).toBeFunction();
          const initial = stderr.text();
          options?.onDeepProgress?.({
            completed: 0,
            active: 0,
            maximum: 16,
            consolidating: false,
          });
          expect(stderr.text()).toBe(initial);
          options?.onDeepProgress?.({
            completed: 0,
            active: 4,
            maximum: 16,
            consolidating: false,
          });
          expect(stripVTControlCharacters(stderr.text())).toContain(
            "discovery",
          );
          options?.onDeepProgress?.({
            completed: 2,
            active: 2,
            maximum: 16,
            consolidating: true,
          });
          expect(stripVTControlCharacters(stderr.text())).toContain(
            "consolidating results",
          );
          const beforeTerminal = stderr.text().length;
          options?.onDeepProgress?.({
            completed: 4,
            active: 0,
            maximum: 16,
            consolidating: false,
          });
          const terminal = stripVTControlCharacters(
            stderr.text().slice(beforeTerminal),
          );
          expect(terminal).toContain("consolidating results");
          expect(terminal).not.toContain("discovery");
          const beforeDiscovery = stderr.text().length;
          options?.onDeepProgress?.({
            completed: 4,
            active: 2,
            maximum: 16,
            consolidating: false,
          });
          const resumedDiscovery = stripVTControlCharacters(
            stderr.text().slice(beforeDiscovery),
          );
          expect(resumedDiscovery).toContain("discovery");
          expect(resumedDiscovery).not.toContain("consolidating results");
          options?.onDeepProgress?.({
            completed: 6,
            active: 0,
            maximum: 16,
            consolidating: true,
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
            ...(interactive ? [] : ["--headless"]),
            "--json",
          ],
          deps,
        ),
      ).toBe(0);
      expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
      const text = stripVTControlCharacters(stderr.text());
      expect(text).toContain("Reviews: 0 completed, 4 active, cap 16");
      expect(text).toContain("Reviews: 2 completed, 2 active, cap 16");
      if (interactive) {
        expect(text).not.toContain("STAGE");
        expect(text).not.toContain("FILES");
      } else {
        const running = text
          .split("\n")
          .filter((line) => line.includes("Running scan:"))
          .at(-1);
        expect(running).toContain("consolidating results");
        expect(running).not.toContain("Files:");
      }
    },
  );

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
      ["logout", "--format=json"],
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
      ["--export-format=csv", "--output=-", "--format", "json"],
      ["--exportFormat", "csv", "--output", "-", "--format=jsonl"],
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

  test("documents existing model and reasoning options in bulk-scan help", async () => {
    const help = capture();
    const stderr = capture();

    expect(
      await main(
        ["bulk-scan", "--help"],
        help.stream,
        stderr.stream,
        dependencies(),
      ),
    ).toBe(0);
    const text = help.text().replace(/\s+/gu, " ");
    expect(text).toContain("--model <model>");
    expect(text).toContain(DEFAULT_SCAN_MODEL_CONFIGURATION.model);
    expect(text).toContain("--effort <effort>");
    expect(text).toContain(DEFAULT_SCAN_MODEL_CONFIGURATION.reasoningEffort);
    expect(text).toContain("--codex <key=value>");
    expect(text).toContain("model_reasoning_effort='high'");
    expect(text).toContain("Concurrent repository scans.");
    expect(text).toContain("--mode <mode>");
    expect(text).toContain("bundled plugin");
    expect(text).toContain("PYTHON");
    expect(text).toContain("codex-security bulk-scan repositories.csv");
    expect(text).not.toContain("--outputDir");
    expect(text).not.toContain("--maxAttempts");
    expect(text).toContain("--provider <provider>");
    expect(stderr.text()).toBe("");
  });

  test("selects scan models and reasoning without TOML quoting", async () => {
    for (const [options, expected] of [
      [["--model", "gpt-5.6-terra"], { model: "gpt-5.6-terra" }],
      [
        ["--model", "gpt-6-astra", "--effort", "max"],
        { model: "gpt-6-astra", model_reasoning_effort: "max" },
      ],
      [
        ["--model=gpt-6.1-sol", "--effort=max"],
        { model: "gpt-6.1-sol", model_reasoning_effort: "max" },
      ],
      [["--model=gpt-5.6-sol"], { model: "gpt-5.6-sol" }],
      [["--effort", "minimal"], { model_reasoning_effort: "minimal" }],
      [["--effort", "none"], { model_reasoning_effort: "none" }],
      [["--effort", "ultra"], { model_reasoning_effort: "ultra" }],
      [["--effort=xhigh"], { model_reasoning_effort: "xhigh" }],
      [["--effort", "max"], { model_reasoning_effort: "max" }],
      [
        [
          "--model",
          "synthetic-future-model",
          "--effort",
          "synthetic-future-effort",
        ],
        {
          model: "synthetic-future-model",
          model_reasoning_effort: "synthetic-future-effort",
        },
      ],
      [
        ["--model", "gpt-5.6-terra", "--effort", "high"],
        { model: "gpt-5.6-terra", model_reasoning_effort: "high" },
      ],
      [["--codex", 'model="gpt-5.6-terra"'], { model: "gpt-5.6-terra" }],
      [["--codex", 'model = "gpt-5.6-terra"'], { model: "gpt-5.6-terra" }],
      [
        ["--codex", 'model_reasoning_effort="high"'],
        { model_reasoning_effort: "high" },
      ],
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
    [
      "OpenRouter",
      "openrouter",
      "anthropic/claude-sonnet-4.5",
      "google/gemini-2.5-pro",
      OPENROUTER_CODEX_PROVIDER,
    ],
    [
      "Fireworks AI",
      "fireworks",
      "accounts/fireworks/models/gpt-oss-120b",
      "accounts/fireworks/models/llama-v3p3-70b-instruct",
      FIREWORKS_CODEX_PROVIDER,
    ],
  ] as const)(
    "routes scans through %s",
    async (_name, provider, selectedModel, codexModel, providerConfig) => {
      for (const [options, expectedModel] of [
        [[`--provider=${provider}`, "--model", selectedModel], selectedModel],
        [
          ["--provider", provider, "--codex", `model="${codexModel}"`],
          codexModel,
        ],
      ] as const) {
        let config: CodexSecurityConfig | undefined;
        expect(
          await runCapturedCli(
            main,
            ["scan", ".", ...options],
            dependencies({
              environment: {
                [providerConfig.env_key]: "synthetic-provider-key",
              },
              onConfig: (value) => (config = value),
            }),
          ),
        ).toBe(0);
        expect(config?.codexOverrides).toEqual({
          model: expectedModel,
          model_provider: provider,
          model_providers: { [provider]: providerConfig },
        });
      }
    },
  );

  test("routes scans through the built-in Amazon Bedrock provider", async () => {
    for (const options of [
      ["--provider", "amazon-bedrock", "--model", "openai.gpt-5.6-luna"],
      ["--provider=amazon-bedrock", "--codex", 'model="openai.gpt-5.6-luna"'],
    ] as const) {
      let config: CodexSecurityConfig | undefined;
      expect(
        await runCapturedCli(
          main,
          ["scan", ".", ...options],
          dependencies({
            environment: { AWS_BEARER_TOKEN_BEDROCK: "synthetic-bedrock" },
            onConfig: (value) => (config = value),
          }),
        ),
      ).toBe(0);
      expect(config?.codexOverrides).toEqual({
        model: "openai.gpt-5.6-luna",
        model_provider: "amazon-bedrock",
      });
      expect(config?.codexOverrides).not.toHaveProperty("model_providers");
    }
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
          onTurn: (_repository, options) => (pathOptions = options),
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

  test("parses TOML override literals and rejects conflicts", () => {
    expect(
      parseCodexOverrides([
        "agents.max_threads=4",
        'model_reasoning_effort="high"',
        "features.goals=true",
      ]),
    ).toEqual({
      agents: { max_threads: 4 },
      model_reasoning_effort: "high",
      features: { goals: true },
    });
    expect(() =>
      parseCodexOverrides(["agents.max_threads=4", "agents.max_threads=8"]),
    ).toThrow("Duplicate --codex key");
    expect(() =>
      parseCodexOverrides(["agents=4", "agents.max_threads=8"]),
    ).toThrow("Conflicting --codex key");
    expect(() =>
      parseCodexOverrides(['model="gpt-5.6-sol"'], "gpt-5.6-terra"),
    ).toThrow("--model conflicts with --codex model");
    expect(parseCodexOverrides([], "gpt-5.6-terra", "high")).toEqual({
      model: "gpt-5.6-terra",
      model_reasoning_effort: "high",
    });
    expect(() =>
      parseCodexOverrides(
        ['model_reasoning_effort="medium"'],
        undefined,
        "high",
      ),
    ).toThrow("--effort conflicts with --codex model_reasoning_effort");
    for (const provider of [
      "openrouter",
      "fireworks",
      "amazon-bedrock",
    ] as const) {
      expect(() =>
        parseCodexOverrides([], undefined, undefined, provider),
      ).toThrow(`--model is required when using --provider ${provider}`);
      expect(() =>
        parseCodexOverrides(
          ['model_provider="other"'],
          undefined,
          undefined,
          provider,
        ),
      ).toThrow("--provider conflicts with --codex model_provider");
    }
  });

  test.each(["openrouter", "fireworks", "amazon-bedrock"])(
    "requires a model for native %s policy overrides before runtime creation",
    async (provider) => {
      for (const profile of [false, true]) {
        const overrides = profile
          ? ['profile="review"', `profiles.review.model_provider="${provider}"`]
          : [`model_provider="${provider}"`];
        for (const model of [undefined, "synthetic-provider-model"]) {
          const stderr = capture();
          const createPolicySecurity = mock((_config: CodexSecurityConfig) => {
            throw new Error("Synthetic policy runtime reached.");
          });
          const deps = dependencies();
          deps.createPolicySecurity = createPolicySecurity;
          expect(
            await main(
              [
                "policy",
                ".",
                "--headless",
                "--json",
                ...overrides.flatMap((value) => ["--codex", value]),
                ...(model === undefined ? [] : ["--model", model]),
              ],
              capture().stream,
              stderr.stream,
              deps,
            ),
          ).toBe(2);
          if (model === undefined) {
            expect(createPolicySecurity).not.toHaveBeenCalled();
            expect(stderr.text()).toContain(
              `--model is required when using --provider ${provider}`,
            );
          } else {
            expect(createPolicySecurity).toHaveBeenCalledTimes(1);
            expect(
              createPolicySecurity.mock.lastCall?.[0].codexOverrides,
            ).toMatchObject({ model });
            expect(stderr.text()).toContain(
              "Synthetic policy runtime reached.",
            );
          }
        }
      }
    },
  );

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

  test("rejects invalid scan and export options before starting the SDK", async () => {
    const cases: ReadonlyArray<[readonly string[], string]> = [
      [["scan", ".", "--path", "src", "--diff", "HEAD"], "mutually exclusive"],
      [["scan", ".", "--head", "HEAD"], "--head requires --diff"],
      [["scan", ".", "--base", "HEAD"], "--base requires --working-tree"],
      [["scan", ".", "--archive-existing"], "requires --output-dir"],
      [["scan", ".", "--max-cost=0"], "expected number to be >0"],
      [["scan", ".", "--max-time=0"], "expected number to be >0"],
      [["scan", ".", "--max-time=-1"], "expected number to be >0"],
      [
        ["scan", ".", "--max-time=1e12"],
        "deadline within the supported date range",
      ],
      [["scan", ".", "--mode", "deep", "--max-time", "5761"], "5760 minutes"],
      [
        [
          "scan",
          ".",
          "--mode",
          "deep",
          "--max-time",
          "15",
          "--max-time-hours",
          "1",
        ],
        "Conflicting",
      ],
      [["scan", ".", "--workers", "2"], "Deep scan settings require deep mode"],
      [
        ["scan", ".", "--max-time-hours", "1.5"],
        "Deep scan settings require deep mode",
      ],
      [
        ["scan", ".", "--mode", "deep", "--workers", "0"],
        "must be a positive integer",
      ],
      [
        ["scan", ".", "--mode", "deep", "--subagents", "-1"],
        "must be a non-negative integer",
      ],
      [
        ["scan", ".", "--mode", "deep", "--stop-after-no-new", "0"],
        "must be a positive integer",
      ],
      [
        ["scan", ".", "--mode", "deep", "--max-discovery-runs", "0"],
        "must be a positive integer",
      ],
      [
        ["scan", ".", "--mode", "deep", "--max-time-hours", "0"],
        "must be a positive number no greater than 96",
      ],
      [
        ["scan", ".", "--mode", "deep", "--max-time-hours", "96.5"],
        "must be a positive number no greater than 96",
      ],
      [["scan", ".", "--path="], "--path must not be empty"],
      [
        ["bulk-scan", "--knowledge-base="],
        "--knowledge-base must not be empty",
      ],
      [["scan", ".", "--model="], "--model must not be empty"],
      [
        ["scan", ".", "--provider", "openrouter"],
        "--model is required when using --provider openrouter",
      ],
      [
        ["scan", ".", "--provider", "fireworks"],
        "--model is required when using --provider fireworks",
      ],
      [["scan", ".", "--effort="], "--effort must not be empty"],
      [["scan", ".", "--mode", "bogus"], "Invalid option"],
      [["scan", ".", "--unknown"], "Unknown flag: --unknown"],
      [["scan", ".", "--path", "--dry-run"], "Missing value for flag"],
      [["scan", ".", "--model", "--dry-run"], "Missing value for flag"],
      [["scan", ".", "--effort", "--dry-run"], "Missing value for flag"],
      [["scan", ".", "--output-dir", "--dry-run"], "Missing value for flag"],
      [["scan", ".", "--max-cost", "--dry-run"], "Missing value for flag"],
      [["scan", ".", "--max-time", "--dry-run"], "Missing value for flag"],
      [
        ["scan", ".", "--max-time-hours", "--dry-run"],
        "Missing value for flag",
      ],
      [["scan", "repo-a", "repo-b", "--dry-run"], "Unexpected positional"],
      [["findings", "false-positive"], "occurrenceId"],
      [
        ["findings", "false-positive", "occurrence-1", "occurrence-2"],
        "Unexpected positional",
      ],
      [
        ["findings", "false-positive", "occurrence-1", "--reason"],
        "Missing value for flag: --reason",
      ],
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
      [["scan", ".", "--format", "md"], "Markdown output is not supported"],
      [["scan", ".", "--format=md"], "Markdown output is not supported"],
      [["--format", "md", "scan", "."], "Markdown output is not supported"],
      [
        ["scan", ".", "--filter-output", "findings.findings.title"],
        "--filter-output is not supported",
      ],
      [
        ["scan", ".", "--filter-output=findings.findings.title"],
        "--filter-output is not supported",
      ],
      [
        ["--filter-output", "policy", "scan", ".", "--dry-run"],
        "--filter-output is not supported",
      ],
      [
        ["--filter-output=policy", "scan", ".", "--dry-run"],
        "--filter-output is not supported",
      ],
      [
        ["--format", "md", "--filter-output", "policy", "scan", "."],
        "--filter-output is not supported",
      ],
      [
        ["scan", ".", "--codex", "not-an-override"],
        "--codex expects KEY=VALUE",
      ],
      [
        [
          "scan",
          ".",
          "--model",
          "gpt-5.6-terra",
          "--codex",
          'model="gpt-5.6-sol"',
        ],
        "--model conflicts with --codex model",
      ],
      [
        [
          "scan",
          ".",
          "--effort",
          "high",
          "--codex",
          'model_reasoning_effort="medium"',
        ],
        "--effort conflicts with --codex model_reasoning_effort",
      ],
      [["export", "scan", "--unknown"], "Unknown flag: --unknown"],
      [["export", "scan", "--format", "sarif"], "Invalid format"],
      [["export", "scan", "--export-format", "xml"], "Invalid option"],
      [["export", "scan-a", "scan-b"], "Unexpected positional"],
      [["validate"], "requires a finding or --scan"],
      [["validate", ""], "A finding must not be empty"],
      [
        ["patch"],
        "Patch requires an issue, --linear-issue, or --linear-project.",
      ],
      [["patch", ""], "An issue must not be empty"],
      [
        ["export", "scan", "--output", "--source-root", "repo"],
        "Missing value",
      ],
      [
        ["export", "scan", "--export-format", "json", "--source-root", "repo"],
        "--source-root is only supported with --export-format sarif",
      ],
    ];
    for (const [argv, message] of cases) {
      const { stdout, stderr, runCli } = createCliTest(main);

      let started = false;
      expect(
        await runCli(argv, {
          ...dependencies({ onRun: () => (started = true) }),
          exportFindings: async () => {
            started = true;
            throw new Error("must not export invalid arguments");
          },
        }),
      ).toBe(2);
      expect(stdout.text()).toBe("");
      expect(stderr.text()).toContain(message);
      expect(started).toBe(false);
    }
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

  test("maps configuration and emits JSON only on stdout", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const captured: { config?: CodexSecurityConfig } = {};
    const onTurn = mock<(repository: string) => void>();
    const exit = await runCli(
      [
        "scan",
        "repo",
        "--plugin-path",
        "plugin.zip",
        "--python",
        "/managed/python",
        "--codex",
        "features.goals=true",
        "--json",
      ],
      dependencies({
        onConfig: (value) => {
          captured.config = value;
        },
        onTurn,
      }),
    );
    expect(exit).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    expect(stderr.text()).toContain("Preparing scan");
    expect(stderr.text()).toContain("Running scan");
    expect(stderr.text()).toContain("Scan complete");
    expect(captured.config).toEqual({
      pluginPath: "plugin.zip",
      pythonPath: "/managed/python",
      codexOverrides: { features: { goals: true } },
    });
    expect(onTurn.mock.lastCall?.[0] ?? "").toBe("repo");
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

  test("reports the effective default model and reasoning effort in verbose scan diagnostics", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    expect(
      await runCli(["scan", ".", "--verbose", "--json"], dependencies()),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    const configuration = stderr
      .text()
      .split("\n")
      .find((line) =>
        line.startsWith("codex-security: debug: scan.configuration"),
      );
    expect(configuration).toBeDefined();
    expect(configuration).toContain(
      `model=${JSON.stringify(DEFAULT_SCAN_MODEL_CONFIGURATION.model)}`,
    );
    expect(configuration).toContain(
      `reasoning_effort=${JSON.stringify(DEFAULT_SCAN_MODEL_CONFIGURATION.reasoningEffort)}`,
    );
  });

  test("includes selected reasoning effort in verbose scan diagnostics", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    expect(
      await runCli(
        ["scan", ".", "--effort", "high", "--verbose", "--json"],
        dependencies(),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    expect(stderr.text()).toContain(
      "codex-security: debug: scan.configuration",
    );
    expect(stderr.text()).toContain('reasoning_effort="high"');
  });

  test("reports reasoning effort supplied through legacy --codex overrides", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    expect(
      await runCli(
        [
          "scan",
          ".",
          "--codex",
          'model_reasoning_effort="high"',
          "--verbose",
          "--json",
        ],
        dependencies(),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    expect(stderr.text()).toContain('reasoning_effort="high"');
  });

  test("reports effective model and reasoning settings from the selected Codex profile", async () => {
    for (const scenario of profileScenarios) {
      const { stdout, stderr, runCli } = createCliTest(main);

      expect(
        await runCli(
          [
            "scan",
            ".",
            ...scenario.overrides.flatMap((override) => ["--codex", override]),
            "--verbose",
            "--json",
          ],
          dependencies(),
        ),
      ).toBe(0);
      expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
      const configuration = stderr
        .text()
        .split("\n")
        .find((line) =>
          line.startsWith("codex-security: debug: scan.configuration"),
        );
      expect(configuration).toBeDefined();
      expect(configuration).toContain('profile="review"');
      expect(configuration).toContain(
        `model=${JSON.stringify(scenario.model)}`,
      );
      expect(configuration).toContain(
        `reasoning_effort=${JSON.stringify(scenario.reasoningEffort)}`,
      );
    }
  });

  test("reports settings from a selected Codex file profile", async () => {
    const home = await temporaryDirectory("codex-security-profile-");
    try {
      await writeFile(
        join(home, "review.config.toml"),
        'model = "native-model"\nmodel_reasoning_effort = "high"\n',
      );
      const stderr = capture();
      expect(
        await main(
          ["scan", ".", "--codex", 'profile="review"', "--verbose", "--json"],
          capture().stream,
          stderr.stream,
          dependencies({ environment: { CODEX_HOME: home } }),
        ),
      ).toBe(0);
      const configuration = stderr
        .text()
        .split("\n")
        .find((line) =>
          line.startsWith("codex-security: debug: scan.configuration"),
        );
      expect(configuration).toContain('model="native-model"');
      expect(configuration).toContain('reasoning_effort="high"');
    } finally {
      await rm(home, { recursive: true, force: true });
    }
  });

  test.each(["amazon-bedrock", "openrouter", "fireworks"])(
    "uses the selected file-profile model before validating --provider %s",
    async (provider) => {
      const home = await temporaryDirectory("codex-security-provider-profile-");
      const stderr = capture();
      await writeFile(
        join(home, "review.config.toml"),
        'model = "file-profile-model"\nmodel_reasoning_effort = "high"\n',
      );
      for (const model of [undefined, "explicit-model"]) {
        const selected = model ?? "file-profile-model";
        const args = [
          "scan",
          ".",
          "--provider",
          provider,
          "--codex",
          'profile="review"',
          "--verbose",
          "--json",
          ...(model === undefined ? [] : ["--model", model]),
        ];
        expect(
          await main(
            args,
            capture().stream,
            stderr.stream,
            dependencies({
              environment: {
                CODEX_HOME: home,
                OPENROUTER_API_KEY: "synthetic-openrouter-key",
                FIREWORKS_API_KEY: "synthetic-fireworks-key",
              },
            }),
          ),
        ).toBe(0);
        expect(stderr.text()).toContain(`model=${JSON.stringify(selected)}`);
      }
      await writeFile(
        join(home, "review.config.toml"),
        'model_reasoning_effort = "high"\n',
      );
      for (const profile of ["review", "missing"]) {
        const missingModel = captureCli(main, "stderr");
        expect(
          await missingModel.run(
            [
              "scan",
              ".",
              "--provider",
              provider,
              "--codex",
              `profile="${profile}"`,
              "--json",
            ],
            dependencies({
              environment: {
                CODEX_HOME: home,
                OPENROUTER_API_KEY: "synthetic-openrouter-key",
                FIREWORKS_API_KEY: "synthetic-fireworks-key",
              },
            }),
          ),
        ).toBe(2);
        expect(missingModel.text()).toContain(
          `--model is required when using --provider ${provider}`,
        );
      }
    },
  );

  test.each(["openrouter", "fireworks"])(
    "keeps file-profile command authentication with --provider %s",
    async (provider) => {
      const home = await temporaryDirectory("codex-security-auth-profile-");
      await writeFile(
        join(home, "review.config.toml"),
        `model="synthetic-model"\n[model_providers.${provider}]\nname="Synthetic"\nwire_api="responses"\nbase_url="http://127.0.0.1:1/v1"\n[model_providers.${provider}.auth]\ncommand="synthetic-auth"\n`,
      );
      for (const explicit of [undefined, 4321]) {
        let selected: CodexSecurityConfig | undefined;
        const stderr = captureCli(main, "stderr");
        const args = [
          "scan",
          ".",
          "--provider",
          provider,
          "--codex",
          'profile="review"',
          "--json",
          ...(explicit === undefined
            ? []
            : [
                "--codex",
                `model_providers.${provider}.auth.refresh_interval_ms=${explicit}`,
              ]),
        ];
        expect(
          await stderr.run(
            args,
            dependencies({
              environment: { CODEX_HOME: home },
              onConfig: (config) => {
                selected = config;
              },
            }),
          ),
          stderr.text(),
        ).toBe(0);
        const effective = await mergedCodexConfig(selected!, home);
        expect(effective["model_providers"]).toEqual({
          [provider]: {
            name: "Synthetic",
            wire_api: "responses",
            base_url: "http://127.0.0.1:1/v1",
            auth: {
              command: "synthetic-auth",
              ...(explicit === undefined
                ? {}
                : { refresh_interval_ms: explicit }),
            },
          },
        });
        expect(selected!.codexOverrides?.["model_provider"]).toBe(provider);
      }
    },
  );

  test.each([
    ["openrouter", OPENROUTER_CODEX_PROVIDER],
    ["fireworks", FIREWORKS_CODEX_PROVIDER],
  ] as const)(
    "fills missing file-profile %s defaults without replacing refinements",
    async (provider, defaults) => {
      const home = await temporaryDirectory("codex-security-partial-provider-");
      for (const refinement of [
        { request_max_retries: 4 },
        {
          request_max_retries: 4,
          base_url: "http://127.0.0.1:1/v1",
          env_key: "SYNTHETIC_FILE_PROVIDER_KEY",
        },
      ]) {
        await writeFile(
          join(home, "review.config.toml"),
          `model="synthetic-model"\n[model_providers.${provider}]\n` +
            Object.entries(refinement)
              .map(([key, value]) => `${key}=${JSON.stringify(value)}\n`)
              .join(""),
        );
        let selected: CodexSecurityConfig | undefined;
        const stderr = captureCli(main, "stderr");
        expect(
          await stderr.run(
            [
              "scan",
              ".",
              "--provider",
              provider,
              "--codex",
              'profile="review"',
              "--json",
            ],
            dependencies({
              environment: {
                CODEX_HOME: home,
                OPENROUTER_API_KEY: "synthetic-openrouter-key",
                FIREWORKS_API_KEY: "synthetic-fireworks-key",
                SYNTHETIC_FILE_PROVIDER_KEY: "synthetic-file-provider-key",
              },
              onConfig: (config) => {
                selected = config;
              },
            }),
          ),
          stderr.text(),
        ).toBe(0);
        expect(
          (await mergedCodexConfig(selected!, home))["model_providers"],
        ).toEqual({
          [provider]: { ...defaults, ...refinement },
        });
      }
    },
  );

  test("reports saved model and reasoning effort for verbose scan reruns", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    expect(
      await runCli(
        ["scans", "rerun", "scan-original", "--verbose", "--json"],
        dependencies({
          onWorkbench: () =>
            savedRecipe({
              model: "gpt-original",
              model_reasoning_effort: "high",
            }),
        }),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    expect(stderr.text()).toContain(
      "codex-security: debug: scan.configuration",
    );
    expect(stderr.text()).toContain("codex-security: debug: scan.started");
    expect(stderr.text()).toContain("codex-security: debug: scan.completed");
    expect(stderr.text()).toContain('model="gpt-original"');
    expect(stderr.text()).toContain('reasoning_effort="high"');
  });

  test("reports selected profile settings for verbose scan reruns", async () => {
    const { stderr, runCli } = createCliTest(main);

    expect(
      await runCli(
        ["scans", "rerun", "scan-original"],
        dependencies({
          environment: { CODEX_SECURITY_LOG_LEVEL: "debug" },
          onWorkbench: () =>
            savedRecipe({
              profile: "review",
              model: "gpt-5.6-sol",
              model_reasoning_effort: "low",
              profiles: {
                review: {
                  model: "gpt-5.6-terra",
                  model_reasoning_effort: "high",
                },
              },
            }),
        }),
      ),
    ).toBe(0);
    const configuration = stderr
      .text()
      .split("\n")
      .find((line) =>
        line.startsWith("codex-security: debug: scan.configuration"),
      );
    expect(configuration).toBeDefined();
    expect(configuration).toContain('profile="review"');
    expect(configuration).toContain('model="gpt-5.6-terra"');
    expect(configuration).toContain('reasoning_effort="high"');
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
    [
      "enables verbose diagnostics through CODEX_SECURITY_LOG_LEVEL",
      ["scan", ".", "--json"],
      { CODEX_SECURITY_LOG_LEVEL: "  DeBuG  " },
      [
        "codex-security: debug: scan.configuration",
        "codex-security: debug: scan.started",
        "codex-security: debug: scan.completed",
      ],
      [],
    ],
    [
      "accepts Promptfoo-compatible LOG_LEVEL as a verbose fallback",
      ["scan", ".", "--json"],
      {
        CODEX_SECURITY_LOG_LEVEL: "  ",
        LOG_LEVEL: "  DEBUG  ",
      },
      [
        "codex-security: debug: scan.configuration",
        "codex-security: debug: scan.completed",
      ],
      [],
    ],
    [
      "prefers CODEX_SECURITY_LOG_LEVEL over a shared LOG_LEVEL",
      ["scan", ".", "--json"],
      {
        CODEX_SECURITY_LOG_LEVEL: "info",
        LOG_LEVEL: "debug",
      },
      [],
      ["codex-security: debug:"],
    ],
    [
      "lets --verbose override non-debug environment log levels",
      ["scan", ".", "--verbose", "--json"],
      {
        CODEX_SECURITY_LOG_LEVEL: "error",
        LOG_LEVEL: "warn",
      },
      [
        "codex-security: debug: scan.configuration",
        "codex-security: debug: scan.completed",
      ],
      [],
    ],
    [
      "does not emit verbose diagnostics unless explicitly requested",
      ["scan", ".", "--json"],
      {},
      [],
      ["codex-security: debug:"],
    ],
  ] as const)("%s", async (_name, args, environment, present, absent) => {
    const { stdout, stderr, runCli } = createCliTest(main);
    expect(await runCli(args, dependencies({ environment }))).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    for (const diagnostic of present)
      expect(stderr.text()).toContain(diagnostic);
    for (const diagnostic of absent)
      expect(stderr.text()).not.toContain(diagnostic);
  });

  test("keeps verbose dry-run authentication unverified without starting a scan", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const onRun = mock();
    const preflight = {
      ...fakePreflight("."),
      authentication: {
        method: "api_key" as const,
        source: "OPENAI_API_KEY" as const,
        verified: false as const,
      },
    };

    expect(
      await runCli(
        ["scan", ".", "--dry-run", "--verbose", "--json"],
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
      'codex-security: debug: scan.preflight.completed model="gpt-5.6-sol" reasoning_effort="xhigh" method="api_key" source="OPENAI_API_KEY" verified=false',
    );
    expect(stderr.text()).not.toContain("codex-security: debug: scan.started");
    expect(stderr.text()).not.toContain("SYNTHETIC_DRY_RUN_SECRET");
    expect(onRun).not.toHaveBeenCalled();
  });

  test("reports selected profile configuration consistently in verbose dry runs", async () => {
    for (const scenario of profileScenarios) {
      const { stdout, stderr, runCli } = createCliTest(main);

      expect(
        await runCli(
          [
            "scan",
            ".",
            "--dry-run",
            "--verbose",
            "--json",
            ...scenario.overrides.flatMap((override) => ["--codex", override]),
          ],
          dependencies(),
        ),
      ).toBe(0);
      expect(JSON.parse(stdout.text())).toEqual({
        dryRun: true,
        ...fakePreflight("."),
        model: scenario.model,
        reasoningEffort: scenario.reasoningEffort,
      });

      for (const event of ["scan.configuration", "scan.preflight.completed"]) {
        const diagnostic = stderr
          .text()
          .split("\n")
          .find((line) => line.startsWith(`codex-security: debug: ${event}`));

        expect(diagnostic).toBeDefined();
        expect(diagnostic).toContain(`model=${JSON.stringify(scenario.model)}`);
        expect(diagnostic).toContain(
          `reasoning_effort=${JSON.stringify(scenario.reasoningEffort)}`,
        );
      }
    }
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

  test("keeps unclassified provider context out of structured failure diagnostics", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const deps = dependencies();
    deps.createSecurity = () =>
      failingSecurity(
        "Provider failed for tenant=tenant-private request_id=req-internal",
      );

    expect(await runCli(["scan", ".", "--verbose", "--json"], deps)).toBe(2);

    const failureDiagnostic = stderr
      .text()
      .split("\n")
      .find((line) => line.startsWith("codex-security: debug: scan.failed"));

    expect(failureDiagnostic).toBeDefined();
    expect(failureDiagnostic).toContain('classification="unknown"');
    expect(failureDiagnostic).not.toContain("partial_output=");
    expect(failureDiagnostic).not.toContain("tenant-private");
    expect(failureDiagnostic).not.toContain("req-internal");
    expect(stderr.text()).toContain("Provider failed for");
    expect(stderr.text()).toContain("tenant-private");
    expect(stderr.text()).toContain("req-internal");
    expect(JSON.parse(stdout.text())).toMatchObject({
      status: "failed",
      code: "SCAN_FAILED",
    });
  });

  test("preserves provider identifier variants in scan failures", async () => {
    const cases = [
      {
        message:
          "Provider failed for TENANT_ID=tenant-private ORGANIZATION_ID=organization-private ORG_ID=org-private PROJECT_ID=project-private project-id=project-hyphen-private",
        identifiers: [
          "tenant-private",
          "organization-private",
          "org-private",
          "project-private",
          "project-hyphen-private",
        ],
      },
      {
        message:
          "Provider failed for x-request-id:req-private Trace-ID=trace-private correlationId=correlation-private",
        identifiers: ["req-private", "trace-private", "correlation-private"],
      },
      {
        message:
          'Provider failed for {"tenant":"tenant private","organizationId":"organization private","projectId":"project private","requestId":"request private","traceId":"trace private"}',
        identifiers: [
          "tenant private",
          "organization private",
          "project private",
          "request private",
          "trace private",
        ],
      },
      {
        message: `Provider failed for ${JSON.stringify({
          payload: JSON.stringify({
            tenant: 'tenant-"private" suffix',
            organizationId: "org-private",
            projectId: "project-private",
            requestId: "req-private",
            traceId: "trace-private",
            correlationId: "correlation-private",
          }),
        })}`,
        identifiers: [
          "tenant-",
          "private",
          "suffix",
          "org-private",
          "project-private",
          "req-private",
          "trace-private",
          "correlation-private",
        ],
      },
      {
        message: `Provider failed for ${JSON.stringify({
          payload: JSON.stringify({
            nested: JSON.stringify({
              tenant: "tenant-private",
              requestId: "req-private",
            }),
          }),
        })}`,
        identifiers: ["tenant-private", "req-private"],
      },
      {
        message:
          "Provider failed for https://api.example.test?tenant=tenant-private&project=project-private&request_id=req-private",
        identifiers: ["tenant-private", "project-private", "req-private"],
      },
    ];

    for (const { message, identifiers } of cases) {
      for (const verbose of [false, true]) {
        const { stdout, stderr, runCli } = createCliTest(main);

        const deps = dependencies();
        deps.createSecurity = () => failingSecurity(message);

        expect(
          await runCli(
            ["scan", ".", "--json", ...(verbose ? ["--verbose"] : [])],
            deps,
          ),
        ).toBe(2);
        expect(JSON.parse(stdout.text())).toMatchObject({
          status: "failed",
          code: "SCAN_FAILED",
        });
        expect(stderr.text()).toContain("Provider failed for");
        for (const identifier of identifiers) {
          expect(stderr.text()).toContain(identifier);
        }
      }
    }
  });

  test("preserves provider identifiers in scanner warnings", async () => {
    for (const verbose of [false, true]) {
      const { stdout, stderr, runCli } = createCliTest(main);

      const deps = scanDependencies(async (_repository, options) => {
        options?.onWarning?.(
          'Provider warning {"organizationId":"organization private","requestId":"request private"} tenant=tenant-private',
        );
        options?.onWarning?.(
          `Provider warning ${JSON.stringify({
            payload: JSON.stringify({
              organizationId: "organization private",
              requestId: "request private",
            }),
          })}`,
        );
        return fakeResult();
      });

      expect(
        await runCli(
          ["scan", ".", "--json", ...(verbose ? ["--verbose"] : [])],
          deps,
        ),
      ).toBe(0);
      expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
      expect(stderr.text()).toContain(
        "codex-security: warning: Provider warning",
      );
      expect(stderr.text()).toContain("organization private");
      expect(stderr.text()).toContain("request private");
      expect(stderr.text()).toContain("tenant-private");
    }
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

    const diagnostics = stderr
      .text()
      .split("\n")
      .filter((line) => line.startsWith("codex-security: debug:"));

    expect(diagnostics.some((line) => line.includes("scan.output_ready"))).toBe(
      true,
    );
    expect(diagnostics.some((line) => line.includes("scan.warning"))).toBe(
      true,
    );
    for (const diagnostic of diagnostics) {
      expect(diagnostic).not.toMatch(/[\u0085\u2028\u2029]/u);
      expect(diagnostic).not.toMatch(/^codex-security: debug: forged$/u);
    }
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
        new Error(`observer failed ${SYNTHETIC_CREDENTIALS}`),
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
      `onWorkerStatus observer failed: observer failed ${SYNTHETIC_CREDENTIALS}`,
    );
  });

  test("excludes observer failure context from verbose diagnostics", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const deps = scanDependencies(async (_repository, options) => {
      options?.onObserverError?.(
        "onWorkerStatus",
        new Error(
          "Observer failed for tenant=tenant-private request_id=req-internal",
        ),
      );
      return fakeResult();
    });

    expect(await runCli(["scan", ".", "--verbose", "--json"], deps)).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());

    const observerDiagnostic = stderr
      .text()
      .split("\n")
      .find((line) =>
        line.startsWith("codex-security: debug: scan.observer_failed"),
      );

    expect(observerDiagnostic).toBeDefined();
    expect(observerDiagnostic).toContain('observer="onWorkerStatus"');
    expect(observerDiagnostic).toContain('classification="unknown"');
    expect(observerDiagnostic).not.toContain("tenant-private");
    expect(observerDiagnostic).not.toContain("req-internal");
    expect(stderr.text()).toContain("Observer failed for");
    expect(stderr.text()).toContain("tenant-private");
    expect(stderr.text()).toContain("req-internal");
  });

  test("excludes cleanup failure context from verbose diagnostics", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    expect(
      await runCli(
        ["scan", ".", "--verbose", "--json"],
        dependencies({
          onClose: () =>
            fail(
              "Cleanup failed for tenant=tenant-private request_id=req-internal",
            ),
        }),
      ),
    ).toBe(2);

    for (const event of ["runtime.cleanup.failed", "scan.failed"]) {
      const diagnostic = stderr
        .text()
        .split("\n")
        .find((line) => line.startsWith(`codex-security: debug: ${event}`));

      expect(diagnostic).toBeDefined();
      expect(diagnostic).toContain('classification="unknown"');
      expect(diagnostic).not.toContain("tenant-private");
      expect(diagnostic).not.toContain("req-internal");
    }

    expect(stderr.text()).toContain("Cleanup failed for");
    expect(stderr.text()).toContain("tenant-private");
    expect(stderr.text()).toContain("req-internal");
    expect(JSON.parse(stdout.text())).toMatchObject({
      status: "failed",
      code: "SCAN_FAILED",
    });
  });

  test("reports reconnect progress on stderr and keeps JSON output clean", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const deps = scanDependencies(async (_repository, options) => {
      const callbacks = options as {
        onScanStarted?: () => void;
        onReconnect?: (attempt: number, maxAttempts: number) => void;
      };
      callbacks.onScanStarted?.();
      callbacks.onReconnect?.(2, 5);
      return fakeResult();
    });

    expect(await runCli(["scan", "--json"], deps)).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    expect(stderr.text()).toContain(
      "Codex connection interrupted; retrying (2/5)",
    );
    expect(stderr.text()).toContain("Running scan");
  });

  test("renders bounded rate-limit retry details without leaking provider context", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const deps = scanDependencies(async (_repository, options) => {
      options?.onScanStarted?.();
      options?.onReconnect?.(2, 5, {
        reason: "rate_limit",
        retryAfterSeconds: 1.2,
      });
      options?.onReconnect?.(3, 5, { reason: "rate_limit" });
      return fakeResult();
    });

    expect(await runCli(["scan", "--json"], deps)).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    expect(stderr.text()).toContain(
      "Rate limit reached; retrying in 1.2s (2/5).",
    );
    expect(stderr.text()).toContain("Rate limit reached; retrying (3/5).");
  });

  test("renders safe reconnect causes without forwarding provider messages", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const deps = scanDependencies(async (_repository, options) => {
      options?.onReconnect?.(1, 5, { reason: "network" });
      options?.onReconnect?.(2, 5, { reason: "authentication" });
      options?.onReconnect?.(3, 5, { reason: "authorization" });
      return fakeResult();
    });

    expect(await runCli(["scan", "--json"], deps)).toBe(0);
    expect(stderr.text()).toContain("Network connection interrupted; retrying");
    expect(stderr.text()).toContain("Authentication interrupted; retrying");
    expect(stderr.text()).toContain("Model access interrupted; retrying");
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
  });

  test("adds actionable advice to authentication and rate-limit diagnostics", async () => {
    for (const [message, expected] of [
      ["401 invalid API key for org-private", "provide a valid API key"],
      ["403 model access denied for org-private", "model access"],
      ["429 rate limit reached for org-private", "rate limit"],
    ] as const) {
      const { stderr, runCli } = createCliTest(main);

      const deps = dependencies();
      deps.createSecurity = () => failingSecurity(message);

      expect(await runCli(["scan"], deps)).toBe(2);
      expect(stderr.text()).toContain(expected);
      expect(stderr.text()).toContain(message);
    }
  });

  test("preserves a model content refusal in structured scan failures", async () => {
    const message = "This content was flagged for possible cybersecurity risk.";
    const { stdout, stderr, runCli } = createCliTest(main);
    const deps = dependencies();
    deps.createSecurity = () => failingSecurity(message);
    expect(await runCli(["scan", ".", "--json"], deps)).toBe(2);
    expect(JSON.parse(stdout.text())).toEqual({
      status: "failed",
      code: "SCAN_FAILED",
      message,
    });
    expect(stderr.text()).toContain(message);
  });

  test("surfaces underlying scanner errors instead of inventing a model outage", async () => {
    for (const message of [
      "Could not save the Codex Security scan: UNIQUE constraint failed: scans.scan_dir",
      "sandbox-exec: sandbox_apply: Operation not permitted during network setup.",
      "network failure ECONNRESET while connecting to the model.",
      "request timed out while reading the scanner response.",
      "Local scan failed: project_directory=/tmp/project tenant_count=2 request_index=3.",
    ]) {
      const { stdout, stderr, runCli } = createCliTest(main);

      const deps = dependencies();
      deps.createSecurity = () => failingSecurity(message);

      expect(await runCli(["scan", ".", "--json"], deps)).toBe(2);
      expect(JSON.parse(stdout.text())).toEqual({
        status: "failed",
        code: "SCAN_FAILED",
        message,
      });
      expect(stderr.text()).toContain(`${message}\n`);
      expect(stderr.text()).not.toContain("codex-security:");
      expect(stderr.text()).not.toContain("model service could not be reached");
    }
  });

  test("reports local input and filesystem failures without connectivity advice", async () => {
    // https://github.com/openai/codex-security/issues/36 -- classification
    // matches bare words such as "permission denied" anywhere in the message,
    // so local failures were reported as credential or connectivity problems
    // and their own text was discarded.
    const failures: Array<[string, unknown]> = [
      [
        "EACCES from a read-only TMPDIR",
        Object.assign(
          new Error(
            "EACCES: permission denied, mkdtemp '/tmp/openai-codex-security-home-XXXXXX'",
          ),
          { code: "EACCES" },
        ),
      ],
      [
        "EPERM writing the scan directory",
        Object.assign(
          new Error("EPERM: operation not permitted, mkdir '/out/scan'"),
          { code: "EPERM" },
        ),
      ],
      [
        "output directory rejected",
        new OutputDirectoryError(
          "Scan output directory must be owned by the current user: /out",
        ),
      ],
      [
        "path target naming a 403 directory",
        new InvalidTargetError("Path target does not exist: src/403/client.ts"),
      ],
      [
        "git ref naming a forbidden branch",
        new InvalidTargetError("unknown Git ref: origin/forbidden-paths"),
      ],
      [
        "python interpreter unavailable",
        new PluginPythonUnavailableError(
          "The configured plugin Python interpreter is unavailable or unusable: /usr/bin/python3",
        ),
      ],
      [
        "sandbox startup denied",
        new SandboxUnavailableError(
          "bwrap: setting up uid map: Permission denied",
        ),
      ],
      [
        "incomplete scan caused by sandbox startup denial",
        new IncompleteScanError(
          "Scan did not complete: bwrap: setting up uid map: Permission denied",
          {
            cause: new SandboxUnavailableError(
              "bwrap: setting up uid map: Permission denied",
            ),
          },
        ),
      ],
    ];

    for (const [, failure] of failures) {
      const { stderr, runCli } = createCliTest(main);

      const deps = scanDependencies(
        (Promise.reject<never>).bind(Promise, failure),
      );

      expect(await runCli(["scan", ".", "--verbose"], deps)).toBe(2);
      expect(stderr.text()).toContain((failure as Error).message);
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

  test("keeps model authorization advice for genuine transport failures", async () => {
    // The local-failure bypass must retain advice for real 401/403 failures
    // alongside the original diagnostic text.
    for (const [detail, expected] of [
      ["401 invalid API key for org-private", "Authentication failed"],
      [
        "403 model access denied for org-private",
        "cannot access the configured model",
      ],
    ] as const) {
      const stderr = captureCli(main, "stderr");
      const deps = dependencies();
      deps.createSecurity = () => failingSecurity(detail);

      expect(await stderr.run(["scan", "."], deps)).toBe(2);
      expect(stderr.text()).toContain(expected);
      expect(stderr.text()).toContain(detail);
    }
  });

  test("preserves diagnostic text in underlying network errors", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const deps = dependencies();
    deps.createSecurity = () =>
      failingSecurity(`network failure ECONNRESET ${SYNTHETIC_CREDENTIALS}`);

    expect(await runCli(["scan", ".", "--json"], deps)).toBe(2);
    expect(JSON.parse(stdout.text())).toEqual({
      status: "failed",
      code: "SCAN_FAILED",
      message: `network failure ECONNRESET ${SYNTHETIC_CREDENTIALS}`,
    });
    expect(stderr.text()).toContain(
      `network failure ECONNRESET ${SYNTHETIC_CREDENTIALS}`,
    );
    expect(stderr.text()).not.toContain("model service could not be reached");
  });

  test("reports database connection failures without claiming the model network failed", async () => {
    const { stderr, runCli } = createCliTest(main);

    const deps = dependencies();
    deps.createSecurity = () =>
      failingSecurity(
        [
          "Could not save the Codex Security scan: Traceback (most recent call last):",
          "    with closing(connect()) as connection:",
          "sqlite3.OperationalError: unable to open database file",
          "token=sk-proj-SYNTHETIC_DATABASE_SECRET_123",
        ].join("\n"),
      );

    expect(await runCli(["scan"], deps)).toBe(2);
    expect(stderr.text()).toContain("unable to open database file");
    expect(stderr.text()).not.toContain("model service could not be reached");
    expect(stderr.text()).not.toContain("Check your network connection");
    expect(stderr.text()).toContain(
      "token=sk-proj-SYNTHETIC_DATABASE_SECRET_123",
    );
  });

  test("prints only the completion summary for default scans", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const result = fakeResult(["high"], "complete", sampleUsage());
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
      [["--format", "json"], '"manifest"'],
      [["--format=json"], '"manifest"'],
      [["--format", "jsonl"], '"manifest"'],
      [["--format=jsonl"], '"manifest"'],
      [["--format", "toon"], "manifest:"],
      [["--format=toon"], "manifest:"],
      [["--format", "yaml"], "manifest:"],
      [["--format=yaml"], "manifest:"],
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
      ["--token-offset", "1", "--token-limit", "4"],
      ["--token-offset=1", "--token-limit=4"],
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
    for (const warning of [
      "Repository HEAD changed while the scan was running; results were saved for the original revision.",
      "Directory contents changed while the scan was running; results were saved for the original snapshot.",
      "Working-tree contents changed while the scan was running; results were saved for the original snapshot.",
      "The scanned Git repository became unavailable while the scan was running; results were saved for the original revision.",
      "The scan target became unavailable while the scan was running; results were saved for the original revision or snapshot.",
      "Repository HEAD changed while the scan was running; findings belong to the previous checkout.",
      "Completed findings no longer describe the selected source tree.",
    ]) {
      const { stdout, stderr, runCli } = createCliTest(main);

      const deps = scanDependencies(warningResult(warning, true));

      expect(await runCli(["scan", ".", "--json"], deps)).toBe(2);
      expect(JSON.parse(stdout.text())).toEqual({
        ...fakeResult().toJSON(),
        warnings: [warning],
      });
      expect(stderr.text()).toContain(`codex-security: warning: ${warning}`);
      expect(stderr.text()).toContain(
        "Scan target changed during execution; results do not represent the current checkout.",
      );
    }
  });

  test("reports a changed target even with legacy coverage in full-output errors", async () => {
    const warning =
      "Completed findings no longer describe the selected source tree.";
    const message =
      "Scan target changed during execution; results do not represent the current checkout.";
    for (const completeness of ["partial", "unknown"] as const) {
      for (const format of ["json", "jsonl"]) {
        for (const paginated of [false, true]) {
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
      }
    }
  });

  test("preserves non-target warnings without failing the scan", async () => {
    for (const warning of [
      "Recovered finding: normalized its semantic anchor.",
      "Repository HEAD changed while the scan was running; informational retry recovered.",
    ]) {
      const { stdout, stderr, runCli } = createCliTest(main);

      const deps = scanDependencies(warningResult(warning));

      expect(await runCli(["scan", ".", "--json"], deps)).toBe(0);
      expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
      expect(stderr.text()).toContain(`codex-security: warning: ${warning}`);
    }
  });

  test("preserves scan warnings in verbose diagnostics", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const deps = scanDependencies(
      warningResult(
        "Repository HEAD changed during the scan: sk-proj-SYNTHETIC_WARNING_SECRET_123",
      ),
    );

    expect(await runCli(["scan", ".", "--verbose", "--json"], deps)).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    expect(stderr.text()).toContain(
      'codex-security: debug: scan.warning message="Repository HEAD changed during the scan: sk-proj-SYNTHETIC_WARNING_SECRET_123"',
    );
    expect(stderr.text()).toContain(
      "codex-security: warning: Repository HEAD changed during the scan: sk-proj-SYNTHETIC_WARNING_SECRET_123",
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
    [
      "prints trusted cyber access guidance without failing or corrupting JSON scans",
      "Some cybersecurity requests or findings may be refused because your account does not have Trusted Access for Cyber. Apply at https://chatgpt.com/cyber.",
      "codex-security: warning: Some cybersecurity requests or findings may be refused because your account does not have Trusted Access for Cyber.",
      "Apply at https://chatgpt.com/cyber.",
    ],
    [
      "prints unverified trusted cyber access guidance without corrupting JSON scans",
      "Some cybersecurity requests or findings may be refused because your Trusted Access for Cyber status could not be verified. Check your access or apply at https://chatgpt.com/cyber.",
      "codex-security: warning: Some cybersecurity requests or findings may be refused because your Trusted Access for Cyber status could not be verified.",
      "Check your access or apply at https://chatgpt.com/cyber.",
    ],
  ] as const)("%s", async (_name, warning, message, guidance) => {
    const { stdout, stderr, runCli } = createCliTest(main);
    const deps = scanDependencies(warningResult(warning));
    expect(await runCli(["scan", ".", "--json"], deps)).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    expect(stderr.text()).toContain(message);
    expect(stderr.text()).toContain(guidance);
  });

  test("prints organizational trusted cyber access guidance without corrupting JSON scans", async () => {
    for (const warning of [
      "Some cybersecurity requests or findings may be refused because your API organization does not have Trusted Access for Cyber. Apply at https://openai.com/form/enterprise-trusted-access-for-cyber/.",
      "Some cybersecurity requests or findings may be refused because Trusted Access for Cyber for your API organization could not be verified. Check your organization's access or apply at https://openai.com/form/enterprise-trusted-access-for-cyber/.",
    ]) {
      const { stdout, stderr, runCli } = createCliTest(main);

      const deps = scanDependencies(warningResult(warning));

      expect(await runCli(["scan", ".", "--json"], deps)).toBe(0);
      expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
      expect(stderr.text()).toContain(`codex-security: warning: ${warning}\n`);
      expect(stderr.text()).not.toContain("chatgpt.com/cyber");
    }
  });

  test("reports isolated observer failures without failing the scan", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const deps = scanDependencies(async (_repository, options) => {
      options?.onObserverError?.(
        "onWorkerStatus",
        new Error(`status observer failed ${SYNTHETIC_CREDENTIALS}`),
      );
      return fakeResult();
    });

    expect(await runCli(["scan", ".", "--json"], deps)).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    expect(stderr.text()).toContain(
      `codex-security: warning: onWorkerStatus observer failed: status observer failed ${SYNTHETIC_CREDENTIALS}`,
    );
  });

  test("maps failed scan stdout writes to the runtime-error exit code", async () => {
    const stdout = new Writable({
      write(_chunk, _encoding, callback) {
        callback(new Error("SYNTHETIC_SCAN_STDOUT_WRITE_FAILED"));
      },
    });
    const stderr = capture();

    expect(
      await main(["scan", "--json"], stdout, stderr.stream, dependencies()),
    ).toBe(2);
    expect(stderr.text()).toContain("SYNTHETIC_SCAN_STDOUT_WRITE_FAILED");
  });

  test("maps failed export stdout writes to the runtime-error exit code", async () => {
    const stdout = new Writable({
      write(_chunk, _encoding, callback) {
        callback(new Error("SYNTHETIC_EXPORT_STDOUT_WRITE_FAILED"));
      },
    });
    const stderr = capture();

    expect(
      await main(
        ["export", "scan", "--output", "-"],
        stdout,
        stderr.stream,
        dependencies(),
      ),
    ).toBe(2);
    expect(stderr.text()).toContain("SYNTHETIC_EXPORT_STDOUT_WRITE_FAILED");
  });

  test("reports partial worker capacity on stderr without changing JSON stdout", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    expect(
      await runCli(
        ["scan", "--json"],
        dependencies({
          workerStatuses: [
            { kind: "dispatch", phase: "ranking", planned: 6, started: 3 },
          ],
        }),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    expect(stderr.text()).toContain(
      "Worker capacity changed during ranking; started 3 of 6 planned workers. Continuing scan.",
    );
  });

  test("reports scoped scan phases and deduplicates repeated worker updates", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const status = {
      kind: "dispatch",
      phase: "file_review",
      planned: 4,
      started: 4,
    } as const;

    expect(
      await runCli(
        ["scan", ".", "--path", "src", "--path", "tests", "--json"],
        dependencies({ workerStatuses: [status, status] }),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    expect(stderr.text()).toContain("Running scan: src, tests");
    expect(stderr.text()).toContain("Scan phase: reviewing files (4 workers).");
    expect(stderr.text().match(/Scan phase: reviewing files/g)).toHaveLength(1);
    expect(stderr.text()).toContain(
      "Running scan: reviewing files (src, tests)",
    );
    expect(stderr.text()).not.toContain("% complete");
  });

  test("preserves directory names for absolute scan paths with trailing separators", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    expect(
      await runCli(
        [
          "scan",
          ".",
          "--path",
          "/synthetic-parent/trailing-directory/",
          "--json",
        ],
        dependencies(),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    expect(stderr.text()).toContain("Running scan: trailing-directory");
    expect(stderr.text()).not.toContain("synthetic-parent");
  });

  test("shows live stage, files, workers, tokens, and opt-in cost without a budget", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const result = fakeResult([], "complete", sampleUsage());

    expect(
      await runCli(
        ["scan", ".", "--show-cost", "--json"],
        dependencies({
          result,
          costUpdates: [result.cost!],
          scanProgress: [
            { phase: "discovery", filesCompleted: 0, filesTotal: 8 },
            { phase: "discovery", filesCompleted: 3, filesTotal: 8 },
          ],
          workerStatuses: [
            { kind: "dispatch", phase: "file_review", planned: 6, started: 4 },
          ],
        }),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(result.toJSON());
    expect(stderr.text()).toContain(
      "Tokens: unavailable uncached input, 200 cache reads, unavailable cache writes, 30 output, 1,280 total. Estimated cost: $0.00625–$0.014675 (standard, context unknown, cache writes unknown).",
    );
    expect(stderr.text()).toContain(
      "Scan phase: reviewing files (8 files inventoried).",
    );
    expect(stderr.text()).toContain(
      "Running scan: reviewing files | File inventory: 8",
    );
    expect(stderr.text()).toContain("Scan phase: reviewing files (3/8 files).");
    expect(stderr.text()).toContain(
      "Running scan: reviewing files | Workers: 4/6 | Files: 3/8 | Tokens: unavailable uncached input, 200 cache reads, unavailable cache writes, 30 output, 1,280 total | Cost: $0.00625–$0.014675",
    );
  });

  test("deduplicates live file progress and reports later scan phases", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const discovery = {
      phase: "discovery",
      filesCompleted: 8,
      filesTotal: 8,
    } as const;

    expect(
      await runCli(
        ["scan", ".", "--json"],
        dependencies({
          scanProgress: [
            discovery,
            discovery,
            { phase: "validation", filesCompleted: 8, filesTotal: 8 },
            { phase: "reporting", filesCompleted: 8, filesTotal: 8 },
          ],
        }),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(fakeResult().toJSON());
    expect(
      stderr.text().match(/Scan phase: reviewing files \(8\/8 files\)/g),
    ).toHaveLength(1);
    expect(stderr.text()).toContain(
      "Scan phase: validating findings (8/8 files).",
    );
    expect(stderr.text()).toContain("Scan phase: writing report (8/8 files).");
  });

  test("prints a truthful completion summary without changing JSON results", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const result = fakeResult(
      ["critical", "high", "high", "informational"],
      "complete",
      sampleUsage(),
    );

    expect(
      await runCli(
        ["scan", ".", "--show-cost", "--json"],
        dependencies({
          result,
          workerStatuses: [
            { kind: "dispatch", phase: "validation", planned: 6, started: 3 },
          ],
        }),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(result.toJSON());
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

  test.each([
    [[], {}, true, true, true],
    [["--headless"], {}, true, true, false],
    [["--verbose"], {}, true, true, false],
    [["--json"], {}, true, true, false],
    [["--format", "jsonl"], {}, true, true, false],
    [[], { CI: "true" }, true, true, false],
    [[], { TERM: "dumb" }, true, true, false],
    [[], {}, false, true, false],
    [[], {}, true, false, false],
  ] as const)(
    "gates budget interaction for flags %j, environment %j, input TTY %p, output TTY %p",
    async (flags, environment, inputTty, outputTty, expected) => {
      const input = Object.assign(new PassThrough(), { isTTY: inputTty });
      let budgetCallback: ScanOptions["onBudgetApproaching"];
      expect(
        await main(
          ["scan", ".", "--max-cost", "20", ...flags],
          capture().stream,
          capture(outputTty).stream,
          {
            ...dependencies({
              environment,
              onTurn: (_repository, options) => {
                budgetCallback = options.onBudgetApproaching;
              },
            }),
            scanInput: input,
          },
        ),
      ).toBe(0);
      expect(budgetCallback !== undefined).toBe(expected);
      expect(input.listenerCount("data")).toBe(0);
      input.destroy();
    },
  );

  test("reports a cost range while preserving the short-context scan budget", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const result = fakeResult([], "complete", sampleUsage());

    expect(
      await runCli(
        ["scan", ".", "--verbose", "--json", "--max-cost", "0.01"],
        dependencies({ result, costUpdates: [result.cost!] }),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(result.toJSON());
    expect(stderr.text()).toContain("Estimated cost: $0.00625–$0.014675");
    expect(stderr.text()).toContain(
      "short-context budget baseline: $0.00625 of $0.01 limit",
    );
    expect(stderr.text()).toContain(
      'estimated_usd=0.00625 cost_estimate="$0.00625–$0.014675 (standard, context unknown, cache writes unknown)"',
    );
  });

  test("includes cache-write tokens in verbose cost diagnostics", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const result = fakeResult([], "complete", {
      input_tokens: 200,
      cache_write_input_tokens: 200,
      output_tokens: 0,
    });

    expect(result.cost?.cacheWriteInputTokens).toBe(200);
    expect(result.cost?.estimatedUsd).toBeGreaterThan(0);
    expect(
      await runCli(
        ["scan", ".", "--verbose", "--json"],
        dependencies({ result, costUpdates: [result.cost!] }),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(result.toJSON());
    expect(stderr.text()).toContain("codex-security: debug: cost.updated");
    expect(stderr.text()).toContain("cache_write_input_tokens=200");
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

  test("accepts a scan at its estimated cost limit", async () => {
    const stdout = captureCli(main, "stdout");
    const result = fakeResult([], "complete", sampleUsage());

    expect(
      await stdout.run(
        ["scan", ".", "--json", "--max-cost", "0.00625"],
        dependencies({ result }),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(result.toJSON());
  });

  test("preserves scan progress scope and completion paths", async () => {
    const { stderr, runCli } = createCliTest(main);

    const result = fakeResult();
    Object.defineProperty(result, "scanDir", {
      value: "/tmp/scan_sk-proj-SYNTHETIC_OUTPUT_KEY_123",
    });

    expect(
      await runCli(
        [
          "scan",
          ".",
          "--path",
          "src/sk-proj-SYNTHETIC_SCOPE_KEY_123",
          "--json",
        ],
        dependencies({ result }),
      ),
    ).toBe(0);
    expect(stderr.text()).toContain("src/sk-proj-SYNTHETIC_SCOPE_KEY_123");
    expect(stderr.text()).toContain(
      "/tmp/scan_sk-proj-SYNTHETIC_OUTPUT_KEY_123",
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

  test("validates a dry run without starting a scan", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const onRun = mock();
    expect(
      await runCli(
        ["scan", "repo", "--dry-run"],
        dependencies({
          onRun,
        }),
      ),
    ).toBe(0);
    expect(onRun).not.toHaveBeenCalled();
    expect(stdout.text()).toContain("dryRun: true");
    expect(stdout.text()).toContain("repository: repo");
    expect(stdout.text()).toContain("mode: standard");
    expect(stderr.text()).toContain("Validating scan inputs");
    expect(stderr.text()).toContain("Preflight complete");
    expect(stderr.text()).not.toContain("Running scan");
  });

  test("emits a machine-readable dry-run plan", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    expect(
      await runCli(["scan", "repo", "--dry-run", "--json"], dependencies()),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual({
      dryRun: true,
      ...fakePreflight("repo"),
    });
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
    expect(plan.costLimitNote).toContain("short-context API prices");
    expect(plan.costLimitNote).toContain("In-flight requests");
    expect(plan.costLimitNote).toContain("ChatGPT allowance");
  });

  test("renders dry-run output with Incur structured formats", async () => {
    for (const [format, marker] of [
      ["toon", "dryRun: true"],
      ["yaml", "dryRun: true"],
      ["jsonl", '"dryRun":true'],
    ] as const) {
      const { stdout, stderr, runCli } = createCliTest(main);

      expect(
        await runCli(
          ["scan", "repo", "--dry-run", "--format", format],
          dependencies(),
        ),
      ).toBe(0);
      expect(stdout.text()).toContain(marker);
      expect(stderr.text()).not.toContain("Running scan");
    }

    const full = captureCli(main, "stdout");
    expect(
      await full.run(
        ["scan", "repo", "--dry-run", "--full-output"],
        dependencies(),
      ),
    ).toBe(0);
    expect(full.text()).toContain("ok: true");
    expect(full.text()).toContain("dryRun: true");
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
        ],
        dependencies({ preflight }),
      ),
    ).toBe(0);
    expect(stdout.text()).toContain(
      "archiveDir: /tmp/results.previous-20260721T031422-1234abcd",
    );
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

  test("reports findings by severity and applies the requested policy", async () => {
    const result = fakeResult([
      "critical",
      "medium",
      "medium",
      "low",
      "informational",
    ]);
    const { stdout, runCli } = createCliTest(main);

    expect(
      await runCli(
        ["scan", "--json", "--fail-on-severity", "high"],
        dependencies({ result }),
      ),
    ).toBe(1);
    expect(JSON.parse(stdout.text())).toEqual(result.toJSON());
  });

  test("keeps report-only and below-threshold scans successful", async () => {
    for (const arguments_ of [
      ["scan", "--json"],
      ["scan", "--json", "--fail-on-severity", "high"],
    ]) {
      const stdout = captureCli(main, "stdout");
      expect(
        await stdout.run(
          arguments_,
          dependencies({ result: fakeResult(["medium", "low"]) }),
        ),
      ).toBe(0);
      expect(JSON.parse(stdout.text())).toEqual(
        fakeResult(["medium", "low"]).toJSON(),
      );
    }
  });

  test("keeps JSON output complete when findings block", async () => {
    const result = fakeResult(["high"]);
    const stdout = captureCli(main, "stdout");
    expect(
      await stdout.run(
        ["scan", "--json", "--fail-on-severity", "high"],
        dependencies({ result }),
      ),
    ).toBe(1);
    expect(JSON.parse(stdout.text())).toEqual(result.toJSON());
  });

  test.each([undefined, "partial", "unknown"] as const)(
    "evaluates findings independently of legacy coverage %s",
    async (completeness) => {
      const result = fakeResult(["high"], completeness);
      result.review.excludedPaths.push("vendor");
      for (const [threshold, expected] of [
        [undefined, 0],
        ["critical", 0],
        ["high", 1],
      ] as const) {
        const { stdout, stderr, runCli } = createCliTest(main);
        expect(
          await runCli(
            [
              "scan",
              "--json",
              "--full-output",
              ...(threshold === undefined
                ? []
                : ["--fail-on-severity", threshold]),
            ],
            dependencies({ result }),
          ),
        ).toBe(expected);
        const envelope = JSON.parse(stdout.text());
        expect(envelope.ok).toBe(true);
        expect(envelope.data.review.excludedPaths).toEqual(
          result.review.excludedPaths,
        );
        expect(envelope).not.toHaveProperty("error");
        expect(stderr.text()).not.toContain(
          "Cannot evaluate the failure policy",
        );
      }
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

  test("reports SDK errors without a stack trace", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const failing = dependencies();
    failing.createSecurity = () => failingSecurity("invalid scan request");
    expect(await runCli(["scan", "."], failing)).toBe(2);
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toContain("invalid scan request\n");
    expect(stderr.text()).not.toContain("Running scan");
    expect(stderr.text()).not.toContain("CodexSecurityError");
  });

  test("does not emit a successful full-output envelope for a failed scan", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const failing = dependencies();
    failing.createSecurity = () => failingSecurity("invalid scan request");
    expect(await runCli(["scan", ".", "--full-output"], failing)).toBe(2);
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toContain("invalid scan request\n");

    const unavailableCwd = dependencies();
    unavailableCwd.currentDirectory = () =>
      fail("working directory is unavailable");
    const cwdOutput = capture();
    const cwdError = capture();
    expect(
      await main(
        ["scan", "--full-output"],
        cwdOutput.stream,
        cwdError.stream,
        unavailableCwd,
      ),
    ).toBe(2);
    expect(cwdOutput.text()).toBe("");
    expect(cwdError.text()).toContain("working directory is unavailable");
  });

  test("explains protected-root output failures without contaminating JSON stdout", async () => {
    const root = await temporaryDirectory("codex security's output & ");
    const worktree = join(root, "worktree");
    const repository = join(worktree, "packages", "service");
    const output = join(worktree, "scan");
    const suggestion = join(root, "worktree-codex-security-scan");
    await mkdir(repository, { recursive: true });
    const { stdout, stderr, runCli } = createCliTest(main);

    const failing = dependencies();
    failing.createSecurity = () => ({
      ...dependencies().createSecurity({}),
      run: async () => {
        throw new OutputInsideProtectedRootError(output, worktree);
      },
      close: async () => {},
      preflight: async () => fakePreflight(repository),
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

    const failing = dependencies();
    failing.createSecurity = () => ({
      ...dependencies().createSecurity({}),
      run: async () => {
        throw new OutputInsideProtectedRootError(
          temporary,
          worktree,
          "temporary",
        );
      },
      close: async () => {},
      preflight: async () => fakePreflight(worktree),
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

  test("preserves complete protected-root diagnostics", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const protectedRoot =
      "/private/tmp/worktree_sk-proj-SYNTHETIC_ROOT_KEY_123";
    const output = `${protectedRoot}/results_sk-proj-SYNTHETIC_OUTPUT_KEY_123`;
    const failing = scanDependencies(async () => {
      throw new OutputInsideProtectedRootError(output, protectedRoot);
    });

    expect(await runCli(["scan", ".", "--json"], failing)).toBe(2);
    expect(JSON.parse(stdout.text())).toMatchObject({
      status: "failed",
      code: "SCAN_FAILED",
    });
    expect(stderr.text()).toContain(`Resolved path:  ${output}`);
    expect(stderr.text()).toContain(`Protected root: ${protectedRoot}`);
  });

  test("preserves diagnostic text in caught scan and interruption failures", async () => {
    for (const failure of [
      new CodexSecurityError(`scan failed ${SYNTHETIC_CREDENTIALS}`),
      new ScanInterruptedError(
        `scan failed ${SYNTHETIC_CREDENTIALS}`,
        "/tmp/scan",
      ),
    ]) {
      const { stdout, stderr, runCli } = createCliTest(main);

      const failing = scanDependencies(
        (Promise.reject<never>).bind(Promise, failure),
      );

      expect(await runCli(["scan", "."], failing)).toBe(2);
      expect(stdout.text()).toBe("");
      expect(stderr.text()).toBe(
        `[00:00] Preparing scan\nscan failed ${SYNTHETIC_CREDENTIALS}\n`,
      );
    }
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

  test("does not report success when SDK cleanup fails", async () => {
    for (const json of [false, true]) {
      const { stdout, stderr, runCli } = createCliTest(main);

      expect(
        await runCli(
          json ? ["scan", ".", "--json"] : ["scan", "."],
          dependencies({
            onClose: () => fail("SYNTHETIC_AUTH_HOME_CLEANUP_FAILED"),
          }),
        ),
      ).toBe(2);
      if (json) {
        expect(JSON.parse(stdout.text())).toEqual({
          status: "failed",
          code: "SCAN_FAILED",
          message: "SYNTHETIC_AUTH_HOME_CLEANUP_FAILED",
        });
      } else {
        expect(stdout.text()).toBe("");
      }
      expect(stderr.text()).toContain("SYNTHETIC_AUTH_HOME_CLEANUP_FAILED");
      expect(stderr.text()).toContain("Output directory: /tmp/scan");
    }
  });

  test("preserves the original scan failure when SDK cleanup also fails", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    expect(
      await runCli(
        ["scan", "."],
        dependencies({
          onRun: () => fail("SYNTHETIC_ORIGINAL_SCAN_FAILED"),
          onClose: () => fail("SYNTHETIC_AUTH_HOME_CLEANUP_FAILED"),
        }),
      ),
    ).toBe(2);
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toContain("SYNTHETIC_ORIGINAL_SCAN_FAILED");
    expect(stderr.text()).not.toContain("SYNTHETIC_AUTH_HOME_CLEANUP_FAILED");
  });
});

for (const format of [["--json"], ["--format", "jsonl"]]) {
  test(`argument error preserves JSON text and escapes terminal controls (${format})`, async () => {
    const flag = "--unknown\u001b[2J";
    const stdout = capture();
    const stderr = capture();
    expect(
      await main(
        ["scan", ".", ...format, flag],
        stdout.stream,
        stderr.stream,
        dependencies(),
      ),
    ).toBe(2);
    expect(JSON.parse(stdout.text()).message).toContain(flag);
    expect(stderr.text()).not.toContain("\u001b");
  });
  test(`argument error reports actual stdout failure (${format})`, async () => {
    const stdout = new Writable({
      write(_chunk, _encoding, callback) {
        callback(new Error("SYNTHETIC_ARGUMENT_STDOUT_FAILED"));
      },
    });
    const stderr = capture();
    expect(
      await main(
        ["scan", ".", ...format, "--unknown"],
        stdout,
        stderr.stream,
        dependencies(),
      ),
    ).toBe(2);
    expect(stderr.text()).toContain("SYNTHETIC_ARGUMENT_STDOUT_FAILED");
  });
  test(`ordinary argument error retains its existing JSON response (${format})`, async () => {
    const stdout = capture();
    const stderr = capture();
    expect(
      await main(
        ["scan", ".", ...format, "--unknown"],
        stdout.stream,
        stderr.stream,
        dependencies(),
      ),
    ).toBe(2);
    expect(JSON.parse(stdout.text())).toMatchObject({
      status: "failed",
      code: "SCAN_FAILED",
      message: "Unknown flag: --unknown",
    });
    expect(stderr.text()).toBe("codex-security: Unknown flag: --unknown\n");
  });
}
