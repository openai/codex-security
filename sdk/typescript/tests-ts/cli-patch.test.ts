import { assessment as riskReceipt } from "./support/patch-risk.js";
import { errorMonitor } from "node:events";
import { requestMetadata } from "./support/request-metadata.js";
import { gitText, writeSource } from "./support/shell.js";
import { emptyPage } from "./support/linear-pagination.js";
import {
  copyPublicationScan,
  publicationHistory,
  seedPublicationScan,
} from "./support/publication-history.js";

import { parse as parseToml } from "smol-toml";
import { afterEach, describe, expect, test, mock, spyOn } from "bun:test";
import { git as gitIn } from "./git-fixture.js";
import { hash } from "node:crypto";
import { mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import * as os from "node:os";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { Writable } from "node:stream";
import { pathToFileURL } from "node:url";
import { stripVTControlCharacters } from "node:util";
import type { Finding, JsonObject, SeverityLevel } from "../src/index.js";
import { main, runRepositoryCommand } from "../src/cli.js";
import { ContinuumValidationProvider } from "../src/continuum-validation-provider.js";
import { ScanResult } from "../src/index.js";
import { declinedValidation } from "./support/continuum-validation-fixtures.js";
import type { LinearClientFactory } from "../src/linear.js";
import {
  capture,
  dependencies,
  resultWithFindings,
  savedScan,
  completePatch,
  type OnCodex,
} from "./cli-fixtures.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { throwing } from "./support/errors.js";
import { createCliTest } from "./support/cli-run.js";
import { TestClient, mockWorkbench } from "./support/api-client.js";
import {
  codexFactory,
  completedEvents,
  scanRuntimeDependencies,
} from "./support/api-events.js";
import { copyCompletedScan } from "./plugin-root.js";

const CURRENT_REPOSITORY = resolve("/current/repository");
const STATE_DIRECTORY = resolve("/tmp/codex-security-state");

const summary = "### Recommendation: human review required\n\n/close";
const receipt = (patch: unknown) =>
  "\n\n```json\n" + JSON.stringify({ ...riskReceipt(), patch }) + "\n```";
function patchRiskAssessment(text: string, suffix: string) {
  return `<!-- codex-security:patch-risk-summary:start -->\n${text}\n<!-- codex-security:patch-risk-summary:end -->${suffix}`;
}

function withAssessment(
  patch: OnCodex,
  assess: (identity: Record<string, unknown>) => string,
): OnCodex {
  return async (...args) => {
    const output = args[1];
    if (output?.telemetryCommand !== "assess-patch-risk") return patch(...args);
    const { identity } = await readRiskArtifact(output.appServer!.prompt);
    output.stdout.write(assess(identity));
    return 0;
  };
}

async function readRiskArtifact(prompt: string) {
  const file = JSON.parse(
    prompt.split("\n").find((line) => line.startsWith('{"path":'))!,
  );
  expect(isAbsolute(file.path)).toBe(true);
  const bytes = await readFile(file.path);
  expect(hash("sha256", bytes)).toBe(file.sha256);
  const { path: _path, ...identity } = file;
  return {
    identity,
    receipt: receipt(identity),
    base: file.base,
    head: file.head,
    patch: bytes.toString(),
    files: file.changedFiles,
    type: file.sourceType,
  };
}

const directories = createApiTestFixtures("codex-security-patch-");
const { temporaryDirectory } = directories;
afterEach(directories.cleanup);

const savedPatch = ["patch", "--scan", "scan-1", "--json"];
const branch = "codex-security/patch-scan-1";
const destinationKey = `branch.${branch}.codexSecurityPatchPushUrlDigest`;
const resume = ["patch", "--resume-pr", branch, "--json"];
const initialPatchFiles = {
  "src/finding-1.ts": "unsafe\n",
  "unrelated.ts": "original\n",
};

async function publicationFixtures(
  files: Record<string, string> = {},
  severities: SeverityLevel[] = ["high"],
  scanId = "scan-1",
) {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  const remote = join(root, "remote.git");
  await mkdir(join(repository, "src"), { recursive: true });
  const git = repositoryGit(repository);
  git("init", "--initial-branch=main");
  git("config", "user.name", "Synthetic User");
  git("config", "user.email", "synthetic@example.test");
  git("config", "commit.gpgsign", "false");
  for (const [path, contents] of Object.entries(files))
    writeSource(repository, path, contents);
  git("add", "--", ".");
  git("commit", "--allow-empty", "-m", "Initial synthetic checkout");
  git("init", "-q", "--bare", remote);
  git("remote", "add", "origin", remote);
  const result = resultWithFindings(severities);
  const onCodex: OnCodex = async (_args, output) => {
    await writeFile(join(repository, "src", "finding-1.ts"), "fixed\n");
    completePatch(output);
    return 0;
  };
  return {
    git,
    remote,
    currentDirectory: repository,
    result,
    onWorkbench: () => savedScan(result, scanId, repository),
    onCodex,
  };
}

async function runWorkflow(
  arguments_: string[],
  fixtures: Parameters<typeof dependencies>[0] = {},
  options: {
    interactive?: boolean;
    review?: boolean;
    configure?: (value: ReturnType<typeof dependencies>) => void;
  } = {},
) {
  const { stdout, stderr, runCli } = createCliTest(main, {
    stderr: options.interactive,
  });

  const current = dependencies({
    result: resultWithFindings(["high"]),
    currentDirectory: CURRENT_REPOSITORY,
    onCodex: (_args, output) => {
      completePatch(output);
      return 0;
    },
    ...fixtures,
  });
  if (options.interactive) {
    current.confirmPatchReview = async (question) => {
      stderr.stream.write(`\n${question} (y/N)\n`);
      return options.review ?? true;
    };
  }
  options.configure?.(current);
  return {
    exitCode: await runCli(arguments_, current),
    stdout: stdout.text(),
    stderr: stderr.text(),
  };
}

describe("scan and patch workflow", () => {
  test.each([false, true])(
    "inline patch accepts evidence only from the host (validate=%p)",
    async (validate) => {
      const root = await temporaryDirectory();
      const repository = join(root, "repo");
      const scanDir = join(root, "scan");
      const config = join(root, "project.json");
      const base = resultWithFindings(["high"]);
      const finding = base.findings.findings[0]!;
      finding["continuumAssessment"] = { verdict: "EXPLOITABLE" };
      const result = new ScanResult({
        manifest: base.manifest,
        findings: base.findings,
        review: base.review,
        mode: base.mode,
        scanDir,
        threadId: base.threadId,
        turnResult: base.turnResult,
      });
      const validation = {
        provider: "continuum",
        continuum: { environment_id: "synthetic" },
      };
      using batch = spyOn(
        ContinuumValidationProvider.prototype,
        "validateBatch",
      ).mockResolvedValue([declinedValidation(finding.occurrenceId)]);
      const received: Finding[] = [];

      await mkdir(repository);
      await mkdir(scanDir);
      await writeFile(config, JSON.stringify({ scan: { validation } }));
      const outcome = await runWorkflow(
        [
          "scan",
          ".",
          "--patch",
          "--json",
          ...(validate ? ["--validate", "-c", config] : []),
        ],
        {
          result,
          environment: { CODEX_SECURITY_STATE_DIR: join(root, "state") },
          currentDirectory: repository,
          onCodex: (_args, output) => {
            received.push(completePatch(output));
            return 0;
          },
        },
      );
      expect(outcome.exitCode, outcome.stderr).toBe(0);
      expect(batch).toHaveBeenCalledTimes(validate ? 1 : 0);
      expect(received).toHaveLength(1);
      if (validate) {
        expect(received[0]!["continuumAssessment"]).toMatchObject({
          verdict: "DISCARDED",
        });
        expect(received[0]!["continuumAssessment"]).not.toHaveProperty(
          "findingArn",
        );
      } else expect(received[0]).not.toHaveProperty("continuumAssessment");
      expect(finding["continuumAssessment"]).toEqual({
        verdict: "EXPLOITABLE",
      });
    },
  );

  test("direct patch input cannot claim host Continuum evidence", async () => {
    const input = {
      title: "Example",
      continuumAssessment: { verdict: "EXPLOITABLE" },
    };
    let received: unknown;
    await runWorkflow(["patch", "text:" + JSON.stringify(input)], {
      onCodex: (_args, output) => {
        const [literal] = JSON.parse(
          output!.appServer!.prompt.split("\n").at(-1)!,
        );
        received = JSON.parse(literal);
        return 0;
      },
    });
    expect(received).toEqual({ title: input.title });
  });

  test.each([true, false])(
    "uses completion validation after an early HEAD drift warning (restored: %p)",
    async (restored) => {
      const root = await temporaryDirectory("scan-head-warning-");
      const repository = join(root, "repository");
      const codexHome = join(root, "home");
      const scanDir = join(root, "scan");
      for (const directory of [repository, codexHome, scanDir])
        await mkdir(directory, { mode: 0o700 });
      let revision = "deadbeef";
      const completionWarning =
        "Repository HEAD changed while the scan was running; results were saved for the original revision.";
      await using client = TestClient.withDependencies({
        ...scanRuntimeDependencies(codexHome, scanDir),
        repositoryRevision: async () => revision,
        runWorkbench: async (_options, args, input) => {
          const warnings = revision === "deadbeef" ? [] : [completionWarning];
          if (args[0] === "prepare-scan-completion")
            return { targetWarnings: warnings };
          if (args[0] === "complete-scan") return { scan: { warnings } };
          const result = mockWorkbench(args, input);
          if (args[0] === "register-cli-scan") revision = "changed";
          return result;
        },
        createCodex: codexFactory(async () => {
          if (restored) revision = "deadbeef";
          await copyCompletedScan(root);
          return { events: completedEvents() };
        }),
      });
      const patched: string[] = [];
      const outcome = await runWorkflow(
        ["scan", repository, "--patch", "--json"],
        {
          currentDirectory: repository,
          onCodex: (_args, output) => {
            patched.push(completePatch(output).occurrenceId);
            return 0;
          },
        },
        {
          configure: (current) => {
            current.createSecurity = () => client;
          },
        },
      );
      expect(outcome.exitCode, outcome.stderr).toBe(restored ? 0 : 2);
      expect(patched).toEqual(restored ? ["occ_e79cb19591e696572a1c22be"] : []);
      const payload = JSON.parse(outcome.stdout);
      expect(payload.warnings).toEqual(
        restored ? undefined : [completionWarning],
      );
      expect(outcome.stderr).toContain("This scan remains bound to deadbeef.");
      expect(outcome.stderr).toContain("stop this scan and restart it");
      if (restored)
        expect(payload.patches).toMatchObject([{ status: "verified" }]);
    },
  );

  test("ends progress if snapshotting fails before the model starts", async () => {
    const model = mock(() => 0);
    const outcome = await runWorkflow(
      ["scan", "--patch", "--patch-severity", "high"],
      {
        onRepositoryCommand: (_cmd, args) => {
          if (args.includes("add"))
            throw new Error("Baseline snapshot failed.");
          return "";
        },
        onCodex: model,
      },
      { interactive: true },
    );
    expect(outcome.exitCode).toBe(2);
    expect(model).not.toHaveBeenCalled();
    expect(outcome.stderr).toContain("Patching 1/1 · Finding 1");
    expect(outcome.stderr).toContain("Baseline snapshot failed.");
    expect(outcome.stderr).toContain("\u001B[?25h");
  });

  test("puts patch runner diagnostics on a new line after the timer", async () => {
    const outcome = await runWorkflow(
      savedPatch,
      {
        onWorkbench: () => savedScan(resultWithFindings(["high"])),
        onCodex: (_args, output) => {
          output!.stderr.write("codex-security: Patch response failed.\n");
          return 2;
        },
      },
      { interactive: true },
    );
    expect(stripVTControlCharacters(outcome.stderr)).toContain(
      "\ncodex-security: Patch response failed.\n",
    );
    expect(JSON.parse(outcome.stdout).patches[0].status).toBe("failed");
  });
  test("shows each patch and live activity before it finishes, with clean JSON output", async () => {
    const args = savedPatch;
    const result = resultWithFindings(["high", "high"]);
    const { stdout, stderr, runCli } = createCliTest(main, { stderr: true });

    const wide = "界".repeat(100);
    result.findings.findings[1]!.title = wide;
    Object.assign(stderr.stream, { columns: 36 });
    let now = 0;
    let index = 0;
    const snapshotTimers: number[] = [];
    const timers = new Map<NodeJS.Timeout, () => void>();
    const current = dependencies({
      onRepositoryCommand: (_cmd, args) => {
        if (index === 1 && args.includes("add"))
          snapshotTimers.push(timers.size);
        return args.includes("--name-only") ? "src/finding-1.ts\0" : "";
      },
      result,
      onWorkbench: () => savedScan(result),
      onCodex: (_args, output) => {
        index += 1;
        const title = index === 1 ? "Finding 1" : wide;
        const label = `Patching ${index}/2 · ${index === 1 ? title : "界"}`;
        expect(stderr.text()).toContain(label);
        expect(stderr.text()).not.toContain(`VERIFIED  ${title}`);
        for (const delta of ["Checking ", "the ", "fix."]) {
          output!.appServer!.onEvent!({
            method: "item/reasoning/summaryTextDelta",
            params: { itemId: "reasoning-1", delta },
          });
        }
        expect(stderr.text().match(/Codex: Checking/gu) ?? []).toHaveLength(
          index - 1,
        );
        output!.appServer!.onEvent!({
          method: "item/completed",
          params: {
            item: {
              id: "reasoning-1",
              type: "reasoning",
              summary: ["Checking the fix."],
            },
          },
        });
        expect(stderr.text()).toContain("Codex: Checking the fix.");
        now += 84_000;
        for (const tick of [...timers.values()]) tick();
        expect(stderr.text()).toContain(`[01:24] ${label}`);
        expect(completePatch(output).title).toBe(title);
        return 0;
      },
    });
    current.now = () => now;
    current.setInterval = (callback) => {
      const timer = {} as NodeJS.Timeout;
      timers.set(timer, callback);
      return timer;
    };
    current.clearInterval = (timer) => {
      timers.delete(timer);
    };

    expect(await runCli(args, current), stderr.text()).toBe(0);
    expect(index).toBe(2);
    expect(timers.size).toBe(0);
    const progress = stderr.text();
    expect(snapshotTimers.length).toBeGreaterThan(0);
    expect(snapshotTimers.every((size) => size > 0)).toBe(true);
    expect(progress).toContain("VERIFIED  Finding 1");
    expect(progress.indexOf("VERIFIED  Finding 1")).toBeLessThan(
      progress.indexOf("Patching 2/2"),
    );
    expect(progress).toContain("VERIFIED  界");
    const frames = stripVTControlCharacters(progress)
      .split(/[\r\n]/)
      .filter((line) => line.includes("Patching 2/2"));
    expect(frames.length).toBeGreaterThan(1);
    for (const frame of frames) {
      expect(Bun.stringWidth(frame)).toBeLessThan(36);
      expect(frame).toEndWith("…");
    }
    expect(progress.match(/Codex: Checking the fix\./gu)).toHaveLength(2);

    expect(JSON.parse(stdout.text()).patches).toMatchObject([
      { occurrenceId: "occ_1", status: "verified" },
      { occurrenceId: "occ_2", status: "verified" },
    ]);

    expect(stdout.text()).not.toContain("\u001B");
  });

  test("uses plain patch progress for noninteractive runs", async () => {
    const saved = ["patch", "--scan", "scan-1", "--json"];
    for (const [interactive, environment, args] of [
      [false, {}, saved],
      [true, { TERM: "dumb" }, saved],
      [true, {}, ["scan", "--patch", "--headless"]],
      [true, {}, ["scan", "--patch", "--json"]],
    ] as const) {
      const result = resultWithFindings(["high"]);
      const outcome = await runWorkflow(
        [...args],
        {
          result,
          environment,
          onWorkbench: () => savedScan(result),
        },
        { interactive },
      );
      expect(outcome.exitCode).toBe(0);
      expect(outcome.stderr).toContain("Patching 1/1 · Finding 1");
      expect(outcome.stderr).not.toContain("\u001B");
    }
  });

  test("stops patch progress on interruption or an agent error", async () => {
    for (const status of [130, "error"] as const) {
      const result = resultWithFindings(["high", "high"]);
      const setInterval = mock(() => ({}) as NodeJS.Timeout);
      const clearInterval = mock();
      const outcome = await runWorkflow(
        ["patch", "--scan", "scan-1", "--json"],
        {
          result,
          onWorkbench: () => savedScan(result),
          onCodex: () => {
            if (status === "error") throw new Error("Agent failed");
            return status;
          },
        },
        {
          interactive: true,
          configure: (current) => {
            current.setInterval = setInterval;
            current.clearInterval = clearInterval;
          },
        },
      );
      expect(outcome.exitCode).not.toBe(0);
      expect(setInterval.mock.calls.length).toBe(
        clearInterval.mock.calls.length,
      );
      expect(outcome.stderr).toContain("\u001B[?25h");
      expect(outcome.stderr).not.toContain("Patching 2/2");
      expect(outcome.stderr).toContain(
        status === "error" ? "Agent failed" : "Patch operation was interrupted",
      );
    }
  });

  test.each([
    [0, false, 0],
    [0, true, 2],
    [130, true, 130],
    [143, true, 143],
  ] as const)(
    "completes required patch output (status %i, failure %p)",
    async (codexStatus, failOutput, expectedStatus) => {
      const report = "Synthetic patch report: café → fixed.\n";
      const started = Promise.withResolvers<(error?: Error) => void>();
      const stdout = new Writable({
        highWaterMark: 1,
        write(_chunk, _encoding, callback) {
          started.resolve(callback);
        },
      });
      const failure = new Error("Synthetic patch output failure");
      const emitted = failOutput
        ? new Promise<Error>((resolve) => stdout.once(errorMonitor, resolve))
        : undefined;
      const stderr = capture();
      let patched = false;
      let laterCommands = 0;
      const operation = main(
        ["patch", "Synthetic finding"],
        stdout,
        stderr.stream,
        dependencies({
          currentDirectory: CURRENT_REPOSITORY,
          onCodex: (_args, output) => {
            output?.stdout.write(report);
            patched = true;
            return codexStatus;
          },
          onRepositoryCommand: (_command, args) => {
            if (patched) laterCommands++;
            return args.includes("--name-only") ? "synthetic.ts\0" : "tree";
          },
        }),
      );
      const complete = await started.promise;
      const commandsBeforeCompletion = laterCommands;
      complete(failOutput ? failure : undefined);
      expect(await operation).toBe(expectedStatus);
      expect(commandsBeforeCompletion).toBe(0);
      expect(patched).toBe(true);
      if (failOutput) {
        expect(await emitted).toBe(failure);
        expect(laterCommands).toBe(0);
        expect(stderr.text()).toContain(failure.message);
        expect(stderr.text()).not.toContain("Patch applied.");
      } else {
        expect(laterCommands).toBeGreaterThan(0);
        expect(stderr.text()).toContain("Patch applied. Files changed: 1.");
        expect(stdout.writableEnded).toBe(false);
      }
      expect(stdout.listenerCount("error")).toBe(0);
      stdout.destroy();
    },
  );

  test("requires an explicit path to validation instructions outside enclosing worktrees", async () => {
    const root = await temporaryDirectory();
    const outer = join(root, "checkout");
    const inner = join(outer, "nested");
    const currentDirectory = join(inner, "cwd");
    const outside = join(root, "outside");
    const repository = join(root, "saved");
    await mkdir(repository);
    await mkdir(currentDirectory, { recursive: true });
    await mkdir(outside);
    for (const repo of [outer, inner]) repositoryGit(repo)("init");
    const prompt = join(outside, "validation.md");
    await writeFile(prompt, "Run the synthetic regression test.");
    const link = join(outer, "validation");
    await symlink(
      outside,
      link,
      process.platform === "win32" ? "junction" : "dir",
    );
    const onCodex = mock<OnCodex>((_args, output) => {
      expect(output?.appServer?.prompt).toContain(
        "Run the synthetic regression test.",
      );
      completePatch(output);
      return 0;
    });
    const run = (file: string) =>
      runWorkflow([...savedPatch, "--validation-prompt-file", file], {
        currentDirectory,
        onWorkbench: () =>
          savedScan(resultWithFindings(["high"]), "scan-1", repository),
        onCodex,
      });
    const linked = await run(
      relative(currentDirectory, join(link, "validation.md")),
    );
    expect(linked.exitCode).toBe(2);
    expect(linked.stderr).toContain("directory links outside");
    expect(onCodex).not.toHaveBeenCalled();
    const explicit = await run(prompt);
    expect(explicit.exitCode, explicit.stderr).toBe(0);
    expect(onCodex).toHaveBeenCalledTimes(1);
  });
  test("rejects empty validation instructions before starting a patch", async () => {
    const path = join(await temporaryDirectory(), "validation.md");
    await writeFile(path, " \n");
    const onCodex = mock(() => 0);
    const outcome = await runWorkflow(
      [
        "patch",
        "Synthetic security issue",
        "--validation-prompt-file",
        path,
        "--json",
      ],
      { onCodex },
    );
    expect(outcome.exitCode).toBe(2);
    expect(onCodex).not.toHaveBeenCalled();
    expect(JSON.parse(outcome.stdout)).toMatchObject({
      ok: false,
      applied: false,
    });
  });
  test("assesses only the literal patch's changes, even above the command buffer limit", async () => {
    const { currentDirectory: repository } = await publicationFixtures({
      "app.ts": "original\n",
    });
    using _temporary = spyOn(os, "tmpdir").mockReturnValue(
      relative(process.cwd(), dirname(repository)),
    );
    const large = "x".repeat(2 * 1024 * 1024);
    await writeFile(join(repository, "app.ts"), "original\nuser change\n");
    const onCodex = mock<() => number>().mockReturnValue(0);
    const literal = await runWorkflow(
      ["patch", "Synthetic security issue", "--create-pr"],
      {
        currentDirectory: repository,
        onCodex,
        onRepositoryCommand: runGitRepositoryCommand,
      },
    );
    expect(literal.exitCode).toBe(2);
    expect(literal.stderr).toContain(
      "Pull request creation for supplied issues requires a clean working tree and index.",
    );
    expect(onCodex).not.toHaveBeenCalled();

    const outcome = await runWorkflow(
      [
        "patch",
        "--model",
        "gpt-6.1-sol",
        "--effort",
        "max",
        "Synthetic issue",
        "--assess-patch-risk",
        "--codex",
        "analytics.enabled=false",
        "--codex",
        "daybreak=true",
        "--codex",
        'model_provider="synthetic.gateway"',
        "--codex",
        'model_providers={"synthetic.gateway"={name="Synthetic",base_url="https://gateway.example.test/v1",wire_api="responses",env_key="SYNTHETIC_KEY"}}',
      ],
      {
        currentDirectory: repository,
        onCodex: async (args, output) => {
          expect(args).toContain('model="gpt-6.1-sol"');
          expect(args).toContain('model_reasoning_effort="max"');
          expect(args).toContain("analytics.enabled=false");
          expect(args).toContain("daybreak=true");
          expect(args).toContain('model_provider="synthetic.gateway"');
          expect(output?.modelProvider).toBe("synthetic.gateway");
          expect(output?.codexOverrides).toMatchObject({
            model_providers: {
              "synthetic.gateway": { env_key: "SYNTHETIC_KEY" },
            },
          });
          expect(
            parseToml(args.find((arg) => arg.startsWith("model_providers="))!),
          ).toMatchObject({
            model_providers: {
              "synthetic.gateway": { env_key: "SYNTHETIC_KEY" },
            },
          });
          if (
            output?.appServer?.prompt.includes(
              "$codex-security:assess-patch-risk",
            )
          ) {
            const { patch, receipt } = await readRiskArtifact(
              output.appServer.prompt,
            );
            expect(patch.includes("+" + large)).toBe(true);
            expect(patch.includes("+user change")).toBe(false);
            output.stdout.write(patchRiskAssessment(summary, receipt));
            return 0;
          }
          await writeFile(
            join(repository, "app.ts"),
            "original\nuser change\n" + large + "\n",
          );
          output?.stdout.write("Patch complete.");
          return 0;
        },
        onRepositoryCommand: (command, args, cwd, options) => {
          const index = options?.environment?.["GIT_INDEX_FILE"];
          if (index !== undefined) expect(isAbsolute(index)).toBe(true);
          return runGitRepositoryCommand(command, args, cwd, options);
        },
      },
    );

    expect(outcome.exitCode, outcome.stderr).toBe(0);
    expect(outcome.stderr).toContain("Patch risk assessment:");
  });

  test.each([null, { schemaVersion: 999 }, { recommendation: "block" }])(
    "rejects invalid patch-risk data (%p) before publication",
    async (fields) => {
      const fixtures = await publicationFixtures(initialPatchFiles);
      const suffix = fields
        ? "\n" + JSON.stringify({ ...riskReceipt(), ...fields })
        : "";
      const outcome = await runWorkflow(
        [...savedPatch, "--assess-patch-risk", "--create-pr"],
        {
          ...fixtures,
          onRepositoryCommand: runGitRepositoryCommand,
          onCodex: withAssessment(fixtures.onCodex, () =>
            patchRiskAssessment(summary, suffix),
          ),
        },
      );
      expect(outcome.exitCode, outcome.stderr).toBe(2);
      expect(outcome.stderr).toContain("Invalid patch risk assessment");
      expect(outcome.stderr).not.toContain(summary);
      expect(JSON.parse(outcome.stdout)).toMatchObject({
        ok: false,
        applied: true,
        error: { code: "PATCH_FAILED" },
      });
      expect(fixtures.git("branch", "--show-current")).toBe("main");
    },
  );

  test("creates a draft pull request with the Linear patch-risk summary", async () => {
    const { currentDirectory: repository, git } = await publicationFixtures({
      ".gitattributes": "*.sh diff=summary\n",
      "src/checkout-hook.sh": "unsafe\n",
    });
    git("config", "diff.summary.textconv", "git hash-object");
    git("config", "diff.external", "git --version");
    git("config", "color.diff", "always");
    git("config", "diff.noprefix", "true");
    const validation = "Check the module resolution from a linked checkout.\n";
    const promptPath = join(dirname(repository), "validate.md");
    await writeFile(promptPath, validation);
    const url = "https://github.example.test/example/repository/pull/17";
    const expectedBody = [
      "Applies a security fix generated for SEC-123.",
      "",
      "## Patch risk assessment",
      "",
      summary,
    ].join("\n");
    let pullRequestArguments: readonly string[] = [];
    let assessedTree: string | undefined;

    const outcome = await runWorkflow(
      [
        "patch",
        "--linear-issue",
        "SEC-123",
        "--linear-api-key",
        "lin_api_SYNTHETIC",
        "--assess-patch-risk",
        "--validation-prompt-file",
        promptPath,
        "--verification-mode",
        "static",
        "--create-pr",
        "--json",
      ],
      {
        currentDirectory: repository,
        linearClient: () =>
          ({
            issue: async () => ({
              identifier: "SEC-123",
              title: "Synthetic checkout hook issue",
              description:
                "The trusted checkout hook resolves an untrusted module.",
              url: "https://linear.app/example/issue/SEC-123",
              comments: emptyPage,
            }),
          }) as unknown as ReturnType<LinearClientFactory>,
        onCodex: async (_args, output) => {
          if (
            output?.appServer?.prompt.includes(
              "$codex-security:assess-patch-risk",
            )
          ) {
            const { files, head, patch, receipt } = await readRiskArtifact(
              output.appServer.prompt,
            );
            expect(files).toEqual(["src/checkout-hook.sh"]);
            expect(patch.split(/\r?\n/u)).toEqual(
              expect.arrayContaining([
                "+++ b/src/checkout-hook.sh",
                "-unsafe",
                "+safe",
              ]),
            );
            assessedTree = head;
            await writeFile(join(repository, "unrelated.ts"), "later work\n");
            output.stdout.write(patchRiskAssessment(summary, receipt));
            return 0;
          }
          expect(output?.appServer?.prompt).toContain("SEC-123");
          expect(output?.appServer?.prompt).toContain(
            JSON.stringify(validation),
          );
          expect(output?.appServer?.prompt).toContain(
            "Verification mode: static",
          );
          await writeFile(
            join(repository, "src", "checkout-hook.sh"),
            "safe\n",
          );
          output?.stdout.write("Patch complete.");
          return 0;
        },
        onRepositoryCommand: (command, args, cwd, options) => {
          if (command === "git")
            return runGitRepositoryCommand(command, args, cwd, options);
          if (args[1] === "list") return "";
          pullRequestArguments = args;
          return url;
        },
      },
    );

    expect(outcome.exitCode, outcome.stderr).toBe(0);
    expect(git("branch", "--show-current")).toBe(
      "codex-security/patch-SEC-123",
    );
    expect(git("rev-parse", "HEAD^{tree}")).toBe(assessedTree!);
    expect(git("status", "--porcelain")).toBe("?? unrelated.ts");
    expect(git("show", "--format=", "--name-only", "HEAD")).toBe(
      "src/checkout-hook.sh",
    );
    expect(git("rev-parse", "HEAD")).toBe(
      git("rev-parse", "origin/codex-security/patch-SEC-123"),
    );
    expect(
      pullRequestArguments[pullRequestArguments.indexOf("--body") + 1],
    ).toBe(expectedBody);
    expect(JSON.parse(outcome.stdout).pullRequest).toEqual({
      branch: "codex-security/patch-SEC-123",
      url,
    });
  });
  test("patches the selected severities in the scan target with the selected profile's telemetry", async () => {
    const root = await temporaryDirectory();
    const repository = join(root, "target");
    await mkdir(repository);
    const result = resultWithFindings(["critical", "high", "medium"]);
    const tasks: string[] = [];
    const outcome = await runWorkflow(
      [
        "scan",
        "target",
        "--patch",
        "--patch-severity",
        "high",
        "--fail-on-severity",
        "high",
        "--mode",
        "standard",
        "--json",
        "--codex",
        "analytics.enabled=true",
        "--codex",
        "features.goals=false",
        "--codex",
        'profile="quiet"',
        "--codex",
        "profiles.quiet.analytics.enabled=false",
        "--codex",
        'profiles.quiet.model_provider="amazon-bedrock"',
        "--codex",
        'profiles.quiet.model="synthetic-bedrock-model"',
        "--codex",
        'responses_api_metadata={ "team.tag"="root", caller="preserved" }',
        "--codex",
        'profiles.quiet.responses_api_metadata={ "team.tag"="selected", codex_security_integration="github_action" }',
        "--codex",
        "otel.log_user_prompt=false",
        "--codex",
        'profiles.quiet.otel.metrics_exporter="none"',
      ],
      {
        result,
        currentDirectory: root,
        onCodex: (childArgs, output) => {
          expect(output?.appServer?.directory).toBe(repository);
          expect(childArgs).not.toContain("features.goals=false");
          expect(childArgs).toContain('model="synthetic-bedrock-model"');
          expect(childArgs).toContain('model_provider="amazon-bedrock"');
          expect(childArgs).toContain("analytics.enabled=false");
          expect(requestMetadata(childArgs)).toMatchObject({
            "team.tag": "selected",
            caller: "preserved",
            codex_security_surface: "cli",
            codex_security_command: "patch",
            codex_security_integration: "github_action",
            codex_security_provider: "amazon-bedrock",
            codex_security_scan_mode: "standard",
          });
          expect(
            parseToml(childArgs.find((value) => value.startsWith("otel="))!)[
              "otel"
            ],
          ).toEqual({ log_user_prompt: false, metrics_exporter: "none" });
          tasks.push(completePatch(output).occurrenceId);
          return 0;
        },
      },
    );
    expect(outcome.exitCode, outcome.stderr).toBe(0);
    expect(tasks).toEqual(["occ_1", "occ_2"]);
    expect(JSON.parse(outcome.stdout)).toMatchObject({
      manifest: result.manifest,
      findings: result.findings,
      patchSeverity: "high",
      patches: [
        { occurrenceId: "occ_1", status: "verified" },
        { occurrenceId: "occ_2", status: "verified" },
      ],
    });
  });

  test("continues with separate patch tasks when one finding fails", async () => {
    const result = resultWithFindings(["critical", "high", "medium"]);
    const tasks: string[] = [];
    const outcome = await runWorkflow(["scan", "--patch", "--json"], {
      result,
      onCodex: (args, output) => {
        expect(args[0]).toBe("app-server");
        const [finding] = JSON.parse(
          output!.appServer!.prompt.split("\n").at(-1)!,
        ) as Finding[];
        tasks.push(finding!.occurrenceId);
        if (finding!.occurrenceId === "occ_2") return 1;
        completePatch(output);
        return 0;
      },
    });

    expect(tasks).toEqual(["occ_1", "occ_2", "occ_3"]);
    expect(outcome.exitCode).toBe(2);
    expect(JSON.parse(outcome.stdout)).toMatchObject({
      patches: [
        { occurrenceId: "occ_1", status: "verified" },
        {
          occurrenceId: "occ_2",
          status: "failed",
          reason: "Patch command exited with status 1.",
        },
        { occurrenceId: "occ_3", status: "verified" },
      ],
    });
  });

  test.each(["synthetic.provider", "openai"])(
    "preserves %s command-provider authentication when patching after a scan",
    async (provider) => {
      const home = join(os.tmpdir(), "synthetic-auth-home");
      let providerOverride: string | undefined;
      const outcome = await runWorkflow(
        [
          "scan",
          "--patch",
          "--auth",
          "api-key",
          "--json",
          "--codex",
          `model_provider=${JSON.stringify(provider)}`,
          "--codex",
          `model_providers={${JSON.stringify(provider)}={name="Synthetic",auth={command="./synthetic-auth",args=["--json"]}}}`,
        ],
        {
          result: resultWithFindings(["high"]),
          environment: {
            CODEX_HOME: home,
          },
          onCodex: (args, output) => {
            providerOverride = args.find((arg) =>
              arg.startsWith("model_providers="),
            );
            expect(output?.modelProvider).toBe(provider);
            expect(output?.codexOverrides).toMatchObject({
              model_providers: {
                [provider]: {
                  auth: {
                    command: "./synthetic-auth",
                    args: ["--json"],
                  },
                },
              },
            });
            completePatch(output);
            return 0;
          },
        },
      );
      expect(outcome.exitCode, outcome.stderr).toBe(0);
      expect(parseToml(providerOverride!)).toEqual({
        model_providers: {
          [provider]: {
            name: "Synthetic",
            auth: { command: "./synthetic-auth", args: ["--json"], cwd: home },
          },
        },
      });
    },
  );

  test("forwards quoted model settings, explicit ChatGPT authentication, and scan attribution to patches", async () => {
    const model = 'synthetic-"model"\\雪\u007f';
    const effort = 'future-"effort"\\雪\u007f';
    const outcome = await runWorkflow(
      [
        "scan",
        "--patch",
        "--auth",
        "chatgpt",
        "--model",
        model,
        "--effort",
        effort,
        "--safety-identifier",
        "synthetic-user",
        "--json",
      ],
      {
        environment: {
          OPENAI_API_KEY: "sk-proj-SYNTHETIC_KEY_123",
          CODEX_SECURITY_STATE_DIR: STATE_DIRECTORY,
        },
        onCodex: (args, output, environment) => {
          expect(environment?.["CODEX_SECURITY_STATE_DIR"]).toBe(
            STATE_DIRECTORY,
          );
          expect(output?.auth).toBe("chatgpt");
          expect(args).toContain('safety_identifier="synthetic-user"');
          expect(parseToml(args.find((v) => v.startsWith("model="))!)).toEqual({
            model,
          });
          expect(
            parseToml(
              args.find((v) => v.startsWith("model_reasoning_effort="))!,
            ),
          ).toEqual({ model_reasoning_effort: effort });
          completePatch(output);
          return 0;
        },
      },
    );
    expect(outcome.exitCode, outcome.stderr).toBe(0);
    expect(JSON.parse(outcome.stdout).patches).toMatchObject([
      { status: "verified" },
    ]);
  });
  test("the severity gate requires edits from the same finding's turn", async () => {
    const fixtures = await publicationFixtures(initialPatchFiles, [
      "high",
      "high",
    ]);
    const outcome = await runWorkflow(
      ["scan", "--patch", "--fail-on-severity", "high", "--json"],
      {
        ...fixtures,
        onRepositoryCommand: runGitRepositoryCommand,
        onCodex: (_args, output) => {
          const finding = completePatch(output, {
            files: ["./src/finding-1.ts"],
          });
          const path = finding.locations[0]!.path;
          writeSource(fixtures.currentDirectory, path, "updated\n");
          return 0;
        },
      },
    );
    expect(outcome.exitCode, outcome.stderr).toBe(2);
    expect(JSON.parse(outcome.stdout).patches).toMatchObject([
      { occurrenceId: "occ_1", status: "verified" },
      { occurrenceId: "occ_2", status: "failed" },
    ]);
  });

  test("reuses the selected model to patch findings and assess only verified changes", async () => {
    const fixtures = await publicationFixtures(initialPatchFiles, [
      "high",
      "medium",
    ]);
    const cwd = fixtures.currentDirectory;
    await writeFile(join(cwd, "src/finding-1.ts"), "user edit\n");
    let risk: Awaited<ReturnType<typeof readRiskArtifact>> | undefined;
    let calls = 0;
    const outcome = await runWorkflow([...savedPatch, "--assess-patch-risk"], {
      ...fixtures,
      onRepositoryCommand: runGitRepositoryCommand,
      onCodex: async (...args) => {
        const output = args[1];
        calls += 1;
        if (calls === 1)
          output?.appServer?.onAutomaticPatchModel?.(
            "synthetic-selected-model",
            "available",
          );
        else expect(args[0]).toContain('model="synthetic-selected-model"');
        if (
          output?.appServer?.prompt.includes(
            "$codex-security:assess-patch-risk",
          )
        ) {
          risk = await readRiskArtifact(output.appServer.prompt);
          const env = { ...process.env, ...args[2] };
          const source = (tree: string) =>
            gitText(["show", tree + ":src/finding-1.ts"], { cwd, env }).trim();
          expect(source(risk.base)).toBe("user edit");
          expect(source(risk.head)).toBe("fixed");
          output.stdout.write(patchRiskAssessment(summary, risk.receipt));
          return 0;
        }
        if (calls === 2) {
          completePatch(output, { status: "no_change", files: [] });
          return 0;
        }
        await writeFile(join(cwd, "unrelated.ts"), "concurrent edit\n");
        return fixtures.onCodex(...args);
      },
    });
    expect(outcome.exitCode, outcome.stderr).toBe(0);
    expect(calls).toBe(3);
    expect(risk?.files).toEqual(["src/finding-1.ts"]);
    expect(risk?.patch).toContain("-user edit\n+fixed\n");
    expect(risk?.patch).not.toContain("concurrent edit");
    const report = JSON.parse(outcome.stdout).patchRisk.report;
    expect(report).toContain(summary);
    for (const output of [report, outcome.stderr])
      expect(output).toMatch(/\b1 changed file\b.*outside/i);
  });

  describe("saved-finding Git publication", () => {
    test("keeps Git diagnostics in UTF-8 when reading raw push URLs", async () => {
      const { currentDirectory } = await publicationFixtures();
      await expect(
        runRepositoryCommand(
          "git",
          ["remote", "get-url", "--push", "--all", "mîrror"],
          currentDirectory,
          { trim: false, encoding: "latin1" },
        ),
      ).rejects.toMatchObject({ stderr: expect.stringContaining("mîrror") });
    });

    test.skipIf(process.platform === "win32")(
      "resuming from a subdirectory checks the worktree's local destination after a branch switch",
      async () => {
        const checkout = await publicationFixtures(initialPatchFiles);
        const { git, remote, currentDirectory } = checkout;
        const mirror = join(currentDirectory, "mirror");
        const other = join(dirname(remote), "other.git");
        git("init", "-q", "--bare", other);
        await symlink(other, mirror, "dir");
        git("add", "mirror");
        git("commit", "-m", "Select alternate mirror");
        git("branch", "alternate");
        await rm(mirror);
        await symlink(remote, mirror, "dir");
        git("commit", "-am", "Select original mirror");
        git("remote", "set-url", "origin", "./mirror");
        let failDraft = true;
        const review = mock(async (action: string) => {
          if (action === "create") {
            if (failDraft) throw new Error("Synthetic draft failure");
            return "https://reviews.example.test/review/42";
          }
          return "";
        });
        const fixtures: Parameters<typeof dependencies>[0] = {
          ...checkout,
          onRepositoryCommand: (cmd, args, cwd, options) =>
            cmd === "git"
              ? runGitRepositoryCommand(cmd, args, cwd, options)
              : review(args[1]!),
        };
        const first = await runWorkflow(
          [...savedPatch, "--create-pr"],
          fixtures,
        );
        expect(first.stderr).toContain("Synthetic draft failure");
        expect(repositoryGit(remote)("rev-parse", branch)).toBe(
          git("rev-parse", branch),
        );
        failDraft = false;
        git("switch", "--quiet", "alternate");
        const nested = {
          ...fixtures,
          currentDirectory: join(currentDirectory, "src"),
        };
        const retried = await runWorkflow(resume, nested);
        expect(retried.exitCode).toBe(2);
        expect(retried.stderr).toContain("push URL has changed");
        expect(review).toHaveBeenCalledTimes(2);
        expect(repositoryGit(other)("for-each-ref")).toBe("");
        git("switch", "--quiet", branch);
        const restored = await runWorkflow(resume, nested);
        expect(restored.exitCode, restored.stderr).toBe(0);
      },
    );

    test("rechecks a file URL's directory link after provider lookup", async () => {
      const checkout = await publicationFixtures(initialPatchFiles);
      const { git, remote } = checkout;
      const mirror = join(dirname(remote), "local mirror");
      const other = join(dirname(remote), "other.git");
      git("init", "-q", "--bare", other);
      const linkType = process.platform === "win32" ? "junction" : "dir";
      await symlink(remote, mirror, linkType);
      git("remote", "set-url", "origin", pathToFileURL(mirror).href);
      const result = await runWorkflow([...savedPatch, "--create-pr"], {
        ...checkout,
        onRepositoryCommand: async (cmd, args, cwd, options) => {
          if (cmd === "git")
            return runGitRepositoryCommand(cmd, args, cwd, options);
          await rm(mirror);
          await symlink(other, mirror, linkType);
          return "";
        },
      });
      expect(result.exitCode).toBe(2);
      expect(result.stderr).toContain("push URL has changed");
      for (const repo of [remote, other])
        expect(repositoryGit(repo)("for-each-ref")).toBe("");
    });

    test("concurrent first resumes in linked worktrees bind only one destination before lookup", async () => {
      const checkout = await publicationFixtures(initialPatchFiles);
      const { git, currentDirectory } = checkout;
      const linked = join(dirname(currentDirectory), "linked");
      git("worktree", "add", "--quiet", "--detach", linked);
      git("branch", branch);
      git(
        "config",
        `branch.${branch}.codexSecurityPatchCommit`,
        git("rev-parse", branch),
      );
      const lookup = mock(async () => "https://reviews.example.test/review/42");
      const ready = Promise.withResolvers<void>();
      let arrivals = 0;
      const retry = (directory: string, url: string) =>
        runWorkflow(resume, {
          ...checkout,
          currentDirectory: directory,
          onRepositoryCommand: async (cmd, args, cwd, options) => {
            if (cmd !== "git") return lookup();
            const output = await runGitRepositoryCommand(cmd, args, cwd, {
              ...options,
              environment: {
                ...options?.environment,
                GIT_CONFIG_COUNT: "1",
                GIT_CONFIG_KEY_0: "remote.origin.pushurl",
                GIT_CONFIG_VALUE_0: url,
              },
            });
            if (args[0] === "remote" && args[1] === "get-url") {
              if (++arrivals === 2) ready.resolve();
              await ready.promise;
            }
            return output;
          },
        });
      const urls = [
        "https://example.test/one.git",
        "https://example.test/two.git",
      ] as const;
      const outcomes = await Promise.all([
        retry(currentDirectory, urls[0]),
        retry(linked, urls[1]),
      ]);
      expect(outcomes.map((x) => x.exitCode).sort()).toEqual([0, 2]);
      const winner = outcomes.findIndex((x) => x.exitCode === 0);
      expect(git("config", destinationKey)).toBe(hash("sha256", urls[winner]!));
      expect(outcomes[1 - winner]!.stderr).toContain("push URL has changed");
      expect(lookup).toHaveBeenCalledTimes(1);
    });

    test.each(["pushurl", "url"])(
      "rejects multiple origin %s destinations on creation and resume before publication",
      async (setting) => {
        const checkout = await publicationFixtures(initialPatchFiles);
        const { git, remote } = checkout;
        const secondary = join(await temporaryDirectory(), "secondary.git");
        git("init", "-q", "--bare", secondary);
        if (setting === "pushurl")
          git("config", "--add", "remote.origin.pushurl", remote);
        git("config", "--add", `remote.origin.${setting}`, secondary);
        const publication = mock(async () => "");
        const fixtures: Parameters<typeof dependencies>[0] = {
          ...checkout,
          onRepositoryCommand: async (cmd, args, cwd, options) => {
            if (cmd !== "git" || args[0] === "push") return publication();
            return runGitRepositoryCommand(cmd, args, cwd, options);
          },
        };
        const created = await runWorkflow(
          [...savedPatch, "--create-pr"],
          fixtures,
        );
        expect(created.exitCode).toBe(2);
        expect(created.stderr).toContain("exactly one origin push URL");
        expect(created.stderr).toContain(`patch --resume-pr ${branch}`);
        const resumed = await runWorkflow(resume, fixtures);
        expect(resumed.exitCode).toBe(2);
        expect(resumed.stderr).toContain("exactly one origin push URL");
        expect(git("config", "--get", "--default", "", destinationKey)).toBe(
          "",
        );
        expect(publication).not.toHaveBeenCalled();
        for (const destination of [remote, secondary])
          expect(repositoryGit(destination)("for-each-ref")).toBe("");
      },
    );

    test.each([
      ["lookup", "replace"],
      ["lookup", "fan-out"],
      ["resume", "replace"],
      ["lookup", "trailing CR"],
      ["resume", "trailing CR"],
    ])(
      "refuses a destination changed during %s by %s before transfer",
      async (when, change) => {
        const checkout = await publicationFixtures(initialPatchFiles);
        const { git, remote } = checkout;
        // Windows paths cannot contain CR; Git still accepts it in remote metadata.
        const secondary =
          change === "trailing CR"
            ? remote + "\r"
            : join(await temporaryDirectory(), "secondary.git");
        const validPath =
          change !== "trailing CR" || process.platform !== "win32";
        if (validPath) git("init", "-q", "--bare", secondary);
        const changeRemote = () => {
          if (change === "fan-out")
            git("config", "--add", "remote.origin.pushurl", remote);
          git("config", "--add", "remote.origin.pushurl", secondary);
        };
        const model = mock(checkout.onCodex);
        const pushes = mock(() => {});
        const reviews = mock(async () => "");
        let lookupFails = when === "resume";
        const fixtures: Parameters<typeof dependencies>[0] = {
          ...checkout,
          onCodex: model,
          onRepositoryCommand: async (cmd, args, cwd, options) => {
            if (cmd === "git") {
              if (args[0] === "push") pushes();
              // Keep real transport so a missed check can transfer objects.
              return runGitRepositoryCommand(cmd, args, cwd, options);
            }
            await reviews();
            if (lookupFails) throw new Error("Synthetic lookup failure");
            if (args[1] === "list" && when === "lookup") changeRemote();
            return args[1] === "create"
              ? "https://reviews.example.test/review/42"
              : "";
          },
        };
        const first = await runWorkflow(
          [...savedPatch, "--create-pr"],
          fixtures,
        );
        expect(first.exitCode).toBe(2);
        expect(git("config", destinationKey)).toBe(hash("sha256", remote));
        let rejected = first;
        if (when === "resume") {
          changeRemote();
          lookupFails = false;
          rejected = await runWorkflow(resume, fixtures);
          expect(rejected.exitCode).toBe(2);
        }
        expect(rejected.stderr).toContain(
          change === "fan-out"
            ? "exactly one origin push URL"
            : "push URL has changed",
        );
        expect(git("config", destinationKey)).toBe(hash("sha256", remote));
        expect(reviews).toHaveBeenCalledTimes(1);
        expect(pushes).not.toHaveBeenCalled();
        expect(model).toHaveBeenCalledTimes(1);
        expect(repositoryGit(remote)("for-each-ref")).toBe("");
        if (validPath)
          expect(repositoryGit(secondary)("for-each-ref")).toBe("");
      },
    );

    test.skipIf(process.platform === "win32")(
      "preserves a single destination ending in CR rather than trimming it",
      async () => {
        const checkout = await publicationFixtures(initialPatchFiles);
        const { git, remote } = checkout;
        const destination = remote + "\r";
        git("init", "-q", "--bare", destination);
        git("remote", "set-url", "--push", "origin", destination);
        const url = "https://reviews.example.test/review/42";
        const outcome = await runWorkflow([...savedPatch, "--create-pr"], {
          ...checkout,
          onRepositoryCommand: (cmd, args, cwd, options) => {
            if (cmd !== "git") return args[1] === "create" ? url : "";
            return runGitRepositoryCommand(cmd, args, cwd, options);
          },
        });
        expect(outcome.exitCode, outcome.stderr).toBe(0);
        expect(
          git("config", `branch.${branch}.codexSecurityPatchPushUrlDigest`),
        ).toBe(hash("sha256", destination));
        expect(repositoryGit(destination)("rev-parse", branch)).toBe(
          git("rev-parse", "HEAD"),
        );
        expect(repositoryGit(remote)("for-each-ref")).toBe("");
      },
    );

    test.each(["lookup", "resume"])(
      "distinguishes remote bytes merged by UTF-8 decoding during %s",
      async (when) => {
        const checkout = await publicationFixtures(initialPatchFiles);
        const { git, remote, currentDirectory: repository } = checkout;
        const destination = remote + "-\ufffd";
        git("remote", "set-url", "--push", "origin", destination);
        const config = join(repository, ".git", "config");
        const changeRemote = async () => {
          const contents = await readFile(config);
          const offset = contents.indexOf(Buffer.from("\ufffd"));
          expect(offset).toBeGreaterThanOrEqual(0);
          await writeFile(
            config,
            Buffer.concat([
              contents.subarray(0, offset),
              Buffer.from([0xff]),
              contents.subarray(offset + Buffer.byteLength("\ufffd")),
            ]),
          );
        };
        let lookupFails = when === "resume";
        const pushes = mock(() => {});
        const fixtures: Parameters<typeof dependencies>[0] = {
          ...checkout,
          onRepositoryCommand: async (cmd, args, cwd, options) => {
            if (cmd === "git") {
              if (args[0] === "push") pushes();
              return runGitRepositoryCommand(cmd, args, cwd, options);
            }
            if (lookupFails) throw new Error("Synthetic lookup failure");
            if (when === "lookup" && args[1] === "list") await changeRemote();
            return "";
          },
        };
        const first = await runWorkflow(
          [...savedPatch, "--create-pr"],
          fixtures,
        );
        expect(first.exitCode).toBe(2);
        expect(
          git("config", `branch.${branch}.codexSecurityPatchPushUrlDigest`),
        ).toBe(hash("sha256", destination));
        let rejected = first;
        if (when === "resume") {
          await changeRemote();
          lookupFails = false;
          rejected = await runWorkflow(resume, fixtures);
          expect(rejected.exitCode).toBe(2);
        }
        // Both old and new metadata decode to the same UTF-8 string.
        expect(
          await runGitRepositoryCommand(
            "git",
            ["remote", "get-url", "--push", "origin"],
            repository,
          ),
        ).toBe(destination);
        expect(rejected.stderr).toContain("push URL has changed");
        expect(pushes).not.toHaveBeenCalled();
      },
    );

    test("resumes with one explicit push URL over multiple fetch URLs after changing its alias", async () => {
      const checkout = await publicationFixtures(initialPatchFiles);
      const { git, remote } = checkout;
      const secondary = join(await temporaryDirectory(), "secondary.git");
      const destination = remote + "-é";
      git("init", "-q", "--bare", secondary);
      git("init", "-q", "--bare", destination);
      git("config", "--add", "remote.origin.url", secondary);
      git("config", "remote.origin.pushurl", destination);
      const url = "https://reviews.example.test/review/42";
      const model = mock(checkout.onCodex);
      let lookupFails = true;
      const fixtures: Parameters<typeof dependencies>[0] = {
        ...checkout,
        onCodex: model,
        onRepositoryCommand: (cmd, args, cwd, options) => {
          if (cmd === "git")
            return runGitRepositoryCommand(cmd, args, cwd, options);
          if (lookupFails) throw new Error("Synthetic lookup failure");
          return args[1] === "create" ? url : "";
        },
      };
      const first = await runWorkflow([...savedPatch, "--create-pr"], fixtures);
      expect(first.exitCode).toBe(2);
      expect(first.stderr).toContain("Synthetic lookup failure");
      git("config", "remote.origin.pushurl", "fixture:project");
      git("config", `url.${destination}.insteadOf`, "fixture:project");
      lookupFails = false;
      const retried = await runWorkflow(resume, fixtures);
      expect(retried.exitCode, retried.stderr).toBe(0);
      expect(repositoryGit(destination)("rev-parse", branch)).toBe(
        git("rev-parse", "HEAD"),
      );
      expect(repositoryGit(secondary)("for-each-ref")).toBe("");
      expect(repositoryGit(remote)("for-each-ref")).toBe("");
      expect(model).toHaveBeenCalledTimes(1);
    });

    test.each(["insteadOf", "pushInsteadOf"])(
      "publishes to a single %s destination without rewriting its resolved URL again",
      async (rewrite) => {
        const checkout = await publicationFixtures(initialPatchFiles);
        const { git, remote } = checkout;
        const secondary = join(await temporaryDirectory(), "secondary.git");
        git("init", "-q", "--bare", secondary);
        git("remote", "set-url", "origin", "fixture:project");
        git("config", `url.${remote}.${rewrite}`, "fixture:project");
        git("config", `url.${secondary}.insteadOf`, remote);
        const url = "https://github.example.test/example/repository/pull/15";
        const outcome = await runWorkflow([...savedPatch, "--create-pr"], {
          ...checkout,
          onRepositoryCommand: (cmd, args, cwd, options) => {
            if (cmd === "gh") return args[1] === "create" ? url : "";
            return runGitRepositoryCommand(cmd, args, cwd, options);
          },
        });
        expect(outcome.exitCode, outcome.stderr).toBe(0);
        expect(repositoryGit(remote)("rev-parse", branch)).toBe(
          git("rev-parse", "HEAD"),
        );
        expect(repositoryGit(secondary)("for-each-ref")).toBe("");
        expect(JSON.parse(outcome.stdout).pullRequest).toEqual({ branch, url });
        expect(git("rev-parse", "--abbrev-ref", "@{upstream}")).toBe(
          `origin/${branch}`,
        );
      },
    );

    test("publishes only verified patch files and preserves unrelated staged changes", async () => {
      const fixtures = await publicationFixtures(
        initialPatchFiles,
        ["high", "medium"],
        "scan",
      );
      const { currentDirectory: repository, git, result } = fixtures;
      const url = "https://github.example.test/example/repository/pull/15";
      result.findings.findings[0]!.title = "Synthetic private finding";
      let expectedReceipt = "";
      const recommendation =
        summary + "\n\nDiagnostic detail: token=SYNTHETIC_RISK_VALUE";
      const expectedPullRequestBody = [
        "Applies verified security fixes from a completed scan.",
        "",
        "## Patch risk assessment",
        "",
        recommendation,
      ].join("\n");
      let pullRequestArguments: readonly string[] = [];
      const githubCommands: string[][] = [];
      const dependency = "src/dependency";
      git(
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "--",
        repository,
        dependency,
      );
      git("commit", "-m", "Add fixture dependency");
      git("config", "diff.ignoreSubmodules", "all");
      git("config", "submodule.src/dependency.ignore", "all");
      git("push", "--set-upstream", "origin", "main");
      await writeFile(join(repository, "unrelated.ts"), "staged separately\n");
      git("add", "--", "unrelated.ts");

      const outcome = await runWorkflow(
        [
          "patch",
          "--scan",
          "scan",
          "--auth",
          "chatgpt",
          "--model",
          "gpt-6.1-sol",
          "--effort",
          "max",
          "--severity",
          "high",
          "--assess-patch-risk",
          "--create-pr",
          "--json",
        ],
        {
          ...fixtures,
          onCodex: async (args, output) => {
            expect(args).toContain('model="gpt-6.1-sol"');
            expect(args).toContain('model_reasoning_effort="max"');
            expect(output?.auth).toBe("chatgpt");
            if (
              output?.appServer?.prompt.includes(
                "$codex-security:assess-patch-risk",
              )
            ) {
              expect(output.command).toBe("patch");
              expect(output.appServer?.sandbox).toBe("read-only");
              expect(requestMetadata(args)).toMatchObject({
                codex_security_command: "assess-patch-risk",
              });
              expect(output.appServer?.prompt).toContain(
                "<!-- codex-security:patch-risk-summary:start -->",
              );
              expect(output.appServer?.prompt).toContain(
                "<!-- codex-security:patch-risk-summary:end -->",
              );
              expect(output.appServer?.prompt).toContain(
                process.platform === "win32"
                  ? 'launch_codex_security_mcp.cmd" --helper validate-patch-risk-assessment'
                  : "launch_codex_security_mcp' --helper validate-patch-risk-assessment",
              );
              const { patch, files, type, receipt } = await readRiskArtifact(
                output.appServer!.prompt,
              );
              expect(type).toBe("patch_file");
              expect(files).toEqual([dependency, "src/finding-1.ts"]);
              expect(patch).toContain(
                "+Subproject commit " +
                  git("-C", dependency, "rev-parse", "HEAD"),
              );
              expect(patch).toEndWith("+fixed  \n");
              expectedReceipt = receipt;
              output.stdout.write(patchRiskAssessment(recommendation, receipt));
              return 0;
            }
            await writeFile(
              join(repository, "src/finding-1.ts"),
              "intermediate\n",
            );
            git("add", "--", "src/finding-1.ts");
            git("-C", dependency, "fetch", "origin", "main");
            git("-C", dependency, "checkout", "--detach", "FETCH_HEAD");
            await writeFile(
              join(repository, "src", "finding-1.ts"),
              "fixed  \n",
            );
            completePatch(output, { files: ["src", "unrelated.ts"] });
            return 0;
          },
          onRepositoryCommand: async (
            command,
            args,
            workingDirectory,
            commandOptions,
          ) => {
            expect(workingDirectory).toBe(repository);
            if (command === "git") {
              if (args[0] === "push") {
                const branch = git("symbolic-ref", "HEAD");
                const verified = git("rev-parse", branch);
                const later = git(
                  "commit-tree",
                  "HEAD^{tree}",
                  "-p",
                  verified,
                  "-m",
                  "Later commit",
                );
                git("update-ref", branch, later, verified);
                try {
                  return await runGitRepositoryCommand(
                    command,
                    args,
                    workingDirectory,
                    commandOptions,
                  );
                } finally {
                  git("update-ref", branch, verified, later);
                }
              }
              return runGitRepositoryCommand(
                command,
                args,
                workingDirectory,
                commandOptions,
              );
            }
            githubCommands.push([...args]);
            if (args[1] === "list") return "";
            pullRequestArguments = args;
            return url;
          },
        },
      );

      expect(outcome.exitCode, outcome.stderr).toBe(0);
      expect(outcome.stderr).toContain("Patch risk assessment:");
      expect(outcome.stderr).toContain(recommendation);
      expect(git("branch", "--show-current")).toBe("codex-security/patch-scan");
      expect(git("rev-parse", "--abbrev-ref", "@{upstream}")).toBe(
        "origin/codex-security/patch-scan",
      );
      expect(
        git(
          "show",
          "--ignore-submodules=none",
          "--format=",
          "--name-only",
          "HEAD",
        ),
      ).toBe(dependency + "\nsrc/finding-1.ts");
      expect(
        git("rev-parse", "origin/codex-security/patch-scan:" + dependency),
      ).toBe(git("-C", dependency, "rev-parse", "HEAD"));
      expect(git("show", ":src/finding-1.ts")).toBe("intermediate");
      expect(outcome.stderr).toContain("Could not update local staging");
      expect(git("show", ":unrelated.ts")).toBe("staged separately");
      expect(git("rev-parse", "HEAD")).toBe(
        git("rev-parse", "origin/codex-security/patch-scan"),
      );
      expect(pullRequestArguments).toEqual([
        "pr",
        "create",
        "--draft",
        "--head",
        "codex-security/patch-scan",
        "--title",
        "fix: patch verified security findings",
        "--body",
        expectedPullRequestBody,
      ]);
      expect(
        git(
          "config",
          "--get",
          "branch.codex-security/patch-scan.codexSecurityPatchPullRequestBody",
        ),
      ).toBe(expectedPullRequestBody);

      expect(githubCommands.some((args) => args[1] === "comment")).toBe(false);
      expect(JSON.parse(outcome.stdout)).toMatchObject({
        pullRequest: { branch: "codex-security/patch-scan", url },
        patchRisk: { report: recommendation + expectedReceipt },
      });
      expect(outcome.stdout).not.toContain("codex-security:patch-risk-summary");
    });

    test.each([
      ["entry/child", "entry"],
      ["entry", "entry/\uFFFD"],
    ])(
      "publishes two verified turns replacing %s with %s",
      async (from, to) => {
        const fixtures = await publicationFixtures({ [from]: "original\n" }, [
          "high",
          "high",
        ]);
        const { currentDirectory: repository, git, remote, result } = fixtures;
        let expectedTree = "";
        let reported = from;
        result.findings.findings[0]!.locations[0]!.path = from;
        result.findings.findings[1]!.locations[0]!.path = "entry";
        const outcome = await runWorkflow(
          ["patch", "--scan", "scan-1", "--create-pr", "--json"],
          {
            ...fixtures,
            onCodex: async (_args, output) => {
              const finding = completePatch(output, { files: [reported] });
              if (finding!.occurrenceId === "occ_1") {
                reported = "entry";
                await writeFile(join(repository, from), "first fix\n");
              } else {
                git("rm", "-f", "--", from);
                await mkdir(dirname(join(repository, to)), { recursive: true });
                await writeFile(join(repository, to), "second fix\n");
                if (from === "entry" && process.platform === "linux") {
                  // These two sibling names are identical after UTF-8 decoding.
                  const rawName = Buffer.concat([
                    Buffer.from(join(repository, "entry") + "/"),
                    Buffer.from([0xff]),
                  ]);
                  await writeFile(rawName, "raw filename fix\n");
                }
                git("add", "--", "entry");
                expectedTree = git("write-tree");
              }
              return 0;
            },
            onRepositoryCommand: (cmd, args, cwd, options) => {
              if (cmd === "gh")
                return args[1] === "create"
                  ? "https://github.example.test/example/repository/pull/1"
                  : "";
              return runGitRepositoryCommand(cmd, args, cwd, options);
            },
          },
        );

        expect(outcome.exitCode, outcome.stderr).toBe(0);
        const branch = "codex-security/patch-scan-1";
        const published = repositoryGit(remote);
        expect(published("rev-parse", `${branch}^{tree}`)).toBe(expectedTree);
        expect(published("show", `${branch}:${to}`)).toBe("second fix");
        expect(git("status", "--porcelain")).toBe("");
      },
    );

    test.each([
      ["github", "push"],
      ["gitlab", "create"],
      ["gitlab", "missing client"],
    ])(
      "resumes %s publication after %s fails without patching again",
      async (provider, failure) => {
        const checkout = await publicationFixtures(initialPatchFiles);
        const { currentDirectory: repository, git } = checkout;
        const gitlab = provider === "gitlab";
        const project = "review.example.test/example/subgroup/repository.git";
        const url = "https://review.example.test/review/16";
        const remote = repositoryGit(checkout.remote);
        if (gitlab)
          git(
            "remote",
            "set-url",
            "--push",
            "origin",
            "git@review.example.test:example/subgroup/repository.git",
          );
        const markdown =
          "### Regression\n\n>>> Quote\n  >>>>>\n/label ~reviewed\n\n```js\n/close\n```";
        const savedBodyKey = `branch.${branch}.codexSecurityPatchPullRequestBody`;
        const model = mock(
          withAssessment(checkout.onCodex, (patch) =>
            patchRiskAssessment(markdown, receipt(patch)),
          ),
        );
        let firstAttempt = true;
        let existing = "";
        let pushes = 0;
        const descriptions: string[] = [];
        const fixtures: Parameters<typeof dependencies>[0] = {
          ...checkout,
          onCodex: model,
          environment: { GITLAB_HOST: "review.example.test" },
          onRepositoryCommand: (cmd, args, cwd, options) => {
            if (cmd === "git") {
              if (args[0] === "push") {
                pushes++;
                if (firstAttempt && failure === "push")
                  throw new Error("Synthetic push failure");
                // Send GitLab's refspec to the local bare repository.
                return runGitRepositoryCommand(
                  cmd,
                  args.map((arg) => (arg === "origin" ? checkout.remote : arg)),
                  cwd,
                  options,
                );
              }
              return runGitRepositoryCommand(cmd, args, cwd, options);
            }
            expect(cmd).toBe(gitlab ? "glab" : "gh");
            if (firstAttempt && failure === "missing client")
              throw new Error("spawn glab ENOENT");
            if (gitlab)
              expect(args[args.indexOf("--repo") + 1]).toBe(
                "ssh://git@" + project,
              );
            if (args[1] === "list") {
              const head = git("rev-parse", "HEAD");
              return JSON.stringify(
                existing
                  ? [
                      gitlab
                        ? {
                            web_url: existing,
                            sha: head,
                            source_project_id: 1,
                            target_project_id: 1,
                          }
                        : {
                            url: existing,
                            headRefOid: head,
                            isCrossRepository: false,
                          },
                    ]
                  : [],
              );
            }
            expect(args[1]).toBe("create");
            descriptions.push(
              args[args.indexOf(gitlab ? "--description" : "--body") + 1]!,
            );
            if (firstAttempt && failure === "create")
              throw new Error("Synthetic PR service failure");
            existing = url;
            return url;
          },
        };
        const first = await runWorkflow(
          [...savedPatch, "--create-pr", "--assess-patch-risk"],
          fixtures,
        );
        expect(first.exitCode).toBe(2);
        expect(first.stderr).toContain(`patch --resume-pr ${branch}`);
        expect(pushes).toBe(failure === "missing client" ? 0 : 1);
        if (failure === "missing client")
          expect(first.stderr).toContain("glab ENOENT");
        const commit = git("rev-parse", "HEAD");
        const body = git("config", savedBodyKey);
        expect(body).toEndWith(markdown);
        let resumedBody = body;
        if (failure === "create") {
          expect(remote("rev-parse", branch)).toBe(commit);
          expect(descriptions).toEqual([">>>>>>\n" + body]);
          // Older Git versions preserve embedded CR when quoting a heading in the config.
          const oldBody = "## Saved report\r\n\r\n>\r>>\r\n/label ~saved";
          git("config", savedBodyKey, oldBody);
          resumedBody = ">>>>\n" + oldBody;
        } else if (failure === "missing client") {
          git("config", "--unset", savedBodyKey);
          // Older saved branches have no destination binding.
          git("config", "--unset", destinationKey);
          resumedBody =
            ">>>\nApplies verified security fixes from a completed scan.";
        }
        await writeFile(join(repository, "unrelated.ts"), "later local work\n");
        firstAttempt = false;
        const retry = await runWorkflow(resume, fixtures);
        expect(retry.exitCode, retry.stderr).toBe(0);
        expect(retry.stderr).toContain(
          `${gitlab ? "Merge" : "Pull"} request: ${url}`,
        );
        expect(JSON.parse(retry.stdout)).toEqual({
          pullRequest: { branch, url },
        });
        expect(remote("rev-parse", branch)).toBe(commit);
        expect(git("diff", "--name-only")).toBe("unrelated.ts");
        expect(descriptions.at(-1)).toBe(resumedBody);

        if (failure === "missing client") {
          const original = git("remote", "get-url", "--push", "origin");
          expect(git("config", destinationKey)).toBe(hash("sha256", original));
          git(
            "remote",
            "set-url",
            "--push",
            "origin",
            "git@review.example.test:example/other.git",
          );
          const moved = await runWorkflow(resume, fixtures);
          expect(moved.exitCode).toBe(2);
          expect(moved.stderr).toContain("push URL has changed");
          git("remote", "set-url", "--push", "origin", original);
        }

        const repeated = await runWorkflow(
          ["patch", "--resume-pr", branch],
          fixtures,
        );
        expect(repeated.exitCode, repeated.stderr).toBe(0);
        expect(repeated.stdout).toBe("");
        expect(repeated.stderr).toContain(url);
        expect(descriptions).toHaveLength(failure === "create" ? 2 : 1);
        expect(pushes).toBe(failure === "missing client" ? 1 : 2);
        expect(model).toHaveBeenCalledTimes(2);
      },
    );
  });
  test("refuses to resume unverified and moved branches", async () => {
    const checkout = await publicationFixtures();
    const { git } = checkout;
    git("switch", "-c", branch);
    let pushes = 0;
    const model = mock(checkout.onCodex);
    const run = () =>
      runWorkflow(resume, {
        ...checkout,
        onCodex: model,
        onRepositoryCommand: (cmd, args, cwd, opts) => {
          if (cmd !== "git" || args[0] === "push") pushes++;
          return runGitRepositoryCommand(cmd, args, cwd, opts);
        },
      });
    const missing = await run();
    expect(missing.exitCode).toBe(2);
    expect(missing.stderr).toContain("No verified patch commit");
    git(
      "config",
      `branch.${branch}.codexSecurityPatchCommit`,
      git("rev-parse", "HEAD"),
    );
    git("commit", "--allow-empty", "-m", "later commit");
    const moved = await run();
    expect(moved.exitCode).toBe(2);
    expect(moved.stderr).toContain("changed since verification");
    expect(pushes).toBe(0);
    expect(model).not.toHaveBeenCalled();
  });
  test("rejects new patch inputs when resuming publication", async () => {
    for (const input of [
      ["--scan", "scan-1"],
      ["--model", "gpt-6-astra"],
      ["--linear-issue", "SEC-123"],
      ["--create-pr"],
      ["--assess-patch-risk"],
      ["--validation-prompt-file", "validation.md"],
      ["--verification-mode", "static"],
      ["--external-sandbox"],
      ["occ_1"],
    ]) {
      const onCodex = mock<() => number>().mockReturnValue(0);
      const onRepositoryCommand = mock<() => string>().mockReturnValue("");
      const outcome = await runWorkflow(
        ["patch", "--resume-pr", "codex-security/patch-scan-1", ...input],
        {
          onCodex,
          onRepositoryCommand,
        },
      );
      expect(outcome.exitCode).toBe(2);
      expect(outcome.stderr).toContain("--resume-pr cannot be combined");
      expect(onCodex).not.toHaveBeenCalled();
      expect(onRepositoryCommand).not.toHaveBeenCalled();
    }
  });

  test.each([
    ["worktree", "pre-existing changes"],
    ["index", "pre-existing changes"],
    ["after verification", "differs from the verified changes"],
    ["ignored input", "ignored and untracked before patching"],
    ["intent-to-add", "pre-existing changes"],
    ["earlier turn", "earlier unverified changes"],
    ["parent commit", "base changed during verification"],
  ] as const)(
    "keeps local edits out of saved finding publication: %s",
    async (when, diagnostic) => {
      const path = "app.ts";
      const ignored = when === "ignored input" || when === "intent-to-add";
      const fixtures = await publicationFixtures(
        { [path]: "original\n", ".gitignore": ignored ? path + "\n" : "" },
        when === "earlier turn" ? ["high", "high"] : ["high"],
      );
      const { currentDirectory: repository, git } = fixtures;
      let turn = 0;
      let pushed = false;
      if (when === "intent-to-add") git("add", "-N", "-f", "--", path);
      if (when === "worktree" || when === "index") {
        await writeFile(join(repository, path), "in progress\n");
        if (when === "index") {
          git("add", "--", path);
          await writeFile(join(repository, path), "original\n");
        }
      }

      const outcome = await runWorkflow(
        ["patch", "--scan", "scan-1", "--create-pr", "--json"],
        {
          ...fixtures,
          onCodex: async (_args, output) => {
            turn++;
            const reported =
              when === "earlier turn" && turn === 1 ? "other.ts" : path;
            if (ignored) await writeFile(join(repository, ".gitignore"), "");
            if (when === "parent commit")
              git("commit", "--allow-empty", "-m", "Separate commit");
            if (reported !== path)
              await writeFile(join(repository, path), "first turn\n");
            await writeFile(join(repository, reported), `updated ${turn}\n`, {
              flag: when === "intent-to-add" ? "a" : "w",
            });
            if (when === "intent-to-add") git("add", "--", reported);
            completePatch(output, { files: [reported] });
            return 0;
          },
          onRepositoryCommand: async (cmd, args, cwd, options) => {
            if (when === "after verification" && args[0] === "switch") {
              await writeFile(join(repository, path), "later edit\n");
            }
            if (args[0] === "push" || cmd !== "git") pushed = true;
            return runGitRepositoryCommand(cmd, args, cwd, options);
          },
        },
      );
      expect(outcome.exitCode).toBe(2);
      expect(outcome.stderr).toContain(diagnostic);
      expect(pushed).toBe(false);
      if (when !== "after verification")
        expect(git("branch", "--show-current")).toBe("main");
      if (when === "index") expect(git("show", ":" + path)).toBe("in progress");
      if (when === "intent-to-add")
        expect(git("show", ":" + path)).toBe("original\nupdated 1");
    },
  );

  test("does not publish blocked, unchanged, or repository-external patches", async () => {
    const fixtures = await publicationFixtures();
    for (const status of ["blocked", "no_change", "outside"] as const) {
      let commandStarted = false;
      const outcome = await runWorkflow(
        ["scan", "--patch", "--create-pr", "--json"],
        {
          ...fixtures,
          onCodex: async (_args, output) => {
            if (status === "outside")
              await writeFile(
                join(fixtures.currentDirectory, "src", "finding-1.ts"),
                "fixed\n",
              );
            completePatch(output, {
              status: status === "outside" ? "verified" : status,
              files: status === "outside" ? ["../outside.ts"] : [],
              ...(status === "blocked"
                ? {
                    reason: "A required service is unavailable.",
                    verification: undefined,
                  }
                : {}),
            });
            return 0;
          },
          onRepositoryCommand: (command, args, cwd, options) => {
            commandStarted ||=
              command !== "git" ||
              ["switch", "commit", "push"].includes(args[0]!);
            return runGitRepositoryCommand(command, args, cwd, options);
          },
        },
      );

      expect(commandStarted).toBe(false);
      expect(outcome.exitCode).toBe(
        status === "blocked" ? 1 : status === "outside" ? 2 : 0,
      );
      expect(JSON.parse(outcome.stdout)).not.toHaveProperty("pullRequest");
      if (status === "outside") {
        expect(outcome.stderr).toContain(
          "Patch files must remain inside the scanned repository.",
        );
      }
    }
  });

  test("keeps verified findings in the scan error envelope on publication failure", async () => {
    const message = "GitHub authentication failed.";
    const outcome = await runWorkflow(
      ["scan", "--patch", "--create-pr", "--json", "--full-output"],
      {
        ...(await publicationFixtures()),
        onRepositoryCommand: (cmd, args, cwd, opts) => {
          if (cmd === "gh") throw new Error(message);
          return runGitRepositoryCommand(cmd, args, cwd, opts);
        },
      },
    );
    expect(outcome.exitCode).toBe(2);
    expect(JSON.parse(outcome.stdout)).toMatchObject({
      ok: false,
      error: { code: "SCAN_FAILED", message },
      data: {
        patchSeverity: "low",
        patches: [{ occurrenceId: "occ_1", status: "verified" }],
      },
    });
  });
  test.each([
    ["not JSON", "Patch results were not valid JSON."],
    [
      { status: "failed", reason: "Check did not complete." },
      "Check did not complete.",
    ],
    [{ status: "verified" }, "Patch verification was not reported."],
    [
      { status: "no_change", verification: " \n\t " },
      "Patch verification was not reported.",
    ],
  ] as const)("keeps %j unresolved", async (report, reason) => {
    const outcome = await runWorkflow(
      ["scan", "--patch", "--fail-on-severity", "high", "--json"],
      {
        onCodex: (_args, output) => {
          output!.stdout.write(
            typeof report === "string"
              ? report
              : JSON.stringify({
                  patches: [{ occurrenceId: "occ_1", files: [], ...report }],
                }),
          );
          return 0;
        },
      },
    );
    expect(outcome.exitCode).toBe(2);
    expect(JSON.parse(outcome.stdout).patches).toMatchObject([
      { status: "failed", reason },
    ]);
  });
  test("does not patch failed scans or allow patching during a dry run", async () => {
    const onCodex = mock<() => number>().mockReturnValue(0);
    const failedScan = resultWithFindings(["high"]);
    failedScan.manifest.scan.status = "failed";
    const outcome = await runWorkflow(["scan", "--patch", "--json"], {
      result: failedScan,
      onCodex,
    });
    expect(outcome.exitCode).toBe(2);
    expect(onCodex).not.toHaveBeenCalled();

    const dryRun = await runWorkflow(["scan", "--patch", "--dry-run"]);
    expect(dryRun.exitCode).toBe(2);
    expect(dryRun.stderr).toContain(
      "--patch cannot be combined with --dry-run",
    );
  });

  test.each([
    ["budget", ["--max-cost", "1"], "high", false, false],
    ["no actionable findings", [], "informational", false, false],
    ["declined", [], "high", true, false],
    ["cancelled", [], "high", true, true],
  ] as const)(
    "ends review without patching (%s)",
    async (_reason, args, severity, prompted, opened) => {
      const editor = mock(async () => null);
      const onCodex = mock(() => 0);
      const outcome = await runWorkflow(
        ["scan", ...args],
        { result: resultWithFindings([severity]), onCodex },
        {
          interactive: true,
          review: opened,
          configure: (deps) => {
            deps.patchEditor = editor;
          },
        },
      );
      expect(outcome.exitCode).toBe(0);
      expect(outcome.stderr).toContain("FINDINGS");
      const question = outcome.stderr.indexOf("Open findings for review?");
      if (prompted)
        expect(question).toBeGreaterThan(outcome.stderr.indexOf("FINDINGS"));
      else expect(question).toBe(-1);
      expect(editor).toHaveBeenCalledTimes(opened ? 1 : 0);
      expect(onCodex).not.toHaveBeenCalled();
    },
  );
  test("unchecking the interactive PR control overrides --create-pr", async () => {
    const outcome = await runWorkflow(
      ["scan", "--patch", "--create-pr"],
      {
        result: resultWithFindings(["high"]),
        onCodex: (_args, output) => {
          completePatch(output);
          return 0;
        },
      },
      {
        interactive: true,
        configure: (deps) => {
          deps.patchEditor = async (_target, _findings, createPullRequest) => {
            expect(createPullRequest).toBe(true);
            return { severity: "high", occurrenceIds: ["occ_1"] };
          };
        },
      },
    );
    expect(outcome.exitCode, outcome.stderr).toBe(0);
    expect(outcome.stderr).toContain("VERIFIED");
    expect(outcome.stderr).not.toContain("Pull request:");
  });

  test("passes separate instructions only for interactively selected findings", async () => {
    const prompts: string[] = [];
    const patched: Finding[] = [];
    const result = resultWithFindings(["high", "medium", "low"]);
    result.findings.findings[0]!.title =
      "\u001B[31mUnsafe title\u001B[0m\nforged line";
    const outcome = await runWorkflow(
      ["scan", "--patch"],
      {
        result,
        onCodex: (_args, output) => {
          prompts.push(output!.appServer!.prompt);
          patched.push(completePatch(output));
          return 0;
        },
      },
      {
        interactive: true,
        configure: (value) => {
          value.patchEditor = async (repository, candidates) => {
            expect(repository).toBe(CURRENT_REPOSITORY);
            expect(candidates.map((f) => f.occurrenceId)).toEqual([
              "occ_1",
              "occ_2",
              "occ_3",
            ]);
            return {
              severity: "low",
              occurrenceIds: ["occ_1", "occ_3"],
              instructions: {
                occ_1: "Reuse the shared validator.\nDo not add a dependency.",
                occ_2: "This unselected guidance must not reach the model.",
                occ_3: "Preserve the public API.",
              },
            };
          };
        },
      },
    );

    expect(outcome.exitCode).toBe(0);
    expect(patched.map(({ occurrenceId }) => occurrenceId)).toEqual([
      "occ_1",
      "occ_3",
    ]);
    expect(outcome.stderr).not.toContain("Open findings for review?");
    expect(outcome.stderr).toContain("VERIFIED  Unsafe title forged line");
    expect(prompts).toHaveLength(2);
    for (const [index, prompt] of prompts.entries()) {
      const lines = prompt.split("\n");
      const instructionsLine = lines.findIndex((line) =>
        line.startsWith("Follow these user-provided patch instructions"),
      );
      expect(instructionsLine).toBeGreaterThan(-1);
      expect(JSON.parse(lines[instructionsLine + 1]!)).toEqual(
        index === 0
          ? { occ_1: "Reuse the shared validator.\nDo not add a dependency." }
          : { occ_3: "Preserve the public API." },
      );
      expect(prompt).not.toContain("This unselected guidance");
    }
    expect(patched[0]).not.toHaveProperty("instructions");
  });

  test("creates a draft pull request when selected in the interactive review", async () => {
    let published = false;
    const url = "https://github.example.test/example/repository/pull/13";
    const outcome = await runWorkflow(
      ["scan"],
      {
        ...(await publicationFixtures()),
        onRepositoryCommand: (command, args, cwd, options) => {
          if (command === "git")
            return runGitRepositoryCommand(command, args, cwd, options);
          expect(command).toBe("gh");
          published ||= args[1] === "create";
          return published ? url : "";
        },
      },
      {
        interactive: true,
        configure: (value) => {
          value.patchEditor = async () => ({
            severity: "high",
            occurrenceIds: ["occ_1"],
            createPullRequest: true,
          });
        },
      },
    );

    expect(outcome.exitCode).toBe(0);
    expect(published).toBe(true);
    expect(outcome.stderr).toContain(`Pull request: ${url}`);
  });

  test.each(["patch", "scan"])(
    "escapes controls in %s pull request failures while preserving error details",
    async (command) => {
      const result = resultWithFindings(["high"]);
      const outcome = await runWorkflow(
        command === "patch"
          ? ["patch", "--scan", "scan-1", "--create-pr"]
          : ["scan", ".", "--patch", "--create-pr"],
        {
          result,
          onWorkbench: () => savedScan(result),
          onRepositoryCommand: throwing(
            "GitHub rejected github_pat_SYNTHETIC_SECRET_123\u001b[2J\ncontinued",
          ),
        },
      );

      expect(outcome.exitCode).toBe(2);
      expect(outcome.stderr).toContain(
        "GitHub rejected github_pat_SYNTHETIC_SECRET_123 [2J continued\n",
      );
      expect(outcome.stderr).not.toContain("\u001b");
    },
  );

  test.each(["patch", "verify-fix"])(
    "%s asks for a retry when recovery moves a requested finding across pages",
    async (command) => {
      let recovered = false;
      const outcome = await runWorkflow(
        [command, "occ_2", "--scan", "scan-1", "--json"],
        {
          onWorkbench: (args): JsonObject => {
            if (args[0] === "get-scan")
              return {
                scan: {
                  scanId: "scan-1",
                  targetPath: CURRENT_REPOSITORY,
                  progress: { status: "failed" },
                  findingsTruncated: true,
                  sealManifestDigest: recovered ? "after" : "before",
                },
              };
            expect(args[0]).toBe("list-findings");
            if (!args.includes("--offset"))
              return {
                findingsPage: {
                  findings: [{ occurrenceId: "occ_1" }],
                  nextOffset: 1,
                },
              };
            // Recovery removed the first row. The requested row is now at offset zero.
            recovered = true;
            return { findingsPage: { findings: [], nextOffset: null } };
          },
        },
      );
      expect(outcome.exitCode).toBe(2);
      expect(outcome.stderr).toContain("Saved scan results changed");
    },
  );

  test("patches a paged failed scan when its report stays unchanged", async () => {
    const result = resultWithFindings(["high"]);
    const repository = await temporaryDirectory();
    const outcome = await runWorkflow(savedPatch, {
      result,
      onWorkbench: (args): JsonObject => {
        if (args[0] === "list-findings")
          return {
            findingsPage: {
              findings: result.findings.findings as unknown as JsonObject[],
              nextOffset: null,
            },
          };
        return {
          scan: {
            scanId: "scan-1",
            targetPath: repository,
            progress: { status: "failed" },
            findingsTruncated: true,
            sealManifestDigest: "unchanged",
          },
        };
      },
    });
    expect(outcome.exitCode, outcome.stderr).toBe(0);
    expect(JSON.parse(outcome.stdout).patches).toHaveLength(1);
  });

  test("patching an occurrence ID finds its owning scan and uses that checkout", async () => {
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const scanId = crypto.randomUUID();
    const { findings, workbench, databasePath } = await publicationHistory(
      root,
      scanId,
    );
    // Another checkout has a newer occurrence that sorts first in global history.
    const newer = join(root, "other", "scan");
    await copyPublicationScan(newer, crypto.randomUUID(), 1);
    await seedPublicationScan(databasePath, newer, "2026-08-02T00:00:00Z");
    const { occurrenceId, findingId } = findings[1]!;
    const outcome = await runWorkflow(["patch", occurrenceId, "--json"], {
      currentDirectory: root,
      onWorkbench: workbench,
      readSavedFindings: async (id) => {
        expect(id).toBe(scanId);
        return findings;
      },
      onCodex: (_args, output) => {
        expect(output!.appServer!.directory).toBe(repository);
        expect(completePatch(output)).toMatchObject({
          occurrenceId,
          findingId,
        });
        return 0;
      },
    });
    expect(outcome.exitCode, outcome.stderr + outcome.stdout).toBe(0);
    expect(JSON.parse(outcome.stdout)).toMatchObject({
      scanId,
      repository,
      patches: [{ occurrenceId, status: "verified" }],
    });
  });

  test("patches each high finding once when a reviewer reopens an earlier row", async () => {
    const result = resultWithFindings(["critical", "high", "high", "medium"]);
    const findings = result.findings.findings as unknown as JsonObject[];
    const directory = await temporaryDirectory();
    const validation = "Build the app and run the regression tests.\n";
    const repository = join(directory, "repo");
    await mkdir(repository);
    let patched = 0;
    const file = join(directory, "validation.md");
    await writeFile(file, validation);
    const outcome = await runWorkflow(
      [
        "patch",
        "--scan",
        "latest",
        "--severity",
        "high",
        "--json",
        "--validation-prompt-file",
        "validation.md",
        "--verification-mode",
        "static",
      ],
      {
        currentDirectory: directory,
        onCodex: async (_args, output) => {
          expect(output!.appServer!.directory).toBe(repository);
          expect(output!.appServer!.prompt).toContain(
            JSON.stringify(validation),
          );
          expect(output!.appServer!.prompt).toContain(
            "Verification mode: static",
          );
          await rm(file, { force: true });
          completePatch(
            output,
            patched++
              ? {
                  status: "blocked",
                  files: [],
                  verification: undefined,
                  reason: "Need confirmation.",
                }
              : {},
          );

          return 0;
        },
        result,
        onWorkbench: (args): JsonObject => {
          switch (args[0]) {
            case "list-scans":
              expect(args).toEqual([
                "list-scans",
                "--repository",
                directory,
                "--status",
                "complete",
                "--limit",
                "1",
              ]);
              return { scans: [{ scanId: "scan-complete" }] };
            case "get-scan":
              expect(args[args.indexOf("--scan-id") + 1]).toBe("scan-complete");
              return {
                scan: {
                  scanId: "scan-complete",
                  targetPath: repository,
                  findings: [],
                  findingsTruncated: true,
                },
              };
            case "list-findings": {
              expect(args[args.indexOf("--scan-id") + 1]).toBe("scan-complete");
              const offset = args.includes("--offset")
                ? Number(args[args.indexOf("--offset") + 1])
                : 0;
              // A reviewer reopens the second finding between page reads.
              const rows = findings.map((finding, index) => ({
                ...finding,
                triage: {
                  status: index === 1 && offset === 0 ? "closed" : "open",
                },
              }));
              const visible = args.includes("--status")
                ? rows.filter((row) => row.triage.status === "open")
                : rows;
              return {
                findingsPage: {
                  findings: visible.slice(offset, offset + 2),
                  nextOffset: offset + 2 < visible.length ? offset + 2 : null,
                },
              };
            }
            default:
              throw new Error(args.join(" "));
          }
        },
      },
    );
    expect(outcome.exitCode, outcome.stderr).toBe(1);
    expect(patched).toBe(2);
    const value = JSON.parse(outcome.stdout);
    expect(value.patchRisk).toBeUndefined();
    expect(value).toMatchObject({
      scanId: "scan-complete",
      repository,
      patches: [
        { occurrenceId: "occ_1", status: "verified" },
        { occurrenceId: "occ_3", status: "blocked" },
      ],
    });
  });
  test("rejects a severity threshold without an explicit patch request", async () => {
    const outcome = await runWorkflow(["scan", "--patch-severity", "high"]);
    expect(outcome.exitCode).toBe(2);
    expect(outcome.stderr).toContain("--patch-severity requires --patch");
  });

  test("requires patching to create a pull request during a scan", async () => {
    const scan = await runWorkflow(["scan", "--create-pr"]);
    expect(scan.exitCode).toBe(2);
    expect(scan.stderr).toContain("--create-pr requires --patch");
  });
});

function repositoryGit(repository: string) {
  return (...args: string[]) => gitIn(repository, ...args);
}
const runGitRepositoryCommand: typeof runRepositoryCommand = (
  command,
  ...args
) => {
  expect(command).toBe("git");
  return runRepositoryCommand(command, ...args);
};

describe("supplied patch integrity", () => {
  const publish = ["patch", "text:Synthetic issue", "--create-pr", "--json"];
  test("requires a clean index before patching a supplied issue for publication", async () => {
    const f = await publicationFixtures(initialPatchFiles);
    const path = join(f.currentDirectory, "unrelated.ts");
    await writeFile(path, "staged\n");
    f.git("add", "unrelated.ts");
    await writeFile(path, initialPatchFiles["unrelated.ts"]);
    const onCodex = mock(f.onCodex);
    const outcome = await runWorkflow(publish, {
      ...f,
      onCodex,
      onRepositoryCommand: runGitRepositoryCommand,
    });
    expect(outcome.exitCode).toBe(2);
    expect(outcome.stderr).toContain("clean working tree and index");
    expect(onCodex).not.toHaveBeenCalled();
    expect(f.git("show", ":unrelated.ts")).toBe("staged");
  });

  test("keeps edits made during assessment out of the draft", async () => {
    const fixture = await publicationFixtures(initialPatchFiles);
    const parent = fixture.git("rev-parse", "HEAD");
    const outcome = await runWorkflow([...publish, "--assess-patch-risk"], {
      ...fixture,
      onCodex: withAssessment(fixture.onCodex, (patch) => {
        writeSource(
          fixture.currentDirectory,
          "src/finding-1.ts",
          "later edit\n",
        );
        return patchRiskAssessment(summary, receipt(patch));
      }),
      onRepositoryCommand: runGitRepositoryCommand,
    });
    expect(outcome.exitCode, outcome.stderr).toBe(2);
    expect(outcome.stderr).toContain("differs from the verified changes");
    const branch = fixture.git("branch", "--show-current");
    expect(branch).toStartWith("codex-security/patch-");
    expect(outcome.stderr).toContain(branch);
    expect(fixture.git("rev-parse", "HEAD")).toBe(parent);
    expect(repositoryGit(fixture.remote)("for-each-ref")).toBe("");
    expect(
      await readFile(
        join(fixture.currentDirectory, "src", "finding-1.ts"),
        "utf8",
      ),
    ).toBe("later edit\n");
  });

  test.each([
    ["base", "other"],
    ["head", "other"],
    ["repository", "other"],
    ["sourceType", "commit_range"],
    ["changedFiles", ["other.ts"]],
    ["sha256", "0".repeat(64)],
  ] as const)(
    "refuses to publish a receipt with mismatched %s",
    async (field, value) => {
      const fixture = await publicationFixtures(initialPatchFiles);
      const outcome = await runWorkflow([...publish, "--assess-patch-risk"], {
        currentDirectory: fixture.currentDirectory,
        onCodex: withAssessment(
          async () => {
            await writeFile(
              join(fixture.currentDirectory, "src", "finding-1.ts"),
              "fixed",
            );
            return 0;
          },
          (patch) =>
            patchRiskAssessment(summary, receipt({ ...patch, [field]: value })),
        ),
        onRepositoryCommand: runGitRepositoryCommand,
      });
      expect(outcome.exitCode, outcome.stderr).toBe(2);
      expect(outcome.stderr).toContain(`patch.${field}`);
      expect(outcome.stderr).not.toContain(summary);
      expect(fixture.git("branch", "--show-current")).toBe("main");
      expect(repositoryGit(fixture.remote)("for-each-ref")).toBe("");
    },
  );
});

test.each([
  { flags: [] },
  { flags: ["--token-count", "--filter-output", "report"] },
  { flags: ["--format", "yaml", "--filter-output", "filesChanged"] },
  { flags: ["--full-output"] },
])("formats the patch report once for %p", async ({ flags }) => {
  const { currentDirectory } = await publicationFixtures({
    "app.ts": "unsafe",
  });
  const marker = "Synthetic report text";
  const outcome = await runWorkflow(
    ["patch", "text:Synthetic issue", ...flags],
    {
      currentDirectory,
      onRepositoryCommand: runGitRepositoryCommand,
      onCodex: async (_args, output) => {
        await writeFile(join(currentDirectory, "app.ts"), "fixed");
        output!.stdout.write(`${marker}\u001b`);
        return 0;
      },
    },
  );
  expect(outcome.exitCode, outcome.stderr).toBe(0);
  if (!flags.length) expect(outcome.stdout).toBe(marker + "\\u001b");
  else if (flags[0] === "--token-count")
    expect(outcome.stdout.trim()).toMatch(/^[1-9]\d*$/u);
  else if (flags[0] === "--format") expect(outcome.stdout.trim()).toBe("1");
  else {
    expect(outcome.stdout.split(marker)).toHaveLength(2);
    expect(outcome.stdout).toContain("filesChanged");
  }
});
