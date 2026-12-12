import { assessment as riskReceipt } from "./support/patch-risk.js";
import { errorMonitor } from "node:events";
import { gitText, writeSource } from "./support/shell.js";
import { requestMetadata } from "./support/request-metadata.js";
import { emptyPage } from "./support/linear-pagination.js";
import {
  copyPublicationScan,
  publicationHistory,
  seedPublicationScan,
} from "./support/publication-history.js";
import { resolving } from "./support/promises.js";
import { parse as parseToml } from "smol-toml";
import { describe, expect, test, mock, spyOn } from "bun:test";
import { execFileSync } from "node:child_process";
import { hash } from "node:crypto";
import { existsSync } from "node:fs";
import {
  chmod,
  mkdir,
  readFile,
  rename,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import * as os from "node:os";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { Writable } from "node:stream";
import { stripVTControlCharacters } from "node:util";
import type { Finding, JsonObject, SeverityLevel } from "../src/index.js";
import { main } from "../src/cli.js";
import { ContinuumValidationProvider } from "../src/continuum-validation-provider.js";
import { ScanResult } from "../src/index.js";
import { creation } from "./support/continuum-validation-fixtures.js";
import type { LinearClientFactory } from "../src/linear.js";
import {
  capture,
  completePatch,
  dependencies,
  type OnCodex,
} from "./cli-fixtures.js";
import { temporaryDirectory } from "./support/temporary-directories.js";
import { throwing } from "./support/errors.js";
import { createCliTest } from "./support/cli-run.js";
import {
  addPublicationOrigin,
  fixSavedFinding,
  verifiedPatchResponse,
  runPublicationCommand,
  initializePatchGit,
  patchArtifactFromPrompt,
  runIssuePatch,
  setupPatchWorkflowFixtures,
  patchDependencies,
  CURRENT_REPOSITORY,
  SAVED_REPOSITORY,
  STATE_DIRECTORY,
  readAppliedText,
  resultWithFindings,
  savedScan,
  completePatches,
  patchRiskSummary,
  patchRiskAssessment,
  patchRiskReceipt,
  patchRiskReportForPrompt,
  runWorkflow,
  repositoryGit,
  runGitRepositoryCommand,
  runLocalHostingTransport,
  publicationRepository as createPublicationRepository,
  runPublicationWorkflow,
} from "./cli-patch-fixtures.js";
import { TestClient, mockWorkbench } from "./support/api-client.js";
import {
  completedEvents,
  scanRuntimeDependencies,
} from "./support/api-events.js";
import { copyCompletedScan } from "./plugin-root.js";

const fixtures = setupPatchWorkflowFixtures();
const patchRiskSkill = "$codex-security:assess-patch-risk";

function savedPatchFixture(
  directory: string,
  result = resultWithFindings(["high"]),
) {
  return {
    currentDirectory: directory,
    result,
    onWorkbench: () => savedScan(result, "scan-1", directory),
  };
}

const initialPatchFiles = {
  "src/finding-1.ts": "unsafe\n",
  "unrelated.ts": "original\n",
};

async function publicationFixtures(
  files: Record<string, string> = { "src/finding-1.ts": "original\n" },
  severities: SeverityLevel[] = ["high"],
  scanId = "scan-1",
) {
  const root = await fixtures.create("codex-security-publish-");
  const repository = join(root, "repository");
  const remote = join(root, "remote.git");
  await mkdir(join(repository, "src"), { recursive: true });
  const git = initializePatchGit(repository);
  git("config", "commit.gpgsign", "false");
  for (const [path, contents] of Object.entries(files)) {
    const file = join(repository, path);
    await mkdir(dirname(file), { recursive: true });
    await writeFile(file, contents);
  }
  git("add", "--", ".");
  git("commit", "--allow-empty", "-m", "Initial synthetic checkout");
  git("init", "--bare", remote);
  git("remote", "add", "origin", remote);
  const result = resultWithFindings(severities);
  return {
    git,
    remote,
    currentDirectory: repository,
    result,
    onWorkbench: () => savedScan(result, scanId, repository),
    onCodex: fixSavedFinding(repository),
  };
}

describe("scan and patch workflow", () => {
  test.each([false, true])(
    "inline patch accepts evidence only from the host (validate=%s)",
    async (validate) => {
      const root = await temporaryDirectory("inline-assessment-", true);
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
      ).mockResolvedValue([
        {
          disposition: "not_applicable",
          report: "Synthetic decline",
          provenance: { provider: "continuum", providerVersion: "1" },
          record: {
            provider: "continuum",
            itemId: finding.occurrenceId,
            ...creation("f", "synthetic"),
            submittedAt: "2026-01-01T00:00:00Z",
            verdict: "DISCARDED",
            severityBefore: "high",
            severityAfter: "high",
            reasons: [],
            claimMatch: "unknown",
            freshness: { stale: false, reasons: [] },
          },
        },
      ]);
      const received: Finding[] = [];
      try {
        await mkdir(repository);
        initializePatchGit(repository);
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
            onRepositoryCommand: runGitRepositoryCommand,
            currentDirectory: repository,
            onCodex: async (args, output) => {
              await writeFile(join(repository, "fixed.txt"), "fixed");
              received.push(
                ...completePatches(args, output, "verified", ["fixed.txt"]),
              );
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
      } finally {
        await rm(root, { recursive: true, force: true });
      }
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
    "uses completion validation after an early HEAD drift warning (restored: %s)",
    async (restored) => {
      const root = await temporaryDirectory("scan-head-warning-");
      const fixture = await publicationFixtures();
      const repository = fixture.currentDirectory;
      const codexHome = join(root, "home");
      const scanDir = join(root, "scan");
      for (const directory of [codexHome, scanDir])
        await mkdir(directory, { mode: 0o700 });
      let revision = "deadbeef";
      const completionWarning =
        "Repository HEAD changed while the scan was running; results were saved for the original revision.";
      const client = TestClient.withDependencies({
        ...scanRuntimeDependencies(codexHome, scanDir),
        repositoryRevision: async () => revision,
        runWorkbench: async (_options, args, input) => {
          if (args[0] === "prepare-scan-completion")
            return {
              targetWarnings:
                revision === "deadbeef" ? [] : [completionWarning],
            };
          if (args[0] === "complete-scan")
            return {
              scan: {
                warnings: revision === "deadbeef" ? [] : [completionWarning],
              },
            };
          const result = mockWorkbench(args, input);
          if (args[0] === "register-cli-scan") revision = "changed";
          return result;
        },
        createCodex: () => ({
          startThread: () => ({
            id: null,
            async runStreamed() {
              expect(earlyDetails).toEqual([undefined]);
              if (restored) revision = "deadbeef";
              await copyCompletedScan(root);
              return { events: completedEvents() };
            },
          }),
        }),
      });
      const result = resultWithFindings(["high"]);
      let patchCalls = 0;
      const earlyDetails: unknown[] = [];
      try {
        const outcome = await runWorkflow(
          ["scan", repository, "--patch", "--json"],
          {
            ...fixture,
            result,
            onRepositoryCommand: runGitRepositoryCommand,
            onCodex: (args, output) => {
              patchCalls++;
              return fixture.onCodex(args, output);
            },
          },
          {
            configure: (current) => {
              current.createSecurity = () => ({
                preflight: client.preflight.bind(client),
                validate: client.validate.bind(client),
                close: client.close.bind(client),
                run: async (path, options) => {
                  await client.run(path, {
                    ...options,
                    onWarning: (message, details) => {
                      options?.onWarning?.(message, details);
                      if (
                        message.startsWith("Repository HEAD changed") &&
                        message !== completionWarning
                      ) {
                        earlyDetails.push(details);
                      }
                    },
                  });
                  return result;
                },
              });
            },
          },
        );
        expect(outcome.exitCode, outcome.stderr).toBe(restored ? 0 : 2);
        expect(patchCalls).toBe(restored ? 1 : 0);
        expect(earlyDetails).toEqual([undefined]);
        const payload = JSON.parse(outcome.stdout);
        expect(payload.warnings).toEqual(
          restored ? undefined : [completionWarning],
        );
        expect(outcome.stderr).toContain(
          "This scan remains bound to deadbeef.",
        );
        expect(outcome.stderr).toContain("stop this scan and restart it");
        if (restored)
          expect(payload.patches).toMatchObject([{ status: "verified" }]);
      } finally {
        await client.close();
        await rm(root, { recursive: true, force: true });
      }
    },
  );

  test.each([false, true])(
    "shows progress during baseline preparation and cleans up on failure: %p",
    async (failSnapshot) => {
      const result = resultWithFindings(["high"]);
      const { stderr, runCli } = createCliTest(main, { stderr: true });

      let snapshotHadProgress = false;
      let resultSnapshotHadProgress = false;
      let modelStarted = false;
      const setInterval = mock(() => ({}) as NodeJS.Timeout);
      const clearInterval = mock();
      const current = patchDependencies({
        currentDirectory: CURRENT_REPOSITORY,
        result,
        onWorkbench: () => savedScan(result),
        onRepositoryCommand: (_command, args) => {
          if (args.includes("add") && !modelStarted) {
            snapshotHadProgress = stderr
              .text()
              .includes("Patching 1/1 · Finding 1");
            if (failSnapshot) throw new Error("Baseline snapshot failed.");
          }
          if (args.includes("add") && modelStarted)
            resultSnapshotHadProgress =
              setInterval.mock.calls.length > clearInterval.mock.calls.length;
          return undefined;
        },
        onCodex: (args, output) => {
          modelStarted = true;
          completePatches(args, output);
          return 0;
        },
      });
      current.setInterval = setInterval;
      current.clearInterval = clearInterval;

      const status = await runCli(
        ["scan", "--patch", "--patch-severity", "high"],
        current,
      );

      expect(snapshotHadProgress).toBe(true);
      expect(resultSnapshotHadProgress).toBe(!failSnapshot);
      expect(modelStarted).toBe(!failSnapshot);
      expect(status).toBe(failSnapshot ? 2 : 0);
      expect(setInterval.mock.calls.length).toBe(
        clearInterval.mock.calls.length,
      );
      if (failSnapshot)
        expect(stderr.text()).toContain("Baseline snapshot failed.");
    },
  );

  test("puts patch runner diagnostics on a new line after the timer", async () => {
    for (const status of [1, 2]) {
      const result = resultWithFindings(["high"]);
      const stdout = capture();
      let errors = "";
      const stderr = Object.assign(
        new Writable({
          write(chunk, _encoding, callback) {
            errors += chunk.toString();
            callback();
          },
        }),
        { isTTY: true },
      );
      const current = patchDependencies({
        currentDirectory: CURRENT_REPOSITORY,
        result,
        onWorkbench: () => savedScan(result),
        onCodex: async (_args, output) => {
          await new Promise<void>((resolve, reject) => {
            output!.stderr.write(
              "codex-security: Patch response failed.\n",
              (error) => {
                if (error) reject(error);
                else resolve();
              },
            );
          });
          return status;
        },
      });

      await main(
        ["patch", "--scan", "scan-1", "--json"],
        stdout.stream,
        stderr,
        current,
      );

      expect(stripVTControlCharacters(errors)).toContain(
        "\ncodex-security: Patch response failed.\n",
      );
      expect(JSON.parse(stdout.text()).patches[0].status).toBe("failed");
    }
  });

  test.each(["A long finding title ".repeat(12), "界".repeat(100)])(
    "keeps a long patch timer on one terminal row: %s",
    async (title) => {
      const result = resultWithFindings(["high"]);
      result.findings.findings[0]!.title = title;
      const { stderr, runCli } = createCliTest(main, { stderr: true });

      Object.assign(stderr.stream, { columns: 36 });
      let now = 0;
      const current = patchDependencies({
        currentDirectory: CURRENT_REPOSITORY,
        result,
        onWorkbench: () => savedScan(result),
        onCodex: (args, output) => {
          now = 84_000;
          setIntervalMock.mock.lastCall?.[0]?.();
          expect(completePatches(args, output)[0]!.title).toBe(title);
          return 0;
        },
      });
      const setIntervalMock = mock(current.setInterval);
      current.now = () => now;
      current.setInterval = setIntervalMock;
      current.clearInterval = () => {};

      expect(
        await runCli(["patch", "--scan", "scan-1", "--json"], current),
      ).toBe(0);

      const frames = stripVTControlCharacters(stderr.text())
        .split(/[\r\n]/u)
        .filter((line) => /^\[\d+:\d+\] Patching/u.test(line));
      expect(frames).toHaveLength(2);
      for (const frame of frames) {
        expect(Bun.stringWidth(frame)).toBeLessThan(36);
        expect(frame).toEndWith("…");
      }
    },
  );

  test("shows each patch and live activity before it finishes, with clean JSON output", async () => {
    for (const args of [
      ["scan", "--patch", "--patch-severity", "high"],
      ["patch", "--scan", "scan-1", "--json"],
    ]) {
      const result = resultWithFindings(["high", "high"]);
      const { stdout, stderr, runCli } = createCliTest(main, { stderr: true });

      let now = 0;
      let index = 0;
      const timers = new Map<NodeJS.Timeout, () => void>();
      const current = patchDependencies({
        currentDirectory: CURRENT_REPOSITORY,
        result,
        onWorkbench: () => savedScan(result),
        onCodex: (args, output) => {
          index += 1;
          const label = `Patching ${index}/2 · Finding ${index}`;
          expect(stderr.text()).toContain(label);
          expect(stderr.text()).not.toContain(`VERIFIED  Finding ${index}`);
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
          completePatches(args, output);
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
      expect(progress.indexOf("VERIFIED  Finding 1")).toBeLessThan(
        progress.indexOf("Patching 2/2"),
      );
      expect(progress).toContain("VERIFIED  Finding 2");
      expect(progress.match(/Codex: Checking the fix\./gu)).toHaveLength(2);
      if (args.includes("--json")) {
        expect(JSON.parse(stdout.text()).patches).toMatchObject([
          { occurrenceId: "occ_1", status: "verified" },
          { occurrenceId: "occ_2", status: "verified" },
        ]);
      }
      expect(stdout.text()).not.toContain("\u001B");
    }
  });

  test("uses plain patch progress for noninteractive runs", async () => {
    const saved = ["patch", "--scan", "scan-1", "--json"];
    for (const [interactive, environment, args] of [
      [false, {}, saved],
      [true, { CI: "1" }, saved],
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
  test("exposes the validation prompt in patch help and schema", async () => {
    const help = await runWorkflow(["patch", "--help"]);
    expect(help.exitCode).toBe(0);
    expect(help.stdout).toContain("--validation-prompt-file");
    const schema = await runWorkflow(["patch", "--schema", "--json"]);
    expect(schema.exitCode).toBe(0);
    expect(
      JSON.parse(schema.stdout).options.properties.validationPromptFile,
    ).toMatchObject({ type: "string" });
  });

  test.each([false, true])(
    "passes static verification to patching (saved findings: %p)",
    async (saved) => {
      const result = resultWithFindings(["high"]);
      result.findings.findings[0]!.locations[0]!.path = "guard.ts";
      const report =
        "Source review confirms the guard; runtime checks were not performed.";
      const onCodex = mock<OnCodex>((_args, output) => {
        expect(output?.appServer?.prompt).toContain(
          "Verification mode: static",
        );
        output?.stdout.write(
          saved
            ? JSON.stringify({
                patches: [
                  {
                    occurrenceId: "occ_1",
                    status: "verified",
                    files: ["guard.ts"],
                    verification: report,
                  },
                ],
              })
            : report,
        );
        return 0;
      });
      const outcome = await runWorkflow(
        [
          "patch",
          ...(saved ? ["--scan", "scan-1"] : ["Synthetic finding"]),
          "--verification-mode",
          "static",
          "--json",
        ],
        { result, onWorkbench: () => savedScan(result), onCodex },
      );
      expect(outcome.exitCode).toBe(0);
      expect(onCodex).toHaveBeenCalledTimes(1);
      expect(outcome.stdout).toContain(report);
    },
  );

  test.each([
    [0, false, 0],
    [0, true, 2],
    [130, true, 130],
    [143, true, 143],
  ] as const)(
    "completes required patch output (status %i, failure %p)",
    async (codexStatus, failOutput, expectedStatus) => {
      const { directory } = await createPublicationRepository(fixtures);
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
      let laterSnapshots = 0;
      const operation = main(
        ["patch", "Synthetic finding"],
        stdout,
        stderr.stream,
        dependencies({
          currentDirectory: directory,
          onCodex: async (_args, output) => {
            await writeFile(join(directory, "src/finding-1.ts"), "fixed\n");
            output?.stdout.write(report);
            patched = true;
            return codexStatus;
          },
          onRepositoryCommand: (command, args, repository, options) => {
            if (patched && options?.patchSnapshot !== undefined)
              laterSnapshots++;
            return runGitRepositoryCommand(command, args, repository, options);
          },
        }),
      );
      const complete = await started.promise;
      const snapshotsBeforeCompletion = laterSnapshots;
      complete(failOutput ? failure : undefined);
      expect(await operation, stderr.text()).toBe(expectedStatus);
      expect(snapshotsBeforeCompletion).toBe(0);
      expect(patched).toBe(true);
      if (failOutput) {
        expect(await emitted).toBe(failure);
        expect(laterSnapshots).toBe(0);
        expect(stderr.text()).toContain(failure.message);
        expect(stderr.text()).not.toContain("Patch applied.");
      } else {
        expect(laterSnapshots).toBeGreaterThan(0);
        expect(stderr.text()).toContain("Patch applied. Files changed: 1.");
        expect(stdout.writableEnded).toBe(false);
      }
      expect(stdout.listenerCount("error")).toBe(0);
      stdout.destroy();
    },
  );

  test.each(["literal", "file", "linear"])(
    "passes custom validation instructions to the %s patch task",
    async (source) => {
      const repository = await temporaryDirectory("patch-validation-");
      const validation =
        "Start the local app. Exercise the fix and a legitimate request. Stop the app.\n";
      try {
        repositoryGit(repository)("init", "--initial-branch=main");
        await writeFile(join(repository, "validation.md"), validation);
        await writeFile(
          join(repository, "issues.md"),
          "Synthetic security issue",
        );
        let calls = 0;
        const outcome = await runWorkflow(
          [
            "patch",
            ...(source === "linear"
              ? [
                  "--linear-issue",
                  "SEC-123",
                  "--linear-api-key",
                  "lin_api_SYNTHETIC",
                ]
              : [source === "file" ? "issues.md" : "Synthetic security issue"]),
            "--validation-prompt-file",
            "validation.md",
            "--json",
          ],
          {
            currentDirectory: repository,
            linearClient: () =>
              ({
                issue: async () => ({
                  identifier: "SEC-123",
                  title: "Synthetic security issue",
                  description: "Synthetic issue details",
                  url: "https://linear.app/example/issue/SEC-123",
                  comments: emptyPage,
                }),
              }) as unknown as ReturnType<LinearClientFactory>,
            onCodex: (_args, output) => {
              calls++;
              expect(output?.appServer?.directory).toBe(repository);
              expect(output?.appServer?.prompt).toContain(
                JSON.stringify(validation),
              );
              expect(output?.appServer?.prompt).toContain(
                "$codex-security:fix-finding",
              );
              const issues = JSON.parse(
                output!.appServer!.prompt.split("\n").at(-1)!,
              );
              expect(issues).toHaveLength(1);
              expect(issues[0]).toContain("Synthetic security issue");
              output?.stdout.write("Fixed; runtime validation passed.");
              return 0;
            },
          },
        );
        expect(outcome.exitCode).toBe(0);
        expect(calls).toBe(1);
        expect(JSON.parse(outcome.stdout).report).toBe(
          "Fixed; runtime validation passed.",
        );
      } finally {
        await rm(repository, { recursive: true, force: true });
      }
    },
  );

  test("reads validation from the invocation directory once for all saved findings", async () => {
    const directory = await temporaryDirectory("saved-patch-validation-");
    const repository = join(directory, "repository");
    const validation = "Build the app and run the regression tests.\n";
    const result = resultWithFindings(["high", "medium"]);
    let calls = 0;
    try {
      await mkdir(repository);
      repositoryGit(repository)("init", "--initial-branch=main");
      await writeFile(join(directory, "validation.md"), validation);
      const outcome = await runWorkflow(
        [
          "patch",
          "--scan",
          "scan-1",
          "--validation-prompt-file",
          "validation.md",
          "--json",
        ],
        {
          currentDirectory: directory,
          result,
          onWorkbench: () => savedScan(result, "scan-1", repository),
          onCodex: async (args, output) => {
            calls++;
            expect(output?.appServer?.directory).toBe(repository);
            expect(output?.appServer?.prompt).toContain(
              JSON.stringify(validation),
            );
            await rm(join(directory, "validation.md"), { force: true });
            completePatches(args, output, calls === 1 ? "verified" : "blocked");
            return 0;
          },
        },
      );
      expect(calls).toBe(2);
      expect(outcome.exitCode).toBe(1);
      expect(
        JSON.parse(outcome.stdout).patches.map(
          (patch: { status: string }) => patch.status,
        ),
      ).toEqual(["verified", "blocked"]);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  test.each([
    ["linked", "root"],
    ["explicit", "root"],
    ["linked", "subdirectory"],
    ["explicit", "subdirectory"],
    ["linked", "nested-worktree"],
    ["explicit", "nested-worktree"],
  ])(
    "checks the invocation checkout boundary for %s prompts from a %s",
    async (kind, invocation) => {
      const root = await temporaryDirectory("patch-prompt-boundary-");
      const checkout = join(root, "invocation");
      const directory =
        invocation === "root" ? checkout : join(checkout, "nested", "cwd");
      const repository = join(root, "repository");
      const outside = join(root, "outside");
      const result = resultWithFindings(["high"]);
      let started = false;
      try {
        await Promise.all(
          [directory, repository, outside].map((path) =>
            mkdir(path, { recursive: true }),
          ),
        );
        execFileSync("git", ["init", "--quiet", checkout]);
        repositoryGit(repository)("init", "--initial-branch=main");
        if (invocation === "nested-worktree")
          execFileSync("git", ["init", "--quiet", dirname(directory)]);
        await writeFile(
          join(outside, "validation.md"),
          "Run the synthetic regression test.",
        );
        await symlink(
          outside,
          join(checkout, "validation"),
          process.platform === "win32" ? "junction" : "dir",
        );
        const outcome = await runWorkflow(
          [
            "patch",
            "--scan",
            "scan-1",
            "--validation-prompt-file",
            kind === "linked"
              ? relative(
                  directory,
                  join(checkout, "validation", "validation.md"),
                )
              : join(outside, "validation.md"),
            "--json",
          ],
          {
            currentDirectory: directory,
            result,
            onWorkbench: () => savedScan(result, "scan-1", repository),
            onCodex: (args, output) => {
              started = true;
              completePatches(args, output);
              return 0;
            },
          },
        );
        expect(started).toBe(kind === "explicit");
        expect(outcome.exitCode).toBe(kind === "explicit" ? 0 : 2);
        if (kind === "linked")
          expect(outcome.stderr).toContain("directory links outside");
      } finally {
        await rm(root, { recursive: true, force: true });
      }
    },
  );

  test.each(["missing", "empty", "directory"])(
    "rejects a %s validation prompt before starting a patch",
    async (kind) => {
      const directory = await temporaryDirectory("invalid-patch-validation-");
      try {
        const path = join(directory, "validation.md");
        if (kind === "empty") await writeFile(path, " \n");
        if (kind === "directory") await mkdir(path);
        const onCodex = mock<() => number>().mockReturnValue(0);
        const outcome = await runWorkflow(
          [
            "patch",
            "Synthetic security issue",
            "--validation-prompt-file",
            path,
            "--json",
          ],
          {
            currentDirectory: directory,
            onCodex,
          },
        );
        expect(outcome.exitCode).toBe(2);
        expect(onCodex).not.toHaveBeenCalled();
        expect(JSON.parse(outcome.stdout)).toMatchObject({
          ok: false,
          applied: false,
        });
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    },
  );

  test("assesses patch risk only when the patch flag is selected", async () => {
    for (const enabled of [false, true]) {
      const fixture = await publicationFixtures();
      let assessments = 0;
      let expectedReceipt = "";
      const outcome = await runWorkflow(
        [
          "patch",
          "--model",
          "gpt-6.1-sol",
          "--effort",
          "max",
          "--auth",
          "chatgpt",
          "--scan",
          "scan-1",
          "--json",
          ...(enabled ? ["--assess-patch-risk"] : []),
        ],
        {
          ...fixture,
          onRepositoryCommand: runPublicationCommand,
          onCodex: (args, output) => {
            expect(args).toContain('model="gpt-6.1-sol"');
            expect(args).toContain('model_reasoning_effort="max"');
            expect(output?.auth).toBe("chatgpt");
            return fixture.onCodex(args, output);
          },
        },
        {
          configure: (current) => {
            current.assessPatchRisk = async (request, artifact) => {
              expect(request.auth).toBe("chatgpt");
              expect(request.configuration.model).toBe("gpt-6.1-sol");
              expect(request.configuration.effort).toBe("max");
              assessments += 1;
              expectedReceipt = patchRiskReceipt(artifact);
              return patchRiskAssessment(undefined, expectedReceipt);
            };
          },
        },
      );

      expect(outcome.exitCode, outcome.stderr).toBe(0);
      expect(assessments).toBe(enabled ? 1 : 0);
      expect(outcome.stderr.includes("Patch risk assessment:")).toBe(enabled);
      const resultBody = JSON.parse(outcome.stdout) as JsonObject;
      expect("patchRisk" in resultBody).toBe(enabled);
      if (enabled) {
        expect(resultBody["patchRisk"]).toEqual({
          report: patchRiskSummary() + expectedReceipt,
        });
      }
    }
  });

  test("preserves patch-risk details in display and publication summaries", async () => {
    const fixture = await publicationFixtures();
    const detail = "Diagnostic detail: token=SYNTHETIC_RISK_VALUE";
    const repositoryCommands: Array<{
      command: string;
      args: readonly string[];
    }> = [];
    const outcome = await runWorkflow(
      [
        "patch",
        "--scan",
        "scan-1",
        "--assess-patch-risk",
        "--create-pr",
        "--json",
      ],
      {
        ...fixture,
        onRepositoryCommand: (command, args, cwd, options) => {
          repositoryCommands.push({ command, args });
          if (command === "git")
            return runGitRepositoryCommand(command, args, cwd, options);
          return args[1] === "create"
            ? "https://github.example.test/example/repository/pull/15"
            : "[]";
        },
      },
      {
        configure: (current) => {
          current.assessPatchRisk = async (_request, artifact) =>
            patchRiskAssessment(
              `${patchRiskSummary()}\n\n${detail}`,
              patchRiskReceipt(artifact),
            );
        },
      },
    );

    expect(outcome.exitCode, outcome.stderr).toBe(0);
    expect(outcome.stderr).toContain("Patch risk assessment:");
    expect(outcome.stderr).toContain(patchRiskSummary());
    expect(outcome.stderr).toContain(detail);
    expect(JSON.parse(outcome.stdout).patchRisk.report).toContain(detail);
    const published = repositoryCommands.find(
      ({ command, args }) => command === "gh" && args[1] === "create",
    )?.args;
    const persisted = repositoryCommands.find(
      ({ command, args }) =>
        command === "git" &&
        args[0] === "config" &&
        args[2]?.endsWith(".codexSecurityPatchPullRequestBody"),
    )?.args;
    expect(published).toBeDefined();
    expect(persisted).toBeDefined();
    for (const body of [published?.at(-1), persisted?.at(-1)]) {
      expect(body).toContain(patchRiskSummary());
      expect(body).toContain(detail);
    }
  });

  test.each(["literal", "saved rename"])(
    "assesses only changes made during a %s patch run",
    async (mode) => {
      const directory = await temporaryDirectory("codex-security-patch-risk-");
      using _temporary = spyOn(os, "tmpdir").mockReturnValue(
        relative(process.cwd(), directory),
      );
      const repository = join(directory, "repository");
      await mkdir(join(repository, "sub"), { recursive: true });
      const git = repositoryGit(repository);

      try {
        git("init", "--initial-branch=main");
        git("config", "user.name", "Synthetic User");
        git("config", "user.email", "synthetic@example.test");
        await writeFile(join(repository, "sub", "app.ts"), "original\n");
        git("add", "--", "sub/app.ts");
        git("commit", "-m", "Initial synthetic checkout");
        await writeFile(
          join(repository, "sub", "app.ts"),
          "original\nuser change\n",
        );

        const result = resultWithFindings(["high"]);
        result.findings.findings[0]!.locations[0]!.path = "app.ts";
        const outcome = await runWorkflow(
          [
            "patch",
            "--model",
            "gpt-6.1-sol",
            "--effort",
            "max",
            ...(mode === "literal"
              ? ["Synthetic issue"]
              : ["--scan", "scan-1"]),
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
            currentDirectory: join(repository, "sub"),
            result,
            onWorkbench: () =>
              savedScan(result, "scan-1", join(repository, "sub")),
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
                parseToml(
                  args.find((arg) => arg.startsWith("model_providers="))!,
                ),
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
                const artifact = patchArtifactFromPrompt(
                  output.appServer.prompt,
                );
                expect(isAbsolute(artifact.path)).toBe(true);
                const patch = await readFile(artifact.path, "utf8");
                expect(patch).toContain("+patch change");
                if (mode === "literal")
                  expect(patch).not.toContain("+user change");
                else expect(patch).toContain("deleted file mode");
                output.stdout.write(
                  patchRiskReportForPrompt(output.appServer!.prompt),
                );
                return 0;
              }
              if (mode !== "literal")
                await rm(join(repository, "sub", "app.ts"));
              await writeFile(
                join(
                  repository,
                  "sub",
                  mode === "literal" ? "app.ts" : "new.ts",
                ),
                "original\nuser change\npatch change\n",
              );
              output?.stdout.write(
                mode === "literal"
                  ? "Patch complete."
                  : JSON.stringify({
                      patches: [
                        {
                          occurrenceId: "occ_1",
                          status: "verified",
                          files: ["new.ts"],
                          verification: "Synthetic verification",
                        },
                      ],
                    }),
              );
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
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    },
  );

  test.each([null, { schemaVersion: 999 }, { recommendation: "block" }])(
    "rejects invalid patch-risk data (%p) before publication",
    async (fields) => {
      const fixtures = await publicationFixtures(initialPatchFiles);
      const suffix = fields
        ? "\n" + JSON.stringify({ ...riskReceipt(), ...fields })
        : "";
      const outcome = await runWorkflow(
        [
          "patch",
          "--scan",
          "scan-1",
          "--json",
          "--assess-patch-risk",
          "--create-pr",
        ],
        { ...fixtures, onRepositoryCommand: runPublicationCommand },
        {
          configure(deps) {
            deps.assessPatchRisk = async () =>
              patchRiskAssessment(patchRiskSummary(), suffix);
          },
        },
      );
      expect(outcome.exitCode, outcome.stderr).toBe(2);
      expect(outcome.stderr).toContain("Invalid patch risk assessment");
      expect(outcome.stderr).not.toContain(patchRiskSummary());
      expect(JSON.parse(outcome.stdout)).toMatchObject({
        ok: false,
        applied: true,
        error: { code: "PATCH_FAILED" },
      });
      expect(fixtures.git("branch", "--show-current")).toBe("main");
    },
  );

  test("creates a draft pull request with the Linear patch-risk summary", async () => {
    const directory = await temporaryDirectory(
      "codex-security-linear-patch-pr-",
    );
    const repository = join(directory, "repository");
    const remote = join(directory, "remote.git");
    const url = "https://github.example.test/example/repository/pull/17";
    const expectedBody = [
      "Applies a security fix generated for SEC-123.",
      "",
      "## Patch risk assessment",
      "",
      patchRiskSummary(),
    ].join("\n");
    let pullRequestArguments: readonly string[] = [];
    const git = repositoryGit(repository);

    try {
      await mkdir(join(repository, "src"), { recursive: true });
      git("init", "--initial-branch=main");
      git("config", "user.name", "Synthetic User");
      git("config", "user.email", "synthetic@example.test");
      git("config", "commit.gpgsign", "false");
      await writeFile(join(repository, "src", "checkout-hook.sh"), "unsafe\n");
      git("add", "--", ".");
      git("commit", "-m", "Initial synthetic checkout");
      git("init", "--bare", remote);
      git("remote", "add", "origin", remote);
      git("push", "--set-upstream", "origin", "main");

      const outcome = await runWorkflow(
        [
          "patch",
          "--linear-issue",
          "SEC-123",
          "--linear-api-key",
          "lin_api_SYNTHETIC",
          "--assess-patch-risk",
          "--create-pr",
          "--json",
        ],
        {
          currentDirectory: join(repository, "src"),
          linearClient: () =>
            ({
              issue: async () => ({
                identifier: "SEC-123",
                title: "Synthetic checkout hook issue",
                description:
                  "The trusted checkout hook resolves an untrusted module.",
                url: "https://linear.app/example/issue/SEC-123",
                comments: async () => ({
                  nodes: [],
                  pageInfo: { hasNextPage: false },
                  fetchNext: async () => undefined,
                }),
              }),
            }) as unknown as ReturnType<LinearClientFactory>,
          onCodex: async (_args, output) => {
            if (
              output?.appServer?.prompt.includes(
                "$codex-security:assess-patch-risk",
              )
            ) {
              const artifact = patchArtifactFromPrompt(output.appServer.prompt);
              expect(artifact.changedFiles).toEqual(["src/checkout-hook.sh"]);
              expect(await readFile(artifact.path, "utf8")).toContain("+safe");
              output.stdout.write(
                patchRiskReportForPrompt(output.appServer!.prompt),
              );
              return 0;
            }
            expect(output?.appServer?.prompt).toContain("SEC-123");
            await writeFile(
              join(repository, "src", "checkout-hook.sh"),
              "safe\n",
            );
            output?.stdout.write("Patch complete.");
            return 0;
          },
          onRepositoryCommand: (
            command,
            args,
            workingDirectory,
            commandOptions,
          ) => {
            if (
              args.includes("--show-toplevel") ||
              args.includes("--absolute-git-dir")
            )
              expect([repository, join(repository, "src")]).toContain(
                workingDirectory,
              );
            else expect(workingDirectory).toBe(repository);
            if (command === "git") {
              return runGitRepositoryCommand(
                command,
                args,
                workingDirectory,
                commandOptions,
              );
            }
            if (args[1] === "list") return "[]";
            pullRequestArguments = args;
            return url;
          },
        },
      );

      expect(outcome.exitCode, outcome.stderr).toBe(0);
      expect(git("branch", "--show-current")).toBe(
        "codex-security/patch-SEC-123",
      );
      expect(git("show", "--format=", "--name-only", "HEAD")).toBe(
        "src/checkout-hook.sh",
      );
      expect(git("rev-parse", "HEAD")).toBe(
        git("rev-parse", "origin/codex-security/patch-SEC-123"),
      );
      expect(pullRequestArguments).toEqual([
        "pr",
        "create",
        "--draft",
        "--head",
        "codex-security/patch-SEC-123",
        "--title",
        "fix: patch verified security findings",
        "--body",
        expectedBody,
      ]);
      expect(outcome.stderr).toContain("Patch risk assessment:");
      expect(outcome.stderr).toContain(`Pull request: ${url}`);
      expect(JSON.parse(outcome.stdout)).toMatchObject({
        pullRequest: { branch: "codex-security/patch-SEC-123", url },
      });
      expect(pullRequestArguments.at(-1)).not.toContain("schemaVersion");
      expect(pullRequestArguments.at(-1)).not.toContain(
        "codex-security:patch-risk-summary",
      );
      expect(pullRequestArguments.at(-1)).not.toContain(
        "trusted checkout hook",
      );
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  test("assesses a patch larger than the repository command buffer", async () => {
    const directory = await temporaryDirectory("codex-security-large-patch-");
    const repository = join(directory, "repository");
    await mkdir(repository, { recursive: true });
    const git = repositoryGit(repository);

    try {
      git("init", "--initial-branch=main");
      git("config", "user.name", "Synthetic User");
      git("config", "user.email", "synthetic@example.test");
      await writeFile(join(repository, "large.txt"), "original\n");
      git("add", "--", "large.txt");
      git("commit", "-m", "Initial synthetic checkout");

      const outcome = await runWorkflow(
        ["patch", "Synthetic large issue", "--assess-patch-risk"],
        {
          currentDirectory: repository,
          onCodex: async (_args, output) => {
            if (
              output?.appServer?.prompt.includes(
                "$codex-security:assess-patch-risk",
              )
            ) {
              const artifact = patchArtifactFromPrompt(output.appServer.prompt);
              const patch = await readFile(artifact.path);
              expect(patch.byteLength).toBeGreaterThan(1024 * 1024);
              expect(hash("sha256", patch)).toBe(artifact.sha256);
              output.stdout.write(
                patchRiskReportForPrompt(output.appServer!.prompt),
              );
              return 0;
            }
            await writeFile(
              join(repository, "large.txt"),
              "x".repeat(2 * 1024 * 1024),
            );
            output?.stdout.write("Patch complete.");
            return 0;
          },
          onRepositoryCommand: runGitRepositoryCommand,
        },
      );

      expect(outcome.exitCode, outcome.stderr).toBe(0);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  test.each([false, true])(
    "patches selected scan findings with analytics.enabled=%p in the scanned repository and returns JSON",
    async (analyticsEnabled) => {
      const directory = await temporaryDirectory("scan-patch-target-");
      try {
        const currentDirectory = join(directory, "current");
        const repository = join(directory, "other", "repository");
        await mkdir(currentDirectory);
        await mkdir(join(repository, "src"), { recursive: true });
        const result = resultWithFindings([
          "critical",
          "high",
          "medium",
          "low",
        ]);
        const invocations: Array<{
          args: readonly string[];
          directory: string | undefined;
          prompt: string | undefined;
        }> = [];
        const patched: Finding[] = [];
        const outcome = await runWorkflow(
          [
            "scan",
            "../other/repository",
            "--patch",
            "--codex",
            `analytics.enabled=${analyticsEnabled}`,
            "--codex",
            "features.goals=false",
            "--patch-severity",
            "high",
            "--fail-on-severity",
            "high",
            "--json",
          ],
          {
            currentDirectory,
            result,
            onCodex: async (args, output) => {
              invocations.push({
                args,
                directory: output?.appServer?.directory,
                prompt: output?.appServer?.prompt,
              });
              const findings = completePatches(args, output);
              for (const finding of findings)
                await writeFile(
                  join(repository, finding.locations[0]!.path),
                  "fixed\n",
                );
              patched.push(...findings);
              return 0;
            },
          },
        );

        expect(outcome.exitCode, outcome.stderr).toBe(0);
        expect(patched.map(({ occurrenceId }) => occurrenceId)).toEqual([
          "occ_1",
          "occ_2",
        ]);
        expect(invocations).toHaveLength(2);
        for (const invocation of invocations) {
          expect(invocation.args[0]).toBe("app-server");
          expect(invocation.args).toContain(
            `analytics.enabled=${analyticsEnabled}`,
          );
          expect(invocation.args).not.toContain("features.goals=false");
          expect(invocation.directory).toBe(repository);
          expect(invocation.prompt).toContain("Return exactly one JSON object");
        }
        expect(JSON.parse(outcome.stdout)).toMatchObject({
          manifest: result.manifest,
          findings: result.findings,
          patchSeverity: "high",
          patches: [
            { occurrenceId: "occ_1", status: "verified" },
            { occurrenceId: "occ_2", status: "verified" },
          ],
        });
        expect(outcome.stderr).toContain("Patching 2 confirmed findings...");
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    },
  );

  test.each([
    [undefined, false],
    [true, false],
    [false, true],
  ] as const)(
    "passes selected-profile telemetry to scan patches (root=%p, profile=%p)",
    async (rootAnalytics, profileAnalytics) => {
      const result = resultWithFindings(["high"]);
      let childArgs: readonly string[] = [];
      const outcome = await runWorkflow(
        [
          "scan",
          "--patch",
          "--mode",
          "standard",
          "--json",
          ...(rootAnalytics === undefined
            ? []
            : ["--codex", `analytics.enabled=${rootAnalytics}`]),
          "--codex",
          'profile="quiet"',
          "--codex",
          `profiles.quiet.analytics.enabled=${profileAnalytics}`,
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
          onCodex: (args, output) => {
            childArgs = args;
            completePatches(args, output);
            return 0;
          },
        },
      );

      expect(outcome.exitCode, outcome.stderr).toBe(0);
      expect(childArgs).toContain('model="synthetic-bedrock-model"');
      expect(childArgs).toContain('model_provider="amazon-bedrock"');
      expect(childArgs).toContain(`analytics.enabled=${profileAnalytics}`);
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
    },
  );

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
        completePatches(args, output);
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
            completePatches(args, output);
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

  test("passes the scan model, provider, and selected authentication to patching", async () => {
    const result = resultWithFindings(["high"]);
    let invocation: readonly string[] = [];
    let authentication: string | undefined;
    const chatgpt = await runWorkflow(
      [
        "scan",
        "--patch",
        "--auth",
        "chatgpt",
        "--model",
        'synthetic-"model"\\雪\u007f',
        "--effort",
        'future-"effort"\\雪\u007f',
        "--json",
      ],
      {
        result,
        environment: {
          OPENAI_API_KEY: "sk-proj-SYNTHETIC_KEY_123",
          CODEX_SECURITY_STATE_DIR: STATE_DIRECTORY,
        },
        onCodex: (args, output, selectedEnvironment) => {
          invocation = args;
          authentication = output?.auth;
          expect(selectedEnvironment?.["CODEX_SECURITY_STATE_DIR"]).toBe(
            STATE_DIRECTORY,
          );
          completePatches(args, output);
          return 0;
        },
      },
    );
    expect(chatgpt.exitCode).toBe(0);
    expect(
      parseToml(invocation.find((value) => value.startsWith("model="))!),
    ).toEqual({ model: 'synthetic-"model"\\雪\u007f' });
    expect(
      parseToml(
        invocation.find((value) =>
          value.startsWith("model_reasoning_effort="),
        )!,
      ),
    ).toEqual({ model_reasoning_effort: 'future-"effort"\\雪\u007f' });
    expect(authentication).toBe("chatgpt");

    const attributed = await runWorkflow(
      [
        "scan",
        "--patch",
        "--auth",
        "api-key",
        "--safety-identifier",
        "synthetic-user",
        "--codex",
        'model_reasoning_effort="ultra"',
        "--json",
      ],
      {
        result,
        environment: { OPENAI_API_KEY: "synthetic-key" },
        onCodex: (args, output) => {
          invocation = args;
          completePatches(args, output);
          return 0;
        },
      },
    );
    expect(attributed.exitCode).toBe(0);
    expect(invocation).toContain('safety_identifier="synthetic-user"');
    expect(invocation).toContain('model_reasoning_effort="ultra"');

    for (const selection of [
      ["--provider", "fireworks"],
      ["--codex", 'model_provider="fireworks"'],
      [
        "--codex",
        'profile="synthetic"',
        "--codex",
        'profiles.synthetic.model_provider="fireworks"',
      ],
    ]) {
      const provider = await runWorkflow(
        [
          "scan",
          "--patch",
          ...selection,
          "--model",
          "accounts/fireworks/models/example",
          "--json",
        ],
        {
          result,
          environment: { FIREWORKS_API_KEY: "SYNTHETIC_FIREWORKS_KEY_123" },
          onCodex: (args, output) => {
            invocation = args;
            completePatches(args, output);
            return 0;
          },
        },
      );
      expect(provider.exitCode).toBe(0);
      expect(invocation).toContain('model_provider="fireworks"');
      expect(
        invocation.some(
          (argument) =>
            argument.startsWith("model_providers=") &&
            argument.includes('"env_key"="FIREWORKS_API_KEY"'),
        ),
      ).toBe(true);
    }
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
    let risk: ReturnType<typeof patchArtifactFromPrompt> | undefined;
    let patch: string | undefined;
    let calls = 0;
    const outcome = await runWorkflow(
      ["patch", "--scan", "scan-1", "--json", "--assess-patch-risk"],
      {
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
            risk = patchArtifactFromPrompt(output.appServer.prompt);
            patch = await readFile(risk.path, "utf8");
            const env = { ...process.env, ...args[2] };
            const source = (tree: string) =>
              gitText(["show", tree + ":src/finding-1.ts"], {
                cwd,
                env,
              }).trim();
            expect(source(risk.base)).toBe("user edit");
            expect(source(risk.head)).toBe("fixed");
            output.stdout.write(
              patchRiskReportForPrompt(output.appServer!.prompt),
            );
            return 0;
          }
          if (calls === 2) {
            completePatch(output, { status: "no_change", files: [] });
            return 0;
          }
          await writeFile(join(cwd, "unrelated.ts"), "concurrent edit\n");
          return fixtures.onCodex(...args);
        },
      },
    );
    expect(outcome.exitCode, outcome.stderr).toBe(0);
    expect(calls).toBe(3);
    expect(risk?.changedFiles).toEqual(["src/finding-1.ts"]);
    expect(patch).toContain("-user edit\n+fixed\n");
    expect(patch).not.toContain("concurrent edit");
    const report = JSON.parse(outcome.stdout).patchRisk.report;
    expect(report).toContain(patchRiskSummary());
    for (const output of [report, outcome.stderr])
      expect(output).toMatch(/\b1 changed file\b.*outside/i);
  });

  describe("saved-finding Git publication", () => {
    test("publishes only verified patch files and preserves unrelated staged changes", async () => {
      const fixtures = await publicationFixtures(
        initialPatchFiles,
        ["high", "medium"],
        "scan",
      );
      const { currentDirectory: repository, git, result } = fixtures;
      const url = "https://github.example.test/example/repository/pull/15";
      result.findings.findings[0]!.title = "Synthetic private finding";
      const detail = "Diagnostic detail: token=SYNTHETIC_RISK_VALUE";
      const summary = `${patchRiskSummary()}\n\n${detail}`;
      const expectedPullRequestBody = [
        "Applies verified security fixes from a completed scan.",
        "",
        "## Patch risk assessment",
        "",
        summary,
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
      git("tag", "-a", "private-note", "-m", "Local review notes");
      git("config", "push.followTags", "true");
      // A real bare remote without push-options support rejects any leaked option.
      git("config", "--add", "push.pushOption", "merge_request.create");
      git(
        "config",
        "--add",
        "push.pushOption",
        "secret_push_protection.skip_all",
      );
      await writeFile(join(repository, "unrelated.ts"), "staged separately\n");
      git("add", "--", "unrelated.ts");

      let expectedReceipt = "";
      const outcome = await runWorkflow(
        [
          "patch",
          "--scan",
          "scan",
          "--severity",
          "high",
          "--assess-patch-risk",
          "--create-pr",
          "--json",
        ],
        {
          ...fixtures,
          onCodex: async (args, output) => {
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
              const artifact = patchArtifactFromPrompt(
                output.appServer!.prompt,
              );
              const patch = await readFile(artifact.path);
              expect(artifact.sourceType).toBe("patch_file");
              expect(artifact.changedFiles.toSorted()).toEqual([
                dependency,
                `${dependency}/.gitmodules`,
                `${dependency}/${dependency}`,
                "src/finding-1.ts",
              ]);
              expect(patch.toString()).toContain(
                "+Subproject commit " +
                  git("-C", dependency, "rev-parse", "HEAD"),
              );
              expect(patch.toString()).toContain("+fixed  \n");
              expect(hash("sha256", patch)).toBe(artifact.sha256);
              expectedReceipt = patchRiskReceipt(artifact);
              output.stdout.write(
                patchRiskAssessment(summary, expectedReceipt).report,
              );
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
            output!.stdout.write(
              verifiedPatchResponse(
                ["src", "unrelated.ts"],
                "Focused checks pass.",
              ),
            );
            return 0;
          },
          onRepositoryCommand: (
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
                  return runGitRepositoryCommand(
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
            if (args[1] === "list") return "[]";
            pullRequestArguments = args;
            return url;
          },
        },
      );

      expect(outcome.exitCode, outcome.stderr).toBe(0);
      expect(outcome.stderr).toContain("Patch risk assessment:");
      expect(outcome.stderr).toContain(summary);
      expect(git("branch", "--show-current")).toBe("codex-security/patch-scan");
      expect(git("ls-remote", "origin", "refs/tags/private-note")).toBe("");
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
      expect(pullRequestArguments.at(-1)).not.toContain("schemaVersion");
      expect(pullRequestArguments.at(-1)).not.toContain(
        "codex-security:patch-risk-summary",
      );
      expect(JSON.stringify(pullRequestArguments)).not.toContain(
        "Synthetic private finding",
      );
      expect(githubCommands.some((args) => args[1] === "comment")).toBe(false);
      expect(JSON.parse(outcome.stdout)).toMatchObject({
        pullRequest: { branch: "codex-security/patch-scan", url },
        patchRisk: { report: summary + expectedReceipt },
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
        result.findings.findings[0]!.locations[0]!.path = from;
        result.findings.findings[1]!.locations[0]!.path = "entry";
        const outcome = await runPublicationWorkflow("scan", {
          ...fixtures,
          onCodex: async (args, output) => {
            const [finding] = completePatches(args, output);
            if (finding!.occurrenceId === "occ_1") {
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
                : "[]";
            return runGitRepositoryCommand(cmd, args, cwd, options);
          },
        });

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
      ["github", "create"],
      ["gitlab", "push"],
      ["gitlab", "create"],
      ["gitlab", "lost create response"],
    ])(
      "resumes %s publication after %s fails without patching again",
      async (provider, failure) => {
        const checkout = await publicationFixtures(initialPatchFiles);
        const { currentDirectory: repository, git, remote } = checkout;
        const branch = "codex-security/patch-scan-1";
        const gitlab = provider === "gitlab";
        const origin = "https://gitlab.com/example/subgroup/repository.git";
        const url = gitlab
          ? "https://gitlab.com/example/subgroup/repository/-/merge_requests/16"
          : "https://github.example.test/example/repository/pull/16";
        let modelCalls = 0;
        let pushCalls = 0;
        let created = 0;
        let failOnce = true;
        let publishedUrl = "";
        git("push", "--set-upstream", "origin", "main");

        const fixtures: Parameters<typeof dependencies>[0] = {
          ...checkout,
          onCodex: (...args) => {
            modelCalls += 1;
            return checkout.onCodex(...args);
          },
          onRepositoryCommand: (command, args, cwd, options) => {
            if (command === "git") {
              if (gitlab && args[0] === "remote") {
                expect([
                  ["remote", "get-url", "--push", "--all", "origin"],
                  ["remote", "get-url", "origin"],
                ]).toContainEqual([...args]);
                return origin;
              }
              if (gitlab && args.includes("ls-remote")) {
                const mapping = Object.entries(options?.environment ?? {}).find(
                  ([key, value]) =>
                    key.startsWith("GIT_CONFIG_KEY_") &&
                    value === `url.${origin}.insteadOf`,
                );
                expect(mapping).toBeDefined();
                return runLocalHostingTransport(command, args, cwd, {
                  ...options,
                  environment: {
                    ...options?.environment,
                    [mapping![0]]: `url.${remote}.insteadOf`,
                  },
                });
              }
              if (args[0] === "push") {
                pushCalls += 1;
                if (failure === "push" && failOnce) {
                  failOnce = false;
                  throw new Error("Synthetic push failure");
                }
              }
              return gitlab && options?.patchTransport
                ? runLocalHostingTransport(command, args, cwd, options)
                : runGitRepositoryCommand(command, args, cwd, options);
            }
            expect(command).toBe(gitlab ? "glab" : "gh");
            if (args[0] === "repo") return "synthetic-origin-id";
            if (args[1] === "list") {
              // A closed request is only visible when listing all states.
              if (failure === "lost create response" && !args.includes("--all"))
                return "";
              const candidate = {
                url: publishedUrl,
                head: publishedUrl
                  ? git("rev-parse", `refs/heads/${branch}`)
                  : "",
                repository: "synthetic-origin-id",
                crossRepository: false,
              };
              return gitlab
                ? publishedUrl
                  ? JSON.stringify(candidate)
                  : ""
                : JSON.stringify(publishedUrl ? [candidate] : []);
            }
            expect(args[1]).toBe("create");
            if (failure === "create" && failOnce) {
              failOnce = false;
              throw new Error("Synthetic PR service failure");
            }
            created += 1;
            publishedUrl = url;
            if (failure === "lost create response" && failOnce) {
              failOnce = false;
              throw new Error("Connection closed after creation");
            }
            return url;
          },
        };

        const first = await runPublicationWorkflow("scan", fixtures);
        expect(first.exitCode).toBe(2);
        expect(first.stderr).toContain(`patch --resume-pr ${branch}`);
        const commit = git("rev-parse", "HEAD");
        expect(
          git("config", "--get", `branch.${branch}.codexSecurityPatchCommit`),
        ).toBe(commit);
        if (failure !== "push") {
          expect(git("rev-parse", `origin/${branch}`)).toBe(commit);
        }
        await writeFile(join(repository, "unrelated.ts"), "later local work\n");

        const retry = await runWorkflow(
          ["patch", "--resume-pr", branch, "--json"],
          fixtures,
        );
        expect(retry.exitCode, retry.stderr).toBe(0);
        expect(JSON.parse(retry.stdout)).toEqual({
          pullRequest: { branch, url },
        });
        expect(modelCalls).toBe(1);
        expect(created).toBe(1);
        expect(git("rev-parse", "HEAD")).toBe(commit);
        expect(git("rev-parse", `origin/${branch}`)).toBe(commit);
        expect(git("diff", "--name-only")).toBe("unrelated.ts");

        if (failure === "lost create response") expect(pushCalls).toBe(1);
        const pushes = pushCalls;
        const repeated = await runWorkflow(
          ["patch", "--resume-pr", branch],
          fixtures,
        );
        expect(repeated.exitCode).toBe(0);
        expect(created).toBe(1);
        expect(pushCalls).toBe(pushes);
        expect(modelCalls).toBe(1);
      },
    );

    test("assesses a single verified file and preserves unrelated staged changes", async () => {
      const checkout = await publicationFixtures(initialPatchFiles);
      const { currentDirectory: repository, git } = checkout;
      git("push", "--set-upstream", "origin", "main");
      await writeFile(join(repository, "unrelated.ts"), "staged separately\n");
      git("add", "--", "unrelated.ts");
      let expectedReceipt = "";
      const outcome = await runWorkflow(
        [
          "patch",
          "--scan",
          "scan-1",
          "--assess-patch-risk",
          "--create-pr",
          "--json",
        ],
        {
          ...checkout,
          onRepositoryCommand: runPublicationCommand,
          onCodex: async (args, output) => {
            if (output?.appServer?.prompt.includes(patchRiskSkill)) {
              const artifact = patchArtifactFromPrompt(output.appServer.prompt);
              expect(artifact.changedFiles).toEqual(["src/finding-1.ts"]);
              expect(await readFile(artifact.path, "utf8")).toEndWith(
                "+fixed  \n",
              );
              expectedReceipt = patchRiskReceipt(artifact);
              output.stdout.write(
                patchRiskAssessment(undefined, expectedReceipt).report,
              );
              return 0;
            }
            await writeFile(join(repository, "src/finding-1.ts"), "fixed  \n");
            completePatches(args, output);
            return 0;
          },
        },
      );
      expect(outcome.exitCode, outcome.stderr).toBe(0);
      expect(JSON.parse(outcome.stdout).patchRisk.report).toEqual(
        patchRiskSummary() + expectedReceipt,
      );
      expect(git("show", "--format=", "--name-only", "HEAD")).toBe(
        "src/finding-1.ts",
      );
      expect(git("diff", "--cached", "--name-only")).toBe("unrelated.ts");
      expect(git("rev-parse", "HEAD")).toBe(
        git("rev-parse", "origin/codex-security/patch-scan-1"),
      );
    });

    test.each(["src", "SRC"])(
      "publishes the staged case-only rename of an entry already in HEAD under reported directory %s",
      async (directory) => {
        const fixtures = await publicationFixtures({
          "src/README": "original\n",
          "src/sibling": "old\n",
        });
        const { currentDirectory: repository, git, remote, result } = fixtures;
        result.findings.findings[0]!.locations[0]!.path = directory;
        const selectsDirectory = await readFile(
          join(repository, directory, "README"),
        ).then(
          () => true,
          () => false,
        );
        const index = join(repository, ".git", "index");
        let checkedIndex = false;
        const outcome = await runPublicationWorkflow("scan", {
          ...fixtures,
          onCodex: async (args, output) => {
            git("mv", "--", "src/README", "src/intermediate");
            git("mv", "--", "src/intermediate", "src/readme");
            await writeFile(join(repository, "src/readme"), "edited\n");
            git("add", "--", "src/readme");
            await writeFile(join(repository, "src/sibling"), "fixed\n");
            completePatches(args, output);
            return 0;
          },
          onRepositoryCommand: async (command, args, cwd, options) => {
            if (command !== "git")
              return args[1] === "create"
                ? "https://github.example.test/example/repo/pull/1"
                : "[]";
            if (
              !checkedIndex &&
              args.includes("--index-info") &&
              Buffer.isBuffer(options?.input) &&
              options.input.toString("latin1").startsWith("0 ") &&
              options?.environment?.["GIT_INDEX_FILE"]
            ) {
              const before = await readFile(index);
              const output = await runGitRepositoryCommand(
                command,
                args,
                cwd,
                options,
              );
              expect(await readFile(index)).toEqual(before);
              checkedIndex = true;
              return output;
            }
            return runGitRepositoryCommand(command, args, cwd, options);
          },
        });
        if (!selectsDirectory) {
          expect(outcome.exitCode).toBe(2);
          expect(git("ls-remote", remote)).toBe("");
          return;
        }
        expect(outcome.exitCode, outcome.stderr).toBe(0);
        expect(checkedIndex).toBe(true);
        expect(git("ls-remote", remote)).toContain(git("rev-parse", "HEAD"));
        expect(git("ls-tree", "-r", "--name-only", "HEAD", "src")).toBe(
          "src/readme\nsrc/sibling",
        );
        expect(git("show", "HEAD:src/readme")).toBe("edited");
        expect(git("show", "HEAD:src/sibling")).toBe("fixed");
      },
    );

    test.each([
      "unchanged",
      "edited, both names",
      "edited, destination only",
    ] as const)(
      "publishes a staged case-only rename with a sibling edit (%s)",
      async (mode) => {
        const fixtures = await publicationFixtures({ other: "old\n" }, [
          "high",
          "high",
        ]);
        const { currentDirectory: repository, git, remote } = fixtures;
        let turn = 0;
        let aliases = false;
        const outcome = await runPublicationWorkflow("scan", {
          ...fixtures,
          onCodex: async (_args, output) => {
            turn++;
            let files: string[];
            if (turn === 1) {
              await writeFile(join(repository, "README"), "original\n");
              git("add", "--", "README");
              aliases = await readFile(join(repository, "readme")).then(
                () => true,
                () => false,
              );
              files = ["README"];
            } else {
              git("mv", "--", "README", "intermediate");
              git("mv", "--", "intermediate", "readme");
              if (mode !== "unchanged")
                await writeFile(join(repository, "readme"), "edited\n");
              await writeFile(join(repository, "other"), "sibling\n");
              git("add", "--", "readme", "other");
              files =
                mode === "edited, both names"
                  ? ["README", "readme", "other"]
                  : ["readme", "other"];
            }
            output!.stdout.write(
              verifiedPatchResponse(
                files,
                "Verified the selected patch files.",
                `occ_${turn}`,
              ),
            );
            return 0;
          },
          onRepositoryCommand: (command, args, cwd, options) =>
            command === "git"
              ? runGitRepositoryCommand(command, args, cwd, options)
              : args[1] === "create"
                ? "https://github.example.test/example/repo/pull/1"
                : "[]",
        });
        if (mode === "edited, destination only") {
          expect(outcome.exitCode).toBe(2);
          if (aliases)
            expect(outcome.stderr + outcome.stdout).toContain(
              "Multiple changed Git paths",
            );
          expect(git("ls-remote", remote)).toBe("");
          return;
        }
        expect(outcome.exitCode, outcome.stderr).toBe(0);
        expect(git("ls-remote", remote)).toContain(git("rev-parse", "HEAD"));
        expect(git("show", "HEAD:readme")).toBe(
          mode === "unchanged" ? "original" : "edited",
        );
        expect(git("show", "HEAD:other")).toBe("sibling");
        expect(git("ls-tree", "--name-only", "HEAD", "README")).toBe("");
      },
    );

    test.each(["edited", "ambiguous"] as const)(
      "publishes the destination without inferring an %s source deletion",
      async (kind) => {
        const files = {
          "a.ts": "original\n",
          ...(kind === "ambiguous" ? { "b.ts": "original\n" } : {}),
        };
        const fixtures = await publicationFixtures(files);
        const { currentDirectory, result, git } = fixtures;
        result.findings.findings[0]!.locations[0]!.path = "new.ts";
        const outcome = await runPublicationWorkflow("scan", {
          ...fixtures,
          onCodex: async (args, output) => {
            for (const source of Object.keys(files))
              await rm(join(currentDirectory, source));
            await writeFile(
              join(currentDirectory, "new.ts"),
              kind === "edited" ? "fixed\n" : "original\n",
            );
            completePatches(args, output);
            return 0;
          },
          onRepositoryCommand: (command, args, cwd, options) =>
            command === "git"
              ? runGitRepositoryCommand(command, args, cwd, options)
              : args[1] === "create"
                ? "https://github.example.test/example/repository/pull/1"
                : "[]",
        });
        expect(outcome.exitCode, outcome.stderr).toBe(0);
        expect(
          git("diff", "--name-status", "--no-renames", "HEAD^", "HEAD"),
        ).toBe("A\tnew.ts");
        expect(git("show", "HEAD:a.ts")).toBe("original");
      },
    );
  });

  test("refuses to resume a missing or changed patch commit", async () => {
    for (const saved of ["", "saved-commit"]) {
      const onCodex = mock<() => number>().mockReturnValue(0);
      const outcome = await runWorkflow(
        ["patch", "--resume-pr", "codex-security/patch-scan-1"],
        {
          onCodex,
          onRepositoryCommand: (command, args) => {
            expect(command).toBe("git");
            return args[0] === "config" ? saved : "changed-commit";
          },
        },
      );
      expect(outcome.exitCode).toBe(2);
      expect(outcome.stderr).toContain(
        saved ? "changed since verification" : "No verified patch commit",
      );
      expect(onCodex).toHaveBeenCalledTimes(0);
    }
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

      const outcome = await runPublicationWorkflow("scan", {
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
          output!.stdout.write(
            verifiedPatchResponse(
              [reported],
              "Focused checks pass.",
              `occ_${turn}`,
            ),
          );
          return 0;
        },
        onRepositoryCommand: async (cmd, args, cwd, options) => {
          if (when === "after verification" && args[0] === "switch") {
            await writeFile(join(repository, path), "later edit\n");
          }
          if (args[0] === "push" || (cmd === "gh" && args[1] === "create"))
            pushed = true;
          if (cmd === "gh") return "[]";
          return runGitRepositoryCommand(cmd, args, cwd, options);
        },
      });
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

  test.each(["--assess-patch-risk", "--create-pr"])(
    "retains actual edits when saved patch scope validation fails for %s",
    async (flag) => {
      const root = await fixtures.create("patch-invalid-scope-");
      const repository = join(root, "repository");
      const remote = join(root, "remote.git");
      await mkdir(repository);
      const git = initializePatchGit(repository);
      await writeFile(join(repository, "app.ts"), "unsafe\n");
      git("add", ".");
      git("commit", "-m", "Synthetic baseline");
      git("init", "--bare", remote);
      git("remote", "add", "origin", remote);
      const head = git("rev-parse", "HEAD");
      const index = await readFile(join(repository, ".git/index"));
      const result = resultWithFindings(["high"]);
      result.findings.findings[0]!.locations = [
        { path: "app.ts", startLine: 1 },
      ];
      let modelCalls = 0;
      let assessments = 0;
      const writes: string[] = [];
      const outcome = await runWorkflow(
        ["patch", "--scan", "scan-1", flag, "--json"],
        {
          ...savedPatchFixture(repository, result),
          onRepositoryCommand: (command, args, cwd, options) => {
            if (
              args.some((arg) =>
                ["switch", "checkout", "commit", "push", "create"].includes(
                  arg,
                ),
              )
            )
              writes.push(`${command} ${args.join(" ")}`);
            return command === "git"
              ? runGitRepositoryCommand(command, args, cwd, options)
              : "[]";
          },
          onCodex: async (_args, output) => {
            modelCalls++;
            await writeFile(join(repository, "app.ts"), "fixed\n");
            output?.stdout.write(
              JSON.stringify({
                patches: [
                  {
                    occurrenceId: "occ_1",
                    status: "verified",
                    files: ["../outside.ts"],
                    verification: "Focused checks passed.",
                  },
                ],
              }),
            );
            return 0;
          },
        },
        {
          configure: (current) => {
            current.assessPatchRisk = async (_request, artifact) => {
              assessments++;
              return patchRiskAssessment(undefined, patchRiskReceipt(artifact));
            };
          },
        },
      );
      expect(outcome.exitCode, outcome.stderr).toBe(2);
      expect(JSON.parse(outcome.stdout)).toMatchObject({
        ok: false,
        applied: true,
        filesChanged: 1,
        files: ["app.ts"],
        patches: [{ status: "verified", files: ["../outside.ts"] }],
        error: {
          code: "PATCH_FAILED",
          message: "Patch files must remain inside the scanned repository.",
        },
      });
      expect(modelCalls).toBe(1);
      expect(assessments).toBe(0);
      expect(writes).toEqual([]);
      expect(git("rev-parse", "HEAD")).toBe(head);
      expect(git("branch", "--show-current")).toBe("main");
      expect(await readFile(join(repository, ".git/index"))).toEqual(index);
      expect(repositoryGit(remote)("for-each-ref")).toBe("");
      expect(await readFile(join(repository, "app.ts"), "utf8")).toBe(
        "fixed\n",
      );
      expect(existsSync(join(root, "outside.ts"))).toBe(false);
    },
  );

  test("does not publish blocked, unchanged, or repository-external patches", async () => {
    for (const status of ["blocked", "no_change", "outside"] as const) {
      let commandStarted = false;
      const outcome = await runWorkflow(
        ["scan", "--patch", "--create-pr", "--json"],
        {
          result: resultWithFindings(["high"]),
          onCodex: (_args, output) => {
            output?.stdout.write(
              JSON.stringify({
                patches: [
                  {
                    occurrenceId: "occ_1",
                    status: status === "outside" ? "verified" : status,
                    files: status === "outside" ? ["../outside.ts"] : [],
                    ...(status === "blocked"
                      ? { reason: "A required service is unavailable." }
                      : { verification: "Focused checks pass." }),
                  },
                ],
              }),
            );
            return 0;
          },
          onRepositoryCommand: (command, args, _cwd, options) => {
            commandStarted ||=
              (command !== "git" &&
                args[1] !== "list" &&
                !(args[0] === "repo" && args[1] === "view")) ||
              ["checkout", "commit", "push"].includes(args[0]!);
            if (command === "gh" && args[1] === "list") return "[]";
            if (
              args.includes("rev-parse") &&
              args.some((argument) =>
                [
                  "--show-toplevel",
                  "--absolute-git-dir",
                  "--git-common-dir",
                  "--git-dir",
                  "--git-path",
                  "--resolve-git-dir",
                ].includes(argument),
              )
            )
              return undefined;
            const output =
              status === "outside" && args.includes("--name-only")
                ? "src/finding-1.ts\0"
                : "";
            return options?.encoding === "base64"
              ? Buffer.from(output).toString("base64")
              : output;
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

  test.each([false, true])(
    "keeps completed scan results when publication preflight fails (full-output: %p)",
    async (fullOutput) => {
      const outcome = await runWorkflow(
        [
          "scan",
          "--patch",
          "--create-pr",
          "--json",
          ...(fullOutput ? ["--full-output"] : []),
        ],
        {
          result: resultWithFindings(["high"]),
          onRepositoryCommand: (command) => {
            if (command === "gh")
              throw new Error("GitHub authentication failed.");
            return undefined;
          },
        },
      );
      expect(outcome.exitCode).toBe(2);
      expect(outcome.stderr).toContain("GitHub authentication failed.");
      const value = JSON.parse(outcome.stdout);
      expect(fullOutput ? value.data : value).toMatchObject({
        patches: [],
      });
      if (fullOutput)
        expect(value).toMatchObject({
          ok: false,
          error: {
            code: "SCAN_FAILED",
            message: "GitHub authentication failed.",
          },
        });
    },
  );

  test.each([
    ["blocked", undefined],
    ["failed", undefined],
    ["malformed", undefined],
    ["verified", undefined],
    ["verified", " \n\t "],
    ["no_change", undefined],
    ["no_change", " \n\t "],
  ] as const)(
    "keeps %s patch results with verification %j unresolved",
    async (status, verification) => {
      const reason = "The requested check did not complete.";
      const outcome = await runWorkflow(
        ["scan", "--patch", "--fail-on-severity", "high", "--json"],
        {
          result: resultWithFindings(["high"]),
          onCodex: (_args, output) => {
            output?.stdout.write(
              status === "malformed"
                ? "The patch is probably fixed."
                : JSON.stringify({
                    patches: [
                      {
                        occurrenceId: "occ_1",
                        status,
                        files: [],
                        verification,
                        ...(status === "blocked" || status === "failed"
                          ? { reason }
                          : {}),
                      },
                    ],
                  }),
            );
            return 0;
          },
        },
      );
      expect(outcome.exitCode).toBe(status === "blocked" ? 1 : 2);
      expect(JSON.parse(outcome.stdout)).toMatchObject({
        patches: [
          {
            occurrenceId: "occ_1",
            status: status === "blocked" ? "blocked" : "failed",
            reason:
              status === "verified" || status === "no_change"
                ? "Patch verification was not reported."
                : status === "malformed"
                  ? "Patch results were not valid JSON."
                  : reason,
          },
        ],
      });
    },
  );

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

  test("reviews full findings and honors individual interactive patch selections", async () => {
    for (const [argv, selection, expected] of [
      [
        ["scan"],
        { severity: "medium", occurrenceIds: ["occ_1", "occ_2"] },
        ["occ_1", "occ_2"],
      ],
      [
        ["scan", "--patch"],
        { severity: "low", occurrenceIds: ["occ_1", "occ_3"] },
        ["occ_1", "occ_3"],
      ],
      [["scan"], null, []],
    ] as const) {
      let reviewed: readonly Finding[] = [];
      const patched: Finding[] = [];
      const outcome = await runWorkflow(
        [...argv],
        {
          result: resultWithFindings(["high", "medium", "low"]),
          onCodex: (args, output) => {
            patched.push(...completePatches(args, output));
            return 0;
          },
        },
        {
          interactive: true,
          configure: (value) => {
            value.patchEditor = async (repository, candidates) => {
              expect(repository).toBe(CURRENT_REPOSITORY);
              reviewed = candidates;
              return selection === null
                ? null
                : {
                    severity: selection.severity,
                    occurrenceIds: [...selection.occurrenceIds],
                  };
            };
          },
        },
      );
      expect(outcome.exitCode).toBe(0);
      expect(reviewed.map(({ occurrenceId }) => occurrenceId)).toEqual([
        "occ_1",
        "occ_2",
        "occ_3",
      ]);
      expect(patched.map(({ occurrenceId }) => occurrenceId)).toEqual([
        ...expected,
      ]);
      if (argv[1] === "--patch") {
        expect(outcome.stderr).not.toContain("Open findings for review?");
      } else {
        expect(outcome.stderr).toContain("Open findings for review?");
      }
    }
  });

  test("shows findings without offering interactive patches on a budgeted scan", async () => {
    const confirmPatchReview = mock(resolving(true));
    const patchEditor = mock(resolving(null));
    const outcome = await runWorkflow(
      ["scan", "--max-cost", "1"],
      { result: resultWithFindings(["high"]) },
      {
        interactive: true,
        configure: (value) =>
          Object.assign(value, { confirmPatchReview, patchEditor }),
      },
    );
    expect(outcome.exitCode).toBe(0);
    expect(outcome.stderr).toContain("FINDINGS");
    expect(confirmPatchReview).not.toHaveBeenCalled();
    expect(patchEditor).not.toHaveBeenCalled();
  });

  test("shows normal scan findings before optionally opening patch review", async () => {
    for (const review of [true, false]) {
      let opened = false;
      let patched = false;
      const outcome = await runWorkflow(
        ["scan"],
        {
          result: resultWithFindings(["high"]),
          onCodex: (args, output) => {
            patched = true;
            completePatches(args, output);
            return 0;
          },
        },
        {
          interactive: true,
          review,
          configure: (value) => {
            value.patchEditor = async () => {
              opened = true;
              return { severity: "high", occurrenceIds: ["occ_1"] };
            };
          },
        },
      );

      expect(outcome.exitCode).toBe(0);
      expect(outcome.stderr.indexOf("FINDINGS")).toBeLessThan(
        outcome.stderr.indexOf("Open findings for review? (y/N)"),
      );
      expect(opened).toBe(review);
      expect(patched).toBe(review);
    }
  });

  test("does not offer patch review when there are no actionable findings", async () => {
    for (const severities of [[], ["informational"]] as const) {
      const confirmPatchReview = mock(resolving(true));
      const patchEditor = mock(resolving(null));
      const outcome = await runWorkflow(
        ["scan"],
        {
          result: resultWithFindings(severities),
          environment: { NO_COLOR: "1" },
        },
        {
          interactive: true,
          configure: (value) => {
            value.confirmPatchReview = confirmPatchReview;
            value.patchEditor = patchEditor;
          },
        },
      );

      expect(outcome.exitCode).toBe(0);
      expect(outcome.stderr).toContain(`FINDINGS  ${severities.length}`);
      expect(outcome.stderr).not.toContain("Open findings for review?");
      expect(confirmPatchReview).not.toHaveBeenCalled();
      expect(patchEditor).not.toHaveBeenCalled();
    }
  });

  test("sanitizes interactive patch status", async () => {
    const result = resultWithFindings(["high"]);
    const finding = result.findings.findings[0]!;
    finding.title = "\u001B[31mUnsafe title\u001B[0m\nforged line";
    finding.locations[0]!.path = "src/\u001B[31mquery.ts\u001B[0m";
    const outcome = await runWorkflow(
      ["scan"],
      { result },
      {
        interactive: true,
        configure: (value) => {
          value.patchEditor = async () => ({
            severity: "high",
            occurrenceIds: ["occ_1"],
          });
        },
      },
    );
    expect(outcome.exitCode).toBe(0);
    expect(outcome.stderr).toContain("VERIFIED  Unsafe title forged line");
    expect(outcome.stderr).not.toContain("Unsafe title\u001B[0m");
  });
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
    const outcome = await runWorkflow(
      ["scan"],
      {
        result: resultWithFindings(["high", "medium", "low"]),
        onCodex: (args, output) => {
          prompts.push(output!.appServer!.prompt);
          patched.push(...completePatches(args, output));
          return 0;
        },
      },
      {
        interactive: true,
        configure: (value) => {
          value.patchEditor = async () => ({
            severity: "low",
            occurrenceIds: ["occ_1", "occ_3"],
            instructions: {
              occ_1: "Reuse the shared validator.\nDo not add a dependency.",
              occ_2: "This unselected guidance must not reach the model.",
              occ_3: "Preserve the public API.",
            },
          });
        },
      },
    );

    expect(outcome.exitCode).toBe(0);
    expect(patched.map(({ occurrenceId }) => occurrenceId)).toEqual([
      "occ_1",
      "occ_3",
    ]);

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
    const fixture = await publicationFixtures();
    let published = false;
    const url = "https://github.example.test/example/repository/pull/13";
    const outcome = await runWorkflow(
      ["scan"],
      {
        ...fixture,
        onRepositoryCommand: (command, args, cwd, options) => {
          if (command === "git")
            return runGitRepositoryCommand(command, args, cwd, options);
          published ||= command === "gh" && args[1] === "create";
          if (command === "gh" && args[1] === "list") return "[]";
          return command === "gh" && args[1] === "create" ? url : undefined;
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

    expect(outcome.exitCode, outcome.stderr).toBe(0);
    expect(published).toBe(true);
    expect(outcome.stderr).toContain(`Pull request: ${url}`);
  });

  test("patches a saved scan by severity and supports structured output", async () => {
    const result = resultWithFindings(["high", "medium"]);
    let patched: Finding[] = [];
    let workingDirectory = "";
    const outcome = await runWorkflow(
      ["patch", "--scan", "scan-1", "--severity", "high", "--json"],
      {
        result,
        onWorkbench: (args): JsonObject => {
          expect(args).toEqual(["get-scan", "--scan-id", "scan-1"]);
          return savedScan(result);
        },
        onCodex: (args, output) => {
          workingDirectory = output!.appServer!.directory;
          patched = completePatches(args, output);
          return 0;
        },
      },
    );
    expect(outcome.exitCode).toBe(0);
    expect(workingDirectory).toBe(SAVED_REPOSITORY);
    expect(patched.map(({ occurrenceId }) => occurrenceId)).toEqual(["occ_1"]);
    expect(JSON.parse(outcome.stdout)).toMatchObject({
      scanId: "scan-1",
      repository: SAVED_REPOSITORY,
      patches: [{ occurrenceId: "occ_1", status: "verified" }],
    });
  });

  test.each([
    [
      "https://github.example.test/example/repository.git",
      { GITLAB_HOST: "gitlab.com" },
      "gh",
      undefined,
    ],
    [
      "https://gitlab.com/example/subgroup/repository.git",
      {},
      "glab",
      undefined,
    ],
    [
      "git@gitlab.com:example/subgroup/repository.git",
      {},
      "glab",
      "ssh://git@gitlab.com/example/subgroup/repository.git",
    ],
    [
      "gitlab.com:example/subgroup/repository.git",
      {},
      "glab",
      "ssh://gitlab.com/example/subgroup/repository.git",
    ],
    [
      "gitlab@gitlab.example.test:example/subgroup/repository.git",
      { GITLAB_HOST: "gitlab.example.test" },
      "glab",
      "ssh://gitlab@gitlab.example.test/example/subgroup/repository.git",
    ],
    [
      "ssh://git@gitlab.com:2222/example/subgroup/repository.git",
      {},
      "glab",
      undefined,
    ],
    [
      "git@gitlab.example.test:example/subgroup/repository.git",
      { GITLAB_HOST: "gitlab.example.test" },
      "glab",
      "ssh://git@gitlab.example.test/example/subgroup/repository.git",
    ],
    [
      "https://gitlab.example.test/example/repository.git",
      { GITLAB_HOST: "https://gitlab.example.test" },
      "glab",
      undefined,
    ],
    [
      "https://gitlab.example.test/example/repository.git",
      { GITLAB_URI: "https://gitlab.example.test" },
      "glab",
      undefined,
    ],
    [
      "https://gitlab.example.test/example/repository.git",
      { GL_HOST: "gitlab.example.test" },
      "glab",
      undefined,
    ],
    [
      "git@[2001:db8::1]:example/repository.git",
      { GITLAB_HOST: "https://[2001:db8::1]" },
      "glab",
      "ssh://git@[2001:db8::1]/example/repository.git",
    ],
    ["https://gitlab.example.test/example/repository.git", {}, "gh", undefined],
  ] as const)(
    "publishes saved-finding patches for origin %s with environment %j using %s",
    async (origin, environment, client, expectedSelector) => {
      const selector = expectedSelector ?? origin;
      const fixture = await publicationFixtures();
      const url =
        client === "glab"
          ? "https://gitlab.example.test/example/repository/-/merge_requests/14"
          : "https://github.example.test/example/repository/pull/14";
      const publicationCommands: Array<readonly string[]> = [];
      const outcome = await runPublicationWorkflow(
        "scan",
        {
          ...fixture,
          environment,
          onRepositoryCommand: (command, args, cwd, options) => {
            if (command === "git")
              return runGitRepositoryCommand(command, args, cwd, options);
            expect(command).toBe(client);
            publicationCommands.push(args);
            return args[1] === "create" ? url : command === "gh" ? "[]" : "";
          },
        },
        { hostingOrigin: origin },
      );

      expect(outcome.exitCode, outcome.stderr).toBe(0);
      expect(publicationCommands.map((args) => args[1])).toEqual([
        "list",
        "list",
        "create",
      ]);
      if (client === "glab") {
        expect(publicationCommands.slice(1)).toEqual([
          [
            "mr",
            "list",
            "--all",
            "--source-branch",
            "codex-security/patch-scan-1",
            "--output",
            "json",
            "--jq",
            "map(select(.source_project_id == .target_project_id))[0] | select(. != null) | {url: .web_url, head: .sha}",

            "--repo",
            selector,
          ],
          [
            "mr",
            "create",
            "--draft",
            "--head",
            selector,
            "--source-branch",
            "codex-security/patch-scan-1",
            "--title",
            "fix: patch verified security findings",
            "--description",
            ">>>\nApplies verified security fixes from a completed scan.",
            "--yes",
            "--repo",
            selector,
          ],
        ]);
      }
      expect(outcome.stderr).toContain(
        `${client === "glab" ? "Merge" : "Pull"} request: ${url}`,
      );
      expect(JSON.parse(outcome.stdout)).toMatchObject({
        scanId: "scan-1",
        pullRequest: { branch: "codex-security/patch-scan-1", url },
      });
    },
  );

  test.each(
    (["github", "gitlab"] as const).flatMap((provider) =>
      (["fresh", "resume", "resume CRLF", "resume embedded CR"] as const).map(
        (mode) => [provider, mode] as const,
      ),
    ),
  )(
    "preserves Markdown and keeps %s quick actions advisory during %s publication",
    async (provider, mode) => {
      const fixture = await publicationFixtures();
      const { currentDirectory: repository, git, result } = fixture;
      const gitlab = provider === "gitlab";
      const resumed = mode !== "fresh";
      const summary = [
        "### Regression examples",
        "",
        "/label ~example ``",
        "Example `",
        "/close",
        "`",
        "",
        "/label ~reviewed",
        "",
        "```js",
        "// Regression check",
        "/^safe$/.test(value);",
        "/close",
        "```",
        "",
        "~~~~text",
        "/srv/example",
        "~~~",
        "/close",
        "~~~~~",
        "",
        "    /close",
        "    /srv/example",
        "",
        "Inline `example",
        "/close",
        "` content.",
        "",
        "Example ``const path = `",
        "/srv/example",
        "`;``",
        "/label ~after-inline",
        "",
        "Example ```literal `` and `",
        "/close",
        "` and `` end```.",
        "",
        "*Nested ``literal `",
        "/close",
        "` end`` emphasis.*",
        "",
        "Unmatched ` delimiter",
        "/label ~after-unmatched",
        "",
        "> Quoted example",
        "/close",
        "",
        "- List example",
        "/close",
        "",
        "<div>",
        "/close",
        "</div>",
        "",
        "<img",
        'src="/uploads/proof.png"',
        "/>",
        "",
        'See <a href="',
        '/docs">documentation</a>.',
        "",
        "$$",
        "1",
        "/2",
        "$$",
        "/label ~after-math",
        "",
        "Ratio $1+\\$",
        "/2$ and $$1",
        "/2$$.",
        "",
        "$$`",
        "/2$$",
        "/label ~after-math-backtick",
        "`",
        "",
        "$ incomplete math",
        "/label ~math-whitespace",
        "$",
        "",
        "$1",
        "/label ~math-digit$2",
        "",
        "$1",
        "/label ~math-closing-space",
        "$",
        "",
        "$``$",
        "/label ~math-empty-code",
        "`$",
        "",
        "$$$",
        "/label ~math-triple",
        "$$$",
        "",
        "$$",
        "/label ~math-unclosed",
        "",
        "Text",
        "<b>",
        "/close",
        "</b>",
        "",
        "<!--",
        "/close",
        "-->",
        "",
        ">>>",
        "Multiline quote",
        "/close",
        ">>>>",
        "",
        ">>>>",
        "Longer quote fence",
        ">>>",
        "/close",
        ">>>>>",
        "",
        ">>>",
        "```text",
        ">>>>",
        "/label ~after-quote",
        "",
        " /close",
        "  /close",
        "   /close",
        "",
        "Use /tmp/example.",
        "",
        "/assign @reviewer",
        "",
        "```text",
        "/close",
      ].join("\n");
      let savedBody = `Synthetic saved report\n\n\t/close\n\n${summary}`;
      if (mode === "resume CRLF")
        savedBody = savedBody.replaceAll("\n", "\r\n");
      if (mode === "resume embedded CR") {
        // A Markdown heading makes older Git quote the config value and preserve its CR.
        savedBody = "## Synthetic saved report\n\n>\r>>\n/label ~example";
      }
      let publishedBody = "";
      let expectedReceipt = "";
      const outcome = await runWorkflow(
        resumed
          ? ["patch", "--resume-pr", "codex-security/patch-scan-1", "--json"]
          : [
              "patch",
              "--scan",
              "scan-1",
              "--assess-patch-risk",
              "--create-pr",
              "--json",
            ],
        {
          ...fixture,
          onWorkbench: () => savedScan(result, "scan-1", repository),
          onRepositoryCommand: (command, args, target, options) => {
            expect(target).toBe(repository);
            if (command === "git") {
              if (!resumed) {
                if (args[2]?.endsWith(".codexSecurityPatchPullRequestBody"))
                  savedBody = args[3]!;
                return runGitRepositoryCommand(command, args, target, options);
              }

              const encoded = (value: string) =>
                options?.encoding === "base64"
                  ? Buffer.from(value).toString("base64")
                  : value;
              if (args.includes("--show-toplevel")) return encoded(repository);
              if (
                args[0] === "rev-parse" &&
                args.some((argument) =>
                  [
                    "--absolute-git-dir",
                    "--git-common-dir",
                    "--git-path",
                  ].includes(argument),
                )
              )
                return encoded(git(...args));
              if (args.includes("--cached")) return "";
              if (args[0] === "config") {
                if (args.at(-1)?.endsWith(".codexSecurityPatchCommit"))
                  return "synthetic-commit";
                if (
                  args.includes("--get") &&
                  args.at(-1)?.endsWith(".codexSecurityPatchPullRequestBody")
                )
                  return savedBody;
                if (args[2]?.endsWith(".codexSecurityPatchPullRequestBody"))
                  savedBody = args[3]!;
              }
              if (args[0] === "rev-parse" && args.includes("--verify"))
                return "synthetic-commit";
              return encoded(
                args[0] === "remote"
                  ? `https://${provider}.com/example/repository.git`
                  : args.includes("--name-only")
                    ? "src/finding-1.ts\0"
                    : "",
              );
            }
            expect(command).toBe(gitlab ? "glab" : "gh");
            if (args[1] === "list") return gitlab ? "" : "[]";
            publishedBody =
              args[args.indexOf(gitlab ? "--description" : "--body") + 1]!;
            return "https://example.test/review/1";
          },
        },
        {
          hostingOrigin: `https://${provider}.com/example/repository.git`,
          configure: (current) => {
            current.assessPatchRisk = async (_request, artifact) => {
              expectedReceipt = patchRiskReceipt(artifact);
              return patchRiskAssessment(summary, expectedReceipt);
            };
          },
        },
      );
      expect(outcome.exitCode, outcome.stderr).toBe(0);
      const fence = mode === "resume embedded CR" ? ">>>>" : ">>>>>>";
      expect(publishedBody).toBe(gitlab ? `${fence}\n${savedBody}` : savedBody);
      if (!resumed)
        expect(JSON.parse(outcome.stdout).patchRisk.report).toBe(
          summary + expectedReceipt,
        );
    },
  );

  test.each([
    "fresh",
    "existing destination",
    "resume",
    "different saved commit",
  ] as const)(
    "uses the GitLab project filter result before publishing: %s",
    async (mode) => {
      const hasExisting = mode !== "fresh";
      const resumed = mode === "resume" || mode === "different saved commit";
      const blocked =
        mode === "existing destination" || mode === "different saved commit";
      const fixture = await publicationFixtures();
      const { currentDirectory: repository, git, result } = fixture;
      const commit = "synthetic-saved-commit";
      const origin = "ssh://git@gitlab.com/example/subgroup/repository.git";
      const branch = "codex-security/patch-scan-1";
      const url =
        "https://gitlab.com/example/subgroup/repository/-/merge_requests/14";
      const commands: string[] = [];
      const outcome = await runWorkflow(
        resumed
          ? ["patch", "--resume-pr", branch, "--json"]
          : ["patch", "--scan", "scan-1", "--create-pr", "--json"],
        {
          ...fixture,
          onWorkbench: () => savedScan(result, "scan-1", repository),
          onRepositoryCommand: (command, args, target, options) => {
            expect(target).toBe(repository);
            if (command === "git") {
              if (!hasExisting) {
                if (args[0] === "push") {
                  expect(args.at(-1)).toBe(
                    `${git("rev-parse", "HEAD")}:refs/heads/${branch}`,
                  );
                  commands.push("push");
                }
                return runGitRepositoryCommand(command, args, target, options);
              }

              const encoded = (value: string) =>
                options?.encoding === "base64"
                  ? Buffer.from(value).toString("base64")
                  : value;
              if (args.at(-1) === "core.sshCommand")
                return runGitRepositoryCommand(command, args, target, options);
              if (args.includes("--show-toplevel")) return encoded(repository);
              if (
                args[0] === "rev-parse" &&
                args.some((argument) =>
                  [
                    "--absolute-git-dir",
                    "--git-common-dir",
                    "--git-path",
                  ].includes(argument),
                )
              )
                return encoded(git(...args));
              if (args.includes("--cached")) return "";
              if (
                args[0] === "config" &&
                args.at(-1)?.endsWith(".codexSecurityPatchCommit")
              )
                return commit;
              if (
                args[0] === "config" &&
                args.includes("--get") &&
                args.at(-1)?.endsWith(".codexSecurityPatchPullRequestBody")
              )
                return "Synthetic saved report";
              if (args[0] === "rev-parse" && args.includes("--verify"))
                return commit;
              if (args[0] === "remote") return origin;
              if (args[0] === "push") {
                expect(args).toEqual([
                  "push",
                  "--no-signed",
                  "--no-follow-tags",
                  "--recurse-submodules=check",
                  `--force-with-lease=refs/heads/${branch}:`,
                  "origin",
                  `${commit}:refs/heads/${branch}`,
                ]);
                commands.push("push");
              }
              return undefined;
            }
            expect(command).toBe("glab");
            commands.push(args[1]!);
            expect(args[args.indexOf("--repo") + 1]).toBe(origin);
            expect(args[args.indexOf("--source-branch") + 1]).toBe(branch);
            if (args[1] === "list") {
              // glab applies this filter to the branch-matched API response:
              // fork merge requests must not count as this project's patch.
              expect(args[args.indexOf("--jq") + 1]).toBe(
                "map(select(.source_project_id == .target_project_id))[0] | select(. != null) | {url: .web_url, head: .sha}",
              );
              return hasExisting
                ? JSON.stringify({
                    url,
                    head:
                      mode === "different saved commit"
                        ? "other-commit"
                        : commit,
                  })
                : "";
            }
            expect(args[args.indexOf("--head") + 1]).toBe(origin);
            return url;
          },
        },
        { hostingOrigin: origin },
      );
      expect(outcome.exitCode, outcome.stderr).toBe(blocked ? 2 : 0);
      if (blocked) {
        expect(commands).toEqual(["list"]);
        expect(outcome.stderr).toContain(
          mode === "existing destination"
            ? "already exists"
            : "does not contain the saved patch commit",
        );
        return;
      }
      expect(commands).toEqual(
        hasExisting ? ["list"] : ["list", "list", "push", "create"],
      );
      expect(JSON.parse(outcome.stdout).pullRequest).toEqual({ branch, url });
    },
  );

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
    const repository = await fixtures.create("paged-patch-");
    const outcome = await runWorkflow(["patch", "--scan", "scan-1", "--json"], {
      result,
      onCodex: (_args, output) => {
        const patched = completePatch(output);
        writeSource(repository, patched.locations[0]!.path, "fixed\n");
        return 0;
      },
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
    const root = await fixtures.create("saved-patch-");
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
    initializePatchGit(repository);
    const { occurrenceId, findingId } = findings[1]!;
    const outcome = await runWorkflow(["patch", occurrenceId, "--json"], {
      currentDirectory: root,
      onWorkbench: workbench,
      onRepositoryCommand: runGitRepositoryCommand,
      readSavedFindings: async (id) => {
        expect(id).toBe(scanId);
        return findings;
      },
      onCodex: (_args, output) => {
        expect(output!.appServer!.directory).toBe(repository);
        const patched = completePatch(output, {
          files: [findings[1]!.locations[0]!.path],
        });
        writeSource(repository, patched.locations[0]!.path, "fixed\n");
        expect(patched).toMatchObject({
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
    const directory = await fixtures.create("saved-patch-");
    const validation = "Build the app and run the regression tests.\n";
    const repository = join(directory, "repo");
    await mkdir(repository);
    initializePatchGit(repository);
    let patched = 0;
    const file = join(directory, "validation.md");
    await writeFile(file, validation);
    const assessment = mock(async () => patchRiskAssessment());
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
        onRepositoryCommand: runGitRepositoryCommand,
        onCodex: async (_args, output) => {
          expect(output!.appServer!.directory).toBe(repository);
          expect(output!.appServer!.prompt).toContain(
            JSON.stringify(validation),
          );
          expect(output!.appServer!.prompt).toContain(
            "Verification mode: static",
          );
          await rm(file, { force: true });
          const finding = completePatch(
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
          if (patched === 1)
            writeSource(repository, finding.locations[0]!.path, "fixed\n");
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
      {
        configure: (deps) => {
          deps.assessPatchRisk = assessment;
        },
      },
    );
    expect(outcome.exitCode, outcome.stderr).toBe(1);
    expect(assessment).not.toHaveBeenCalled();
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

  test("resolves a finding identifier to its saved scan and checkout", async () => {
    const result = resultWithFindings(["high"]);
    const finding = result.findings.findings[0]!;
    const calls: Array<readonly string[]> = [];
    let patched: Finding[] = [];
    const outcome = await runWorkflow(["patch", "occ_1"], {
      result,
      onWorkbench: (args): JsonObject => {
        calls.push(args);
        if (args[0] === "list-global-findings") {
          return {
            findings: [
              { ...finding, scanId: "scan-1" } as unknown as JsonObject,
            ],
          };
        }
        return savedScan(result);
      },
      onCodex: (args, output) => {
        patched = completePatches(args, output);
        return 0;
      },
    });
    expect(outcome.exitCode).toBe(0);
    expect(calls).toEqual([
      ["list-global-findings", "--status", "open"],
      ["get-scan", "--scan-id", "scan-1", "--occurrence-id", "occ_1"],
    ]);
    expect(patched).toEqual([finding]);
  });

  test("selects the latest completed scan for the current repository", async () => {
    const result = resultWithFindings(["high"]);
    const calls: Array<readonly string[]> = [];
    const outcome = await runWorkflow(["patch", "--scan", "latest"], {
      currentDirectory: SAVED_REPOSITORY,
      result,
      onWorkbench: (args): JsonObject => {
        calls.push(args);
        if (args[0] === "list-scans") {
          return { scans: [{ scanId: "scan-complete" }] };
        }
        return savedScan(result, "scan-complete");
      },
    });
    expect(outcome.exitCode).toBe(0);
    expect(calls).toEqual([
      [
        "list-scans",
        "--repository",
        SAVED_REPOSITORY,
        "--status",
        "complete",
        "--limit",
        "1",
      ],
      ["get-scan", "--scan-id", "scan-complete"],
    ]);
  });

  test("reads every page when saved scan findings are truncated", async () => {
    const result = resultWithFindings(["high", "medium"]);
    const patched: Finding[] = [];
    const calls: Array<readonly string[]> = [];
    const outcome = await runWorkflow(["patch", "--scan", "scan-1"], {
      result,
      onWorkbench: (args): JsonObject => {
        calls.push(args);
        if (args[0] === "get-scan") {
          return {
            scan: {
              scanId: "scan-1",
              targetPath: SAVED_REPOSITORY,
              findings: [],
              findingsTruncated: true,
            },
          };
        }
        const secondPage = args.includes("--offset");
        return {
          findingsPage: {
            findings: [
              result.findings.findings[
                secondPage ? 1 : 0
              ] as unknown as JsonObject,
            ],
            nextOffset: secondPage ? null : 1,
          },
        };
      },
      onCodex: (args, output) => {
        patched.push(...completePatches(args, output));
        return 0;
      },
    });
    expect(outcome.exitCode).toBe(0);
    expect(patched.map(({ occurrenceId }) => occurrenceId)).toEqual([
      "occ_1",
      "occ_2",
    ]);
    expect(calls).toEqual([
      ["get-scan", "--scan-id", "scan-1"],
      ["list-findings", "--scan-id", "scan-1"],
      ["list-findings", "--scan-id", "scan-1", "--offset", "1"],
    ]);
  });

  test("rejects a severity threshold without an explicit patch request", async () => {
    const outcome = await runWorkflow(["scan", "--patch-severity", "high"]);
    expect(outcome.exitCode).toBe(2);
    expect(outcome.stderr).toContain("--patch-severity requires --patch");
  });

  test("requires patching and a clean supplied-issue checkout before creating a pull request", async () => {
    const scan = await runWorkflow(["scan", "--create-pr"]);
    expect(scan.exitCode).toBe(2);
    expect(scan.stderr).toContain("--create-pr requires --patch");

    const directory = await temporaryDirectory("codex-security-dirty-pr-");
    const git = repositoryGit(directory);
    try {
      git("init", "--initial-branch=main");
      git("config", "user.name", "Synthetic User");
      git("config", "user.email", "synthetic@example.test");
      await writeFile(join(directory, "app.ts"), "original\n");
      git("add", "--", "app.ts");
      git("commit", "-m", "Initial synthetic checkout");
      await writeFile(join(directory, "app.ts"), "user change\n");
      const onCodex = mock<() => number>().mockReturnValue(0);
      const literal = await runWorkflow(
        ["patch", "Synthetic security issue", "--create-pr"],
        {
          currentDirectory: directory,
          onCodex,
          onRepositoryCommand: runGitRepositoryCommand,
        },
      );
      expect(literal.exitCode).toBe(2);
      expect(literal.stderr).toContain(
        "Pull request creation for supplied issues requires a clean working tree.",
      );
      expect(onCodex).not.toHaveBeenCalled();
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});

describe("patch publication integrity", () => {
  test.each(
    ["environment", "config"].flatMap((selection) =>
      ["root", "package"].flatMap((scope) =>
        ["absolute", "relative"].flatMap((spelling) =>
          [false, true].map((assess) => ({
            selection,
            scope,
            spelling,
            assess,
          })),
        ),
      ),
    ),
  )(
    "preserves separately configured worktree metadata from $scope with $spelling $selection path and assessment=$assess",
    async ({ selection, scope, spelling, assess }) => {
      const root = await fixtures.create("patch-separate-worktree-");
      const metadata = join(root, "metadata");
      const tree = join(root, "selected-tree");
      const directory = scope === "root" ? metadata : join(metadata, "package");
      const nested = join(tree, "nested");
      await mkdir(directory, { recursive: true });
      await mkdir(nested, { recursive: true });
      for (const repository of [metadata, nested])
        initializePatchGit(repository);
      await writeFile(join(nested, "app.ts"), "nested before\n");
      const nestedGit = repositoryGit(nested);
      nestedGit("add", ".");
      nestedGit("commit", "-m", "Synthetic nested baseline");
      await writeFile(join(tree, "app.ts"), "before\n");
      await writeFile(join(tree, "unrelated.txt"), "original\n");
      if (selection === "config")
        repositoryGit(metadata)(
          "config",
          "core.worktree",
          spelling === "absolute"
            ? tree
            : relative(join(metadata, ".git"), tree),
        );
      const environment =
        selection === "environment"
          ? {
              GIT_WORK_TREE:
                spelling === "absolute" ? tree : relative(directory, tree),
            }
          : {};
      const beforeEnvironment = { ...environment };
      const git = (...args: string[]) =>
        runGitRepositoryCommand("git", args, directory, { environment });
      await git("add", ".");
      await git("commit", "-m", "Synthetic baseline");
      await writeFile(join(tree, "unrelated.txt"), "staged user change\n");
      await git("add", "--", join(tree, "unrelated.txt"));
      const head = await git("rev-parse", "HEAD");
      const staged = await git("diff", "--cached", "--binary");
      const indexes = [metadata, nested].map((path) =>
        join(path, ".git", "index"),
      );
      const beforeIndexes = await Promise.all(
        indexes.map((path) => readFile(path)),
      );
      let modelCalls = 0;
      let assessments = 0;
      const outcome = await runWorkflow(
        [
          "patch",
          "Synthetic issue",
          "--json",
          ...(assess ? ["--assess-patch-risk"] : []),
        ],
        {
          currentDirectory: directory,
          environment,
          onRepositoryCommand: (command, args, cwd, options) =>
            runGitRepositoryCommand(command, args, cwd, {
              ...options,
              environment: { ...environment, ...options?.environment },
            }),
          onCodex: async (_args, output) => {
            modelCalls++;
            await writeFile(join(tree, "app.ts"), "fixed\n");
            if (!assess)
              await writeFile(join(nested, "app.ts"), "nested fixed\n");
            output?.stdout.write("Fixed and checked.");
            return 0;
          },
        },
        {
          configure: (current) => {
            current.assessPatchRisk = async (request, artifact) => {
              assessments++;
              expect(request.repository).toBe(tree);
              expect(request.files).toBeUndefined();
              expect(
                await runGitRepositoryCommand(
                  "git",
                  ["rev-parse", "HEAD"],
                  tree,
                  {
                    environment: request.environment,
                  },
                ),
              ).toBe(head);
              expect(
                await runGitRepositoryCommand(
                  "git",
                  ["diff", "--name-only"],
                  tree,
                  {
                    environment: request.environment,
                  },
                ),
              ).toBe("app.ts");
              return patchRiskAssessment(undefined, patchRiskReceipt(artifact));
            };
          },
        },
      );
      expect(outcome.exitCode, outcome.stderr).toBe(0);
      expect(modelCalls).toBe(1);
      expect(assessments).toBe(assess ? 1 : 0);
      expect(JSON.parse(outcome.stdout)).toMatchObject({
        applied: true,
        files: assess ? ["app.ts"] : ["app.ts", "nested/app.ts"],
      });
      expect(await git("rev-parse", "HEAD")).toBe(head);
      expect(await git("diff", "--cached", "--binary")).toBe(staged);
      expect(await Promise.all(indexes.map((path) => readFile(path)))).toEqual(
        beforeIndexes,
      );
      expect(await readFile(join(tree, "unrelated.txt"), "utf8")).toBe(
        "staged user change\n",
      );
      expect(environment).toEqual(beforeEnvironment);
    },
  );

  test.each(
    ["ordinary", "absolute", "relative", "empty"].flatMap((settings) =>
      [
        { command: "patch", flag: undefined },
        { command: "patch", flag: "--assess-patch-risk" },
        { command: "patch", flag: "--create-pr" },
        { command: "scan", flag: undefined },
        { command: "scan", flag: "--create-pr" },
      ].map((entry) => ({ settings, ...entry })),
    ),
  )(
    "preserves $command patch scope with $settings Git settings and $flag",
    async ({ settings, command, flag }) => {
      const root = await fixtures.create("patch-direct-scope-");
      const directory = join(root, "package");
      await mkdir(directory);
      const gitSettings =
        settings === "ordinary"
          ? {}
          : {
              GIT_DIR:
                settings === "relative"
                  ? "../.git"
                  : settings === "empty"
                    ? ""
                    : join(root, ".git"),
              GIT_WORK_TREE:
                settings === "relative"
                  ? ".."
                  : settings === "empty"
                    ? ""
                    : root,
            };
      const settingsBefore = JSON.stringify(gitSettings);
      let environmentBefore: NodeJS.ProcessEnv | undefined;
      let inputDependencies: ReturnType<typeof dependencies> | undefined;
      let inputRunner:
        ReturnType<typeof dependencies>["runRepositoryCommand"] | undefined;
      let modelCalls = 0;
      const git = initializePatchGit(root);
      await writeFile(join(directory, "app.ts"), "unsafe\n");
      git("add", ".");
      git("commit", "-m", "Synthetic baseline");
      await addPublicationOrigin(fixtures, git);
      const scanResult = resultWithFindings(["high"]);
      scanResult.findings.findings[0]!.locations[0]!.path = "app.ts";
      const fixture: Parameters<typeof dependencies>[0] = {
        result: scanResult,
        currentDirectory: directory,
        environment: gitSettings,
        onRepositoryCommand: async (command, args, cwd, options) => {
          const gitOptions = {
            ...options,
            environment: { ...gitSettings, ...options?.environment },
          };
          if (command === "git")
            return runGitRepositoryCommand(command, args, cwd, gitOptions);
          if (args[1] === "list") {
            expect(
              resolve(
                await runGitRepositoryCommand(
                  "git",
                  ["rev-parse", "--show-toplevel"],
                  cwd,
                  gitOptions,
                ),
              ),
            ).toBe(root);
            return "[]";
          }
          return "https://github.example.test/example/repository/pull/1";
        },
        onCodex: async (_args, output) => {
          modelCalls++;
          expect(output?.appServer?.directory).toBe(directory);
          await writeFile(join(directory, "app.ts"), "fixed\n");
          if (command === "scan") completePatches(_args, output);
          else output?.stdout.write("Fixed and checked.");
          return 0;
        },
      };
      const outcome = await runWorkflow(
        [
          ...(command === "scan"
            ? ["scan", ".", "--patch"]
            : ["patch", "Synthetic issue"]),
          "--json",
          ...(flag ? [flag] : []),
        ],
        fixture,
        {
          configure: (current) => {
            inputDependencies = current;
            environmentBefore = { ...current.environment };
            inputRunner = current.runRepositoryCommand;
            current.assessPatchRisk = async (request, artifact) => {
              expect(request.repository).toBe(root);
              expect(request.files).toBeUndefined();
              expect(
                resolve(
                  await runGitRepositoryCommand(
                    "git",
                    ["rev-parse", "--show-toplevel"],
                    request.repository,
                    {
                      environment: request.environment ?? current.environment,
                    },
                  ),
                ),
              ).toBe(root);
              return patchRiskAssessment(undefined, patchRiskReceipt(artifact));
            };
          },
        },
      );
      expect(inputDependencies!.runRepositoryCommand).toBe(inputRunner!);
      expect(inputDependencies!.environment).toEqual(environmentBefore!);
      expect(JSON.stringify(gitSettings)).toBe(settingsBefore);
      if (settings === "empty") {
        expect(outcome.exitCode).toBe(flag === undefined ? 0 : 2);
        expect(modelCalls).toBe(flag === undefined ? 1 : 0);
        return;
      }
      expect(outcome.exitCode, outcome.stderr).toBe(0);
      expect(modelCalls).toBe(1);
      if (flag === "--create-pr") {
        const resumed = await runWorkflow(
          ["patch", "--resume-pr", git("branch", "--show-current"), "--json"],
          fixture,
        );
        expect(resumed.exitCode, resumed.stderr).toBe(0);
        expect(modelCalls).toBe(1);
      }
      const result = JSON.parse(outcome.stdout);
      if (command === "patch")
        expect({
          repository: relative(directory, result.repository),
          files: result.files,
        }).toEqual({ repository: "", files: ["package/app.ts"] });
      else
        expect(result.patches).toMatchObject([
          { status: "verified", files: ["app.ts"] },
        ]);
    },
  );

  test.each(
    ["staged", "unstaged", "assume-unchanged", "clean", "deleted-before"]
      .flatMap((dirty) =>
        ["new.ts", "old.ts/new.ts"].map((file) => [dirty, file] as const),
      )
      .concat(
        [
          "clean-staged-rename",
          "clean-staged-rename-supplied",
          "clean-source-directory",
          "clean-selected-source-directory",
          "clean-selected-absent",
          "clean-ignored-directory",
        ].flatMap((state) =>
          [
            "new.ts",
            ...(state.startsWith("clean-staged-rename") ||
            state.startsWith("clean-selected")
              ? [
                  "src/new.ts",
                  ...(process.platform === "win32" ? ["src\\new.ts"] : []),
                ]
              : []),
          ].map((file) => [state, file] as const),
        ),
      ),
  )("handles a renamed %s file at %s", async (dirty, file) => {
    const directory = await fixtures.create("patch-renamed-local-edits-");
    const source = /^src[/\\]/u.test(file) ? "src/old.ts" : "old.ts";
    await mkdir(dirname(join(directory, source)), { recursive: true });
    const git = initializePatchGit(directory);
    await writeFile(join(directory, source), "unsafe\noriginal\n");
    git("add", ".");
    git("commit", "-m", "Synthetic baseline");
    const supplied = dirty === "clean-staged-rename-supplied";
    const hasLocalEdits =
      !dirty.startsWith("clean") && dirty !== "deleted-before";
    // The verified turn can infer an exact move. A move with edited content
    // must report the deletion explicitly when it is meant to be published.
    const exactMove =
      dirty === "clean-source-directory" || dirty === "clean-ignored-directory";
    const content = hasLocalEdits ? "synthetic local edit" : "original";
    if (hasLocalEdits)
      await writeFile(join(directory, source), `unsafe\n${content}\n`);
    if (dirty === "deleted-before") await rm(join(directory, source));
    if (dirty === "staged") git("add", ".");
    if (dirty === "assume-unchanged")
      git("update-index", "--assume-unchanged", source);
    await writeFile(join(directory, "unrelated.ts"), "original\n");
    await writeFile(join(directory, "hidden.ts"), "hidden\n");
    git("add", "unrelated.ts", "hidden.ts");
    git(
      "commit",
      "--only",
      "-m",
      "Unrelated baseline",
      "--",
      "unrelated.ts",
      "hidden.ts",
    );
    if (!supplied) {
      await writeFile(join(directory, "unrelated.ts"), "staged work\n");
      git("add", "unrelated.ts");
      await writeFile(join(directory, "unrelated.ts"), "working work\n");
      git("update-index", "--skip-worktree", "hidden.ts");
      await writeFile(join(directory, "intent.ts"), "intent\n");
      git("add", "--intent-to-add", "intent.ts");
    }
    const unrelated = git(
      "ls-files",
      "--stage",
      "--debug",
      "--",
      "unrelated.ts",
      "hidden.ts",
      "intent.ts",
    );
    const updated = `${exactMove ? "unsafe" : "fixed"}\n${content}`;
    const head = git("rev-parse", "HEAD");
    const index = git("write-tree");
    await addPublicationOrigin(fixtures, git);
    const result = resultWithFindings(["high"]);
    result.findings.findings[0]!.locations[0]!.path = source;
    const outcome = await runWorkflow(
      [
        "patch",
        ...(supplied ? ["Synthetic issue"] : ["--scan", "scan-1"]),
        "--create-pr",
        "--json",
      ],
      {
        ...savedPatchFixture(directory, result),
        onRepositoryCommand: runPublicationCommand,
        onCodex: async (_args, output) => {
          if (dirty.startsWith("clean-staged-rename")) git("mv", source, file);
          else await rm(join(directory, source), { force: true });
          if (
            dirty.endsWith("source-directory") ||
            dirty === "clean-ignored-directory"
          ) {
            await mkdir(join(directory, source));
            await writeFile(
              join(directory, source, "unverified.txt"),
              "unverified\n",
            );
            if (dirty === "clean-ignored-directory")
              await writeFile(
                join(directory, ".git/info/exclude"),
                "old.ts/\n",
              );
          }
          await mkdir(dirname(join(directory, file)), { recursive: true });
          await writeFile(join(directory, file), `${updated}\n`);
          output?.stdout.write(
            verifiedPatchResponse(
              [
                file,
                ...(!exactMove && dirty !== "deleted-before" && !supplied
                  ? [source]
                  : []),
              ],
              "Synthetic regression passed.",
            ),
          );
          return 0;
        },
      },
    );
    const replacedMissing =
      dirty === "deleted-before" && file.startsWith(source + "/");
    expect(outcome.exitCode, outcome.stderr).toBe(
      hasLocalEdits || replacedMissing ? 2 : 0,
    );
    if (hasLocalEdits || replacedMissing) {
      expect(outcome.stderr).toContain(
        replacedMissing
          ? "replace an unreported path"
          : "uncommitted changes before patching",
      );
      expect(git("rev-parse", "HEAD")).toBe(head);
      expect(git("write-tree")).toBe(index);
      expect(git("ls-remote", "origin")).toBe("");
    } else {
      expect(git("show", `HEAD:${file.replaceAll("\\", "/")}`)).toBe(updated);
      if (dirty.startsWith("clean"))
        expect(
          git("diff", "--name-status", "--no-renames", "HEAD^", "HEAD"),
        ).toContain(`D\t${source}`);
      expect(git("ls-remote", "origin")).toContain(git("rev-parse", "HEAD"));
    }
    expect(
      git(
        "ls-files",
        "--stage",
        "--debug",
        "--",
        "unrelated.ts",
        "hidden.ts",
        "intent.ts",
      ),
    ).toBe(unrelated);
    expect(await readFile(join(directory, "unrelated.ts"), "utf8")).toBe(
      supplied ? "original\n" : "working work\n",
    );
    if (
      dirty.endsWith("source-directory") ||
      dirty === "clean-ignored-directory"
    ) {
      expect(
        await readFile(join(directory, source, "unverified.txt"), "utf8"),
      ).toBe("unverified\n");
      expect(
        git("ls-tree", "-r", "--name-only", "HEAD").includes("unverified.txt"),
      ).toBe(dirty === "clean-selected-source-directory");
    }
    expect(await readFile(join(directory, file), "utf8")).toBe(`${updated}\n`);
  });

  test.each(["commit", "commit result", "checkpoint"])(
    "preserves local work when patch %s fails",
    async (failure) => {
      const directory = await fixtures.create("patch-creation-failure-");
      const result = resultWithFindings(["high"]);
      await mkdir(join(directory, "src"));
      const git = initializePatchGit(directory);
      await writeFile(join(directory, "src/finding-1.ts"), "unsafe\n");
      await writeFile(join(directory, "other.ts"), "original\n");
      git("add", ".");
      git("commit", "-m", "Synthetic baseline");
      await addPublicationOrigin(fixtures, git);
      await writeFile(join(directory, "other.ts"), "staged work\n");
      git("add", "other.ts");
      const base = git("rev-parse", "HEAD");
      const index = git("write-tree");
      const outcome = await runPublicationWorkflow("scan", {
        ...savedPatchFixture(directory, result),
        onCodex: async (args, output) => {
          await writeFile(join(directory, "src/finding-1.ts"), "fixed\n");
          completePatches(args, output);
          return 0;
        },
        onRepositoryCommand: (command, args, cwd, options) => {
          if (command !== "git") return "[]";
          if (failure === "commit result" && args.includes("commit")) {
            runGitRepositoryCommand(command, args, cwd, options);
            throw new Error("Synthetic commit result failure");
          }
          if (
            (failure === "commit" && args.includes("commit")) ||
            (failure === "checkpoint" &&
              args[0] === "config" &&
              args[1] === "--local" &&
              args[2]?.endsWith(".codexSecurityPatchCommit"))
          )
            throw new Error(`Synthetic ${failure} failure`);
          return runGitRepositoryCommand(command, args, cwd, options);
        },
      });
      expect(outcome.exitCode).toBe(2);
      expect(outcome.stderr).toContain(`Synthetic ${failure} failure`);
      expect(outcome.stderr).not.toContain("Retry from this repository");
      expect(await readFile(join(directory, "src/finding-1.ts"), "utf8")).toBe(
        "fixed\n",
      );
      expect(git("diff", "--cached", "--name-only")).toBe("other.ts");
      if (failure === "commit") {
        expect(git("branch", "--show-current")).toBe("main");
        expect(git("rev-parse", "HEAD")).toBe(base);
        expect(git("write-tree")).toBe(index);
        expect(
          git(
            "for-each-ref",
            "--format=%(refname)",
            "refs/heads/codex-security/patch-scan-1",
          ),
        ).toBe("");
      } else {
        expect(git("branch", "--show-current")).toBe(
          "codex-security/patch-scan-1",
        );
        expect(git("rev-parse", "HEAD")).not.toBe(base);
        expect(outcome.stderr).toContain("checkpoint could not be saved");
      }
    },
  );

  test.each(["gh", "glab"])(
    "refuses a %s resume when the published head differs from the saved commit",
    async (client) => {
      const onCodex = mock(() => 0);
      let pushes = 0;
      const outcome = await runWorkflow(
        ["patch", "--resume-pr", "codex-security/patch-scan-1", "--json"],
        {
          onCodex,
          onRepositoryCommand: (command, args) => {
            if (command === "git") {
              if (args[0] === "config")
                return args.at(-1)?.endsWith("PatchCommit")
                  ? "verified-commit"
                  : "Synthetic body";
              if (args[0] === "rev-parse")
                return args[1] === "--verify" ? "verified-commit" : undefined;
              if (args[0] === "remote")
                return `https://${client === "glab" ? "gitlab.com" : "github.example.test"}/example/repository.git`;
              if (args[0] === "push") pushes += 1;
              return "";
            }
            expect(command).toBe(client);
            if (args[0] === "repo") return "synthetic-origin-id";
            const candidate = {
              url: `https://${client === "glab" ? "gitlab.com" : "github.example.test"}/example/repository/requests/1`,
              head: "earlier-commit",
              repository: "synthetic-origin-id",
              crossRepository: false,
            };
            return JSON.stringify(client === "glab" ? candidate : [candidate]);
          },
        },
      );
      expect(outcome.exitCode).toBe(2);
      expect(outcome.stderr).toContain(
        "does not contain the saved patch commit",
      );
      expect(pushes).toBe(0);
      expect(onCodex).not.toHaveBeenCalled();
    },
  );

  test.each([
    ["staged", "src/finding-1.ts"],
    ["staged", "src"],
    ["unstaged", "src/finding-1.ts"],
    ["unstaged", "src"],
    ["assume-unchanged", "src/finding-1.ts"],
    ["assume-unchanged", "src"],
    ["untracked-and-ignored", "src"],
  ])("keeps %s edits out of publication of %s", async (dirty, reportedPath) => {
    for (const command of ["patch", "scan"]) {
      const directory = await fixtures.create("patch-publication-");
      const result = resultWithFindings(["high"]);
      result.findings.findings[0]!.locations[0]!.path = reportedPath;
      await mkdir(join(directory, "src"));
      const git = initializePatchGit(directory);
      await writeFile(
        join(directory, "src/finding-1.ts"),
        "unsafe\noriginal\n",
      );
      git("add", ".");
      git("commit", "-m", "Synthetic baseline");
      const originalHead = git("rev-parse", "HEAD");
      await writeFile(
        join(directory, "src/finding-1.ts"),
        "unsafe\nlocal edit\n",
      );
      if (dirty === "staged") git("add", ".");
      if (dirty === "assume-unchanged")
        git("update-index", "--assume-unchanged", "src/finding-1.ts");
      let expectedIndex = git("write-tree");
      await addPublicationOrigin(fixtures, git);
      const outcome = await runWorkflow(
        command === "patch"
          ? ["patch", "--scan", "scan-1", "--create-pr", "--json"]
          : ["scan", directory, "--patch", "--create-pr", "--json"],
        {
          ...savedPatchFixture(directory, result),
          onRepositoryCommand: runPublicationCommand,
          onCodex: async (args, output) => {
            await writeFile(
              join(directory, "src/finding-1.ts"),
              "fixed\nlocal edit\n",
            );
            if (dirty === "untracked-and-ignored") {
              await writeFile(
                join(directory, ".gitignore"),
                "src/finding-1.ts\n",
              );
              git("rm", "--cached", "--force", "src/finding-1.ts");
              expectedIndex = git("write-tree");
            }
            completePatches(args, output);
            return 0;
          },
        },
      );
      expect(outcome.exitCode, outcome.stderr).toBe(2);
      expect(outcome.stderr).toContain("uncommitted changes before patching");
      expect(git("rev-parse", "HEAD")).toBe(originalHead);
      expect(git("write-tree")).toBe(expectedIndex);
      expect(git("ls-remote", "origin")).toBe("");
      expect(await readFile(join(directory, "src/finding-1.ts"), "utf8")).toBe(
        "fixed\nlocal edit\n",
      );
    }
  });

  test.each(["local", "remote", "push remote", "OPEN", "CLOSED", "MERGED"])(
    "preserves an existing %s patch publication",
    async (existing) => {
      const { directory, git } = await createPublicationRepository(fixtures);
      if (existing === "local") git("branch", "codex-security/patch-scan-1");
      if (existing === "push remote") {
        const pushRemote = await fixtures.create("patch-repeat-push-remote-");
        git("init", "--bare", pushRemote);
        git("remote", "set-url", "--push", "origin", pushRemote);
      }
      if (existing === "remote" || existing === "push remote")
        git("push", "origin", "HEAD:refs/heads/codex-security/patch-scan-1");
      const branch = "codex-security/patch-scan-1";
      const pushRemote = git("remote", "get-url", "--push", "origin");
      const before = git("ls-remote", pushRemote, `refs/heads/${branch}`);
      const onCodex = mock(
        async (
          args: readonly string[],
          output?: Parameters<ReturnType<typeof dependencies>["runCodex"]>[1],
        ) => {
          await writeFile(join(directory, "src/finding-1.ts"), "fixed\n");
          completePatches(args, output);
          return 0;
        },
      );
      const outcome = await runPublicationWorkflow("scan", {
        ...savedPatchFixture(directory),
        onCodex,
        onRepositoryCommand: (command, args, cwd, options) =>
          command === "git"
            ? runGitRepositoryCommand(command, args, cwd, options)
            : existing === "remote" || existing === "push remote"
              ? "[]"
              : JSON.stringify([
                  {
                    url: "https://github.example.test/example/repository/pull/1",
                    head: git("rev-parse", "HEAD"),
                    repository: "synthetic-origin-id",
                    crossRepository: false,
                    state: existing,
                  },
                ]),
      });
      expect(outcome.exitCode).toBe(2);
      expect(onCodex).toHaveBeenCalledTimes(0);
      expect(git("ls-remote", pushRemote, `refs/heads/${branch}`)).toBe(before);
      expect(outcome.stderr).toContain("already exists");
    },
  );

  test.each([130, 143])(
    "retains completed and partial patch changes after exit %i",
    async (status) => {
      const directory = await fixtures.create("patch-interrupted-");
      const result = resultWithFindings(["high", "high"]);
      await mkdir(join(directory, "src"));
      const git = initializePatchGit(directory);
      for (const index of [1, 2])
        await writeFile(join(directory, `src/finding-${index}.ts`), "unsafe\n");
      git("add", ".");
      git("commit", "-m", "Synthetic baseline");
      let calls = 0;
      const outcome = await runWorkflow(
        ["patch", "--scan", "scan-1", "--json"],
        {
          ...savedPatchFixture(directory, result),
          onRepositoryCommand: runGitRepositoryCommand,
          onCodex: async (args, output) => {
            calls += 1;
            await writeFile(
              join(directory, `src/finding-${calls}.ts`),
              "changed\n",
            );
            if (calls === 2) return status;
            completePatches(args, output);
            return 0;
          },
        },
      );
      expect(outcome.exitCode).toBe(status);
      const response = JSON.parse(outcome.stdout);
      expect(response).toMatchObject({
        ok: false,
        error: { code: "PATCH_FAILED" },
        files: ["src/finding-1.ts"],
        patches: [
          {
            occurrenceId: "occ_1",
            status: "verified",
            files: ["src/finding-1.ts"],
            verification: "The exploit fails and focused tests pass.",
          },
          {
            occurrenceId: "occ_2",
            status: "failed",
            files: [],
          },
        ],
      });
      expect(response).not.toHaveProperty("applied");
      expect(response).not.toHaveProperty("filesChanged");
      expect(response.error.message).toContain("not fully inspected");
      expect(response.patches[1].reason).toContain("not inspected");
      expect(calls).toBe(2);
      for (const index of [1, 2])
        expect(
          await readFile(join(directory, `src/finding-${index}.ts`), "utf8"),
        ).toBe("changed\n");
    },
  );

  test.each(["outer", "nested"])(
    "ignores %s build output when a repository contains a gitlink",
    async (location) => {
      const directory = await fixtures.create("patch-git-ignore-");
      const git = initializePatchGit(directory);
      await writeFile(join(directory, ".gitignore"), "build.log\n");
      const nested = join(directory, "nested");
      await mkdir(nested);
      const inner = initializePatchGit(nested);
      await writeFile(join(nested, ".gitignore"), "build.log\n");
      await writeFile(join(nested, "app.ts"), "original\n");
      inner("add", ".");
      inner("commit", "-m", "Synthetic nested baseline");
      git("add", ".");
      git("commit", "-m", "Synthetic baseline");
      const outcome = await runIssuePatch(directory, {
        onCodex: async (_args, output) => {
          await writeFile(
            join(location === "outer" ? directory : nested, "build.log"),
            "build finished\n",
          );
          output?.stdout.write("No source changes were needed.");
          return 0;
        },
      });
      expect(outcome.exitCode, outcome.stderr).toBe(2);
      expect(JSON.parse(outcome.stdout)).toMatchObject({
        applied: false,
        files: [],
      });
      expect(git("status", "--porcelain")).toBe("");
    },
  );

  test.each([false, true])(
    "resolves pre-existing dirty paths from the Git root for a subdirectory scan: overlap=%j",
    async (overlap) => {
      const directory = await fixtures.create(
        "patch-subdirectory-publication-",
      );
      const scanned = join(directory, "package");
      await mkdir(scanned);
      const git = initializePatchGit(directory);
      await writeFile(join(directory, "package.json"), "root original\n");
      await writeFile(join(scanned, "package.json"), "unsafe\noriginal\n");
      git("add", ".");
      git("commit", "-m", "Synthetic baseline");
      const dirty = overlap ? "package/package.json" : "package.json";
      await writeFile(join(directory, dirty), "unsafe\nlocal edit\n");
      git("add", dirty);
      const originalHead = git("rev-parse", "HEAD");
      const originalIndex = git("write-tree");
      await addPublicationOrigin(fixtures, git);
      const result = resultWithFindings(["high"]);
      result.findings.findings[0]!.locations[0]!.path = "package.json";
      const outcome = await runPublicationWorkflow("scan", {
        ...savedPatchFixture(scanned, result),
        onRepositoryCommand: runPublicationCommand,
        onCodex: async (args, output) => {
          await writeFile(
            join(scanned, "package.json"),
            overlap ? "fixed\nlocal edit\n" : "fixed\noriginal\n",
          );
          completePatches(args, output);
          return 0;
        },
      });
      expect(outcome.exitCode, outcome.stderr).toBe(overlap ? 2 : 0);
      if (overlap) {
        expect(outcome.stderr).toContain("uncommitted changes before patching");
        expect(git("rev-parse", "HEAD")).toBe(originalHead);
        expect(git("write-tree")).toBe(originalIndex);
        expect(git("ls-remote", "origin")).toBe("");
      } else {
        expect(git("diff", "--cached", "--name-only")).toBe("package.json");
        expect(git("diff", "--name-only", originalHead, "HEAD")).toBe(
          "package/package.json",
        );
        expect(git("ls-remote", "origin")).toContain(git("rev-parse", "HEAD"));
      }
    },
  );

  test("keeps the original branch when a verified file belongs to a nested repository", async () => {
    const directory = await fixtures.create("patch-nested-publication-");
    const git = initializePatchGit(directory);
    const nested = join(directory, "nested");
    await mkdir(nested);
    const inner = initializePatchGit(nested);
    await writeFile(join(nested, "app.ts"), "unsafe\n");
    inner("add", ".");
    inner("commit", "-m", "Synthetic nested baseline");
    git("add", ".");
    git("commit", "-m", "Synthetic baseline");
    const head = git("rev-parse", "HEAD");
    const index = git("write-tree");
    await addPublicationOrigin(fixtures, git);
    const result = resultWithFindings(["high"]);
    result.findings.findings[0]!.locations[0]!.path = "nested/app.ts";
    const outcome = await runPublicationWorkflow("scan", {
      ...savedPatchFixture(directory, result),
      onRepositoryCommand: (command, args, cwd, options) =>
        command === "git"
          ? runGitRepositoryCommand(command, args, cwd, options)
          : "[]",
      onCodex: async (args, output) => {
        await writeFile(join(nested, "app.ts"), "fixed\n");
        completePatches(args, output);
        return 0;
      },
    });
    expect(outcome.exitCode).toBe(2);
    expect(outcome.stderr).toContain("submodule");
    expect(git("branch", "--show-current")).toBe("main");
    expect(git("rev-parse", "HEAD")).toBe(head);
    expect(git("write-tree")).toBe(index);
    expect(
      git(
        "for-each-ref",
        "--format=%(refname)",
        "refs/heads/codex-security/patch-scan-1",
      ),
    ).toBe("");
    expect(git("ls-remote", "origin")).toBe("");
    expect(await readFile(join(nested, "app.ts"), "utf8")).toBe("fixed\n");
  });

  test.skipIf(process.platform === "win32")(
    "preserves trailing spaces in worktree roots during risk assessment and publication",
    async () => {
      for (const flag of ["--assess-patch-risk", "--create-pr"]) {
        const parent = await fixtures.create("patch-space-root-");
        const directory = join(parent, "checkout ");
        await mkdir(directory);
        const git = initializePatchGit(directory);
        await writeFile(join(directory, "app.ts"), "unsafe\n");
        git("add", ".");
        git("commit", "-m", "Synthetic baseline");
        await addPublicationOrigin(fixtures, git);
        const outcome = await runWorkflow(
          ["patch", "Synthetic issue", flag, "--json"],
          {
            currentDirectory: directory,
            onRepositoryCommand: runPublicationCommand,
            onCodex: async (_args, output) => {
              await writeFile(join(directory, "app.ts"), "fixed\n");
              output?.stdout.write("Fixed and checked.");
              return 0;
            },
          },
          {
            configure: (current) => {
              current.assessPatchRisk = async (request, artifact) => {
                expect(request.repository).toBe(directory);
                return patchRiskAssessment(
                  undefined,
                  patchRiskReceipt(artifact),
                );
              };
            },
          },
        );
        expect(outcome.exitCode, outcome.stderr).toBe(0);
        expect(JSON.parse(outcome.stdout)).toMatchObject({ applied: true });
      }
    },
  );

  test("patches a repository with a Git tree listing larger than one MiB", async () => {
    const directory = await fixtures.create("patch-large-tree-");
    const git = initializePatchGit(directory);
    const name = "a".repeat(70);
    await Promise.all(
      Array.from({ length: 10000 }, (_, index) =>
        writeFile(
          join(directory, `${name}${index.toString().padStart(5, "0")}.ts`),
          "original\n",
        ),
      ),
    );
    git("add", ".");
    git("commit", "-m", "Synthetic baseline");
    const outcome = await runIssuePatch(directory, {
      onCodex: async (_args, output) => {
        await writeFile(join(directory, "fix.ts"), "fixed\n");
        output?.stdout.write("Fixed and checked.");
        return 0;
      },
    });
    expect(outcome.exitCode, outcome.stderr).toBe(0);
    expect(JSON.parse(outcome.stdout)).toMatchObject({
      applied: true,
      files: ["fix.ts"],
    });
  });

  test.each(["saved", "supplied"])(
    "patches an unrelated file with an unresolved index in %s mode",
    async (mode) => {
      const { directory, git } = await createPublicationRepository(fixtures);
      const conflictPath = join(directory, "conflict [literal].txt");
      await writeFile(conflictPath, "baseline\n");
      git("add", ".");
      git("commit", "-m", "Synthetic conflict baseline");
      git("switch", "-c", "other");
      await writeFile(conflictPath, "theirs\n");
      git("commit", "-am", "Synthetic other change");
      git("switch", "main");
      await writeFile(conflictPath, "ours\n");
      git("commit", "-am", "Synthetic main change");
      expect(() => git("merge", "other")).toThrow();
      const unmerged = git("ls-files", "--unmerged", "-z");
      expect(unmerged).not.toBe("");
      const indexPath = join(directory, ".git/index");
      const index = await readFile(indexPath);
      const indexMode = (await stat(indexPath)).mode;
      const conflict = await readFile(conflictPath);
      const conflictMode = (await stat(conflictPath)).mode;
      const result = resultWithFindings(["high"]);
      let modelCalls = 0;
      const outcome = await runWorkflow(
        [
          "patch",
          ...(mode === "saved" ? ["--scan", "scan-1"] : ["Synthetic issue"]),
          "--json",
        ],
        {
          currentDirectory: directory,
          result,
          onRepositoryCommand: runGitRepositoryCommand,
          onWorkbench: () => savedScan(result, "scan-1", directory),
          onCodex: async (args, output) => {
            modelCalls++;
            expect(await readFile(indexPath)).toEqual(index);
            expect(await readFile(conflictPath)).toEqual(conflict);
            await writeFile(join(directory, "src/finding-1.ts"), "fixed\n");
            if (mode === "saved") completePatches(args, output);
            else output?.stdout.write("Fixed and checked.");
            return 0;
          },
        },
      );
      expect(outcome.exitCode, outcome.stderr).toBe(0);
      expect(modelCalls).toBe(1);
      expect(await readFile(join(directory, "src/finding-1.ts"), "utf8")).toBe(
        "fixed\n",
      );
      expect(git("ls-files", "--unmerged", "-z")).toBe(unmerged);
      expect(await readFile(indexPath)).toEqual(index);
      expect((await stat(indexPath)).mode).toBe(indexMode);
      expect(await readFile(conflictPath)).toEqual(conflict);
      expect((await stat(conflictPath)).mode).toBe(conflictMode);
    },
  );

  test.each(["unborn", "nested"])(
    "detects local patches in %s Git repositories",
    async (kind) => {
      const directory = await fixtures.create("patch-git-state-");
      const git = initializePatchGit(directory);
      await writeFile(join(directory, "app.ts"), "unsafe\n");
      let path = "app.ts";
      if (kind === "nested") {
        git("add", ".");
        git("commit", "-m", "Synthetic baseline");
        const nested = join(directory, "nested");
        await mkdir(nested);
        const inner = initializePatchGit(nested);
        await writeFile(join(nested, "app.ts"), "unsafe\n");
        inner("add", ".");
        inner("commit", "-m", "Synthetic nested baseline");
        path = "nested/app.ts";
      }
      const outcome = await runIssuePatch(directory, {
        onCodex: async (_args, output) => {
          await writeFile(join(directory, path), "fixed\n");
          output?.stdout.write("Fixed and checked.");
          return 0;
        },
      });
      expect(outcome.exitCode, outcome.stderr).toBe(0);
      expect(JSON.parse(outcome.stdout)).toMatchObject({
        applied: true,
        files: [path],
      });
    },
  );
});

describe("patch change tracking", () => {
  const publicationRepository = () => createPublicationRepository(fixtures);

  test.each(
    ["pre-commit", "post-checkout"].flatMap((hook) =>
      ["src/finding-1.ts", "src/finding-1.ts/fixed.ts"].map(
        (file) => [hook, file] as const,
      ),
    ),
  )("restores the complete index after %s fails for %s", async (hook, file) => {
    const { directory, git } = await publicationRepository();
    git(
      "config",
      "--local",
      "core.hooksPath",
      join(directory, ".git", "hooks"),
    );
    await writeFile(join(directory, "other.ts"), "original\n");
    await writeFile(join(directory, "hidden.ts"), "hidden original\n");
    git("add", ".");
    git("commit", "-m", "Synthetic unrelated files");
    await writeFile(join(directory, "other.ts"), "staged local edit\n");
    git("add", "other.ts");
    git("update-index", "--skip-worktree", "hidden.ts");
    await writeFile(join(directory, "intent.ts"), "local intent\n");
    git("add", "--intent-to-add", "intent.ts");
    const head = git("rev-parse", "HEAD");
    const entries = git("ls-files", "--stage", "-v");
    let indexBefore: Buffer<ArrayBuffer> | undefined;
    const indexPath = git(
      "rev-parse",
      "--path-format=absolute",
      "--git-path",
      "index",
    );
    const hookPath = git("rev-parse", "--git-path", `hooks/${hook}`);
    const absoluteHook = resolve(directory, hookPath);
    await writeFile(
      absoluteHook,
      "#!/bin/sh\necho 'Synthetic hook failure' >&2\nexit 1\n",
    );
    await chmod(absoluteHook, 0o755);
    const outcome = await runPublicationWorkflow("scan", {
      ...savedPatchFixture(directory),
      onRepositoryCommand: async (command, args, cwd, options) => {
        if (command !== "git") return "[]";
        if (args[0] === "switch" && args[1] === "-c")
          indexBefore = await readFile(indexPath);
        return runGitRepositoryCommand(command, args, cwd, options);
      },
      onCodex: async (_args, output) => {
        await rm(join(directory, "src/finding-1.ts"));
        await mkdir(dirname(join(directory, file)), { recursive: true });
        await writeFile(join(directory, file), "fixed\n");
        output?.stdout.write(
          verifiedPatchResponse(
            file.includes("finding-1.ts/")
              ? ["src/finding-1.ts", file]
              : [file],
            "Synthetic regression passed.",
          ),
        );
        return 0;
      },
    });
    expect(outcome.exitCode).toBe(2);
    expect(outcome.stderr).toContain("Synthetic hook failure");
    expect(git("branch", "--show-current")).toBe("main");
    expect(git("rev-parse", "HEAD")).toBe(head);
    expect(await readFile(indexPath)).toEqual(indexBefore!);
    expect(git("ls-files", "--stage", "-v")).toBe(entries);
    expect(
      git(
        "for-each-ref",
        "--format=%(refname)",
        "refs/heads/codex-security/patch-scan-1",
      ),
    ).toBe("");
    expect(git("ls-remote", "origin")).toBe("");
    expect(await readFile(join(directory, file), "utf8")).toBe("fixed\n");
  });

  test.each([false, true])(
    "risk assessment and publication agree when a rename source becomes a directory (selected: %p)",
    async (selectDirectory) => {
      const { directory, git } = await publicationRepository();
      await writeFile(join(directory, "z.ts"), "Verified rename source\n");
      await writeFile(join(directory, "zz.ts"), "Unrelated rename source\n");
      git("add", "z.ts", "zz.ts");
      git("commit", "-m", "Synthetic rename sources");
      const before = git("rev-parse", "HEAD");
      let assessedFiles: string[] = [];
      const outcome = await runWorkflow(
        [
          "patch",
          "--scan",
          "scan-1",
          "--assess-patch-risk",
          "--create-pr",
          "--json",
        ],
        {
          ...savedPatchFixture(directory),
          onRepositoryCommand: runPublicationCommand,
          onCodex: async (_args, output) => {
            if (output?.appServer?.prompt.includes(patchRiskSkill)) {
              const artifact = patchArtifactFromPrompt(output.appServer.prompt);
              assessedFiles = [...artifact.changedFiles];
              const patch = await readFile(artifact.path, "utf8");
              expect(patch).toContain("diff --git a/new.ts b/new.ts");
              expect(patch).toContain("diff --git a/z.ts b/z.ts");
              if (selectDirectory) {
                expect(patch).toContain("z.ts/inside.ts");
                expect(patch).toContain("diff --git a/zz.ts b/zz.ts");
              } else {
                expect(patch).not.toContain("z.ts/inside.ts");
                expect(patch).not.toContain("zz.ts");
              }
              output.stdout.write(
                patchRiskReportForPrompt(output.appServer!.prompt),
              );
              return 0;
            }
            await rename(join(directory, "z.ts"), join(directory, "new.ts"));
            await mkdir(join(directory, "z.ts"));
            await rename(
              join(directory, "zz.ts"),
              join(directory, "z.ts/inside.ts"),
            );
            output?.stdout.write(
              verifiedPatchResponse(
                selectDirectory ? ["new.ts", "z.ts"] : ["new.ts"],
                "Synthetic verification.",
              ),
            );
            return 0;
          },
        },
      );
      expect(outcome.exitCode, outcome.stderr).toBe(0);
      expect(assessedFiles.sort()).toEqual(
        selectDirectory
          ? ["new.ts", "z.ts", "z.ts/inside.ts", "zz.ts"]
          : ["new.ts", "z.ts"],
      );
      expect(git("diff", "--name-status", "--no-renames", before, "HEAD")).toBe(
        selectDirectory
          ? "A\tnew.ts\nD\tz.ts\nA\tz.ts/inside.ts\nD\tzz.ts"
          : "A\tnew.ts\nD\tz.ts",
      );
      expect(
        git("show", selectDirectory ? "HEAD:z.ts/inside.ts" : "HEAD:zz.ts"),
      ).toBe("Unrelated rename source");
      expect(git("show", "HEAD:new.ts")).toBe("Verified rename source");
      expect(await readFile(join(directory, "z.ts/inside.ts"), "utf8")).toBe(
        "Unrelated rename source\n",
      );
      expect(git("diff", "--cached", "--name-only")).toBe("");
      expect(git("diff", "--name-only")).toBe(selectDirectory ? "" : "zz.ts");
      expect(git("ls-remote", "origin")).toContain(git("rev-parse", "HEAD"));
    },
  );

  test.each(
    ["saved", "supplied"].flatMap((mode) =>
      [
        "move",
        "copy",
        "different",
        "vanished",
        "empty",
        "generated-template",
        "generated-build",
        "symlink",
      ].map((change) => [mode, change] as const),
    ),
  )("checks ignored content before publishing %s/%s", async (mode, change) => {
    const { directory, git } = await publicationRepository();
    await writeFile(join(directory, ".gitignore"), ".env\n.cache/\ndist/\n");
    git("add", ".gitignore");
    git("commit", "-m", "Synthetic ignored paths");
    const content =
      change === "empty"
        ? ""
        : change === "generated-template"
          ? "export const enabled = true;\n"
          : change === "generated-build"
            ? "export const answer = 42;\n"
            : "SYNTHETIC_LOCAL_CONTENT\n";
    const publishedContent =
      change === "different" || change === "vanished"
        ? "New independent content\n"
        : content;
    const source =
      change === "generated-template"
        ? ".cache/template.ts"
        : change === "generated-build"
          ? "dist/generated.js"
          : ".env";
    await mkdir(dirname(join(directory, source)), { recursive: true });
    if (change === "symlink") {
      const outside = await fixtures.create("ignored-link-target-");
      await writeFile(join(outside, "file"), content);
      await symlink(join(outside, "file"), join(directory, source));
    } else await writeFile(join(directory, source), content);
    let removed = false;
    const before = git("rev-parse", "HEAD");
    const index = await readFile(join(directory, ".git/index"));
    const result = resultWithFindings(["high"]);
    const outcome = await runWorkflow(
      [
        "patch",
        ...(mode === "saved" ? ["--scan", "scan-1"] : ["Synthetic issue"]),
        "--create-pr",
        "--json",
      ],
      {
        ...savedPatchFixture(directory, result),
        onRepositoryCommand: async (command, args, cwd, options) => {
          if (command === "git") {
            const result = await runGitRepositoryCommand(
              command,
              args,
              cwd,
              options,
            );
            if (
              change === "vanished" &&
              !removed &&
              args[0] === "ls-files" &&
              args.includes("--ignored")
            ) {
              await rm(join(directory, source));
              removed = true;
            }
            return result;
          }
          return args[1] === "list"
            ? "[]"
            : "https://github.example.test/example/repository/pull/1";
        },
        onCodex: async (_args, output) => {
          if (change === "move")
            await rename(join(directory, source), join(directory, "new.ts"));
          else await writeFile(join(directory, "new.ts"), publishedContent);
          output?.stdout.write(
            verifiedPatchResponse(["new.ts"], "Synthetic verification."),
          );
          return 0;
        },
      },
    );
    if (change === "vanished") expect(removed).toBe(true);
    if (change === "symlink") {
      expect(outcome.exitCode, outcome.stderr).toBe(2);
      expect(outcome.stderr).toContain(
        "symbolic link outside the scanned repository",
      );
      expect(git("rev-parse", "HEAD")).toBe(before);
      expect(git("ls-remote", "origin")).toBe("");
      await expect(readFile(join(directory, "new.ts"))).rejects.toMatchObject({
        code: "ENOENT",
      });
      return;
    }
    const blocked = [
      "move",
      "copy",
      "generated-template",
      "generated-build",
    ].includes(change);
    expect(outcome.exitCode, outcome.stderr).toBe(blocked ? 2 : 0);
    if (blocked) {
      expect(outcome.stderr).toContain("matches pre-existing ignored content");
      expect(git("rev-parse", "HEAD")).toBe(before);
      expect(await readFile(join(directory, ".git/index"))).toEqual(index);
      expect(git("ls-remote", "origin")).toBe("");
    }
    expect(await readFile(join(directory, "new.ts"), "utf8")).toBe(
      publishedContent,
    );
  });

  test
    .skipIf(process.platform === "win32" || process.getuid?.() === 0)
    .each(["saved", "supplied"])(
    "stops before patching when ignored content cannot be read (%s)",
    async (mode) => {
      const { directory, git } = await publicationRepository();
      await writeFile(join(directory, ".gitignore"), ".env\n");
      git("add", ".gitignore");
      git("commit", "-m", "Synthetic ignored paths");
      const ignored = join(directory, ".env");
      await writeFile(ignored, "SYNTHETIC_LOCAL_CONTENT\n");
      await chmod(ignored, 0);
      const before = git("rev-parse", "HEAD");
      const index = await readFile(join(directory, ".git/index"));
      let codexCalls = 0;
      try {
        await expect(readFile(ignored)).rejects.toMatchObject({
          code: "EACCES",
        });
        const result = resultWithFindings(["high"]);
        const outcome = await runWorkflow(
          [
            "patch",
            ...(mode === "saved" ? ["--scan", "scan-1"] : ["Synthetic issue"]),
            "--create-pr",
            "--json",
          ],
          {
            currentDirectory: directory,
            result,
            onWorkbench: () => savedScan(result, "scan-1", directory),
            onRepositoryCommand: (command, args, cwd, options) =>
              command === "git"
                ? runGitRepositoryCommand(command, args, cwd, options)
                : Promise.resolve(
                    args[1] === "list"
                      ? "[]"
                      : "https://github.example.test/example/repository/pull/1",
                  ),
            onCodex: async (_args, output) => {
              codexCalls++;
              await chmod(ignored, 0o600);
              await writeFile(
                join(directory, "new.ts"),
                await readFile(ignored),
              );
              output?.stdout.write(
                verifiedPatchResponse(["new.ts"], "Synthetic verification."),
              );
              return 0;
            },
          },
        );
        expect(outcome.exitCode, outcome.stderr).toBe(2);
        expect(outcome.stderr).toContain("EACCES");
        expect(codexCalls).toBe(0);
        expect(git("rev-parse", "HEAD")).toBe(before);
        expect(await readFile(join(directory, ".git/index"))).toEqual(index);
        expect(git("ls-remote", "origin")).toBe("");
        expect((await stat(ignored)).mode & 0o777).toBe(0);
      } finally {
        await chmod(ignored, 0o600);
      }
    },
  );

  test.each(
    ["root", "src"].flatMap((scope) =>
      ["file", "directory"].map((selection) => ({ scope, selection })),
    ),
  )(
    "preserves newly tracked ignored patch content from $scope with $selection selection",
    async ({ scope, selection }) => {
      const { directory, git, remote } = await publicationRepository();
      await mkdir(join(directory, "src/nested"));
      await writeFile(join(directory, "src/nested/app.ts"), "old\n");
      await writeFile(join(directory, ".gitignore"), "generated.txt\n");
      await writeFile(join(directory, "unrelated.txt"), "baseline\n");
      git("add", ".");
      git("commit", "-m", "Synthetic ignored output baseline");
      await writeFile(
        join(directory, "unrelated.txt"),
        "unrelated staged work\n",
      );
      git("add", "unrelated.txt");
      const unrelated = git(
        "ls-files",
        "--stage",
        "--debug",
        "--",
        "unrelated.txt",
      );
      const cwd = scope === "root" ? directory : join(directory, "src");
      const prefix = scope === "root" ? "src/nested" : "nested";
      const result = resultWithFindings(["high"]);
      result.findings.findings[0]!.locations[0]!.path = `${prefix}/app.ts`;
      let calls = 0;
      const outcome = await runWorkflow(
        [
          "patch",
          "--scan",
          "scan-1",
          "--create-pr",
          "--assess-patch-risk",
          "--json",
        ],
        {
          ...savedPatchFixture(cwd, result),
          onRepositoryCommand: (command, args, repository, options) =>
            command === "git"
              ? runGitRepositoryCommand(command, args, repository, options)
              : args[1] === "list"
                ? "[]"
                : "https://github.example.test/example/repository/pull/1",
          onCodex: async (_args, output) => {
            calls++;
            if (output?.appServer?.prompt.includes(patchRiskSkill)) {
              const artifact = patchArtifactFromPrompt(output.appServer.prompt);
              expect(artifact.changedFiles).toEqual([
                "src/nested/app.ts",
                "src/nested/generated.txt",
              ]);
              const verification = await fixtures.create(
                "ignored-staged-risk-apply-",
              );
              await mkdir(join(verification, "src/nested"), {
                recursive: true,
              });
              await writeFile(join(verification, "src/nested/app.ts"), "old\n");
              repositoryGit(verification)("apply", "--check", artifact.path);
              repositoryGit(verification)("apply", artifact.path);
              expect(
                await readAppliedText(join(verification, "src/nested/app.ts")),
              ).toBe("fixed\n");
              expect(
                await readAppliedText(
                  join(verification, "src/nested/generated.txt"),
                ),
              ).toBe("new generated fix\n");
              output.stdout.write(
                patchRiskReportForPrompt(output.appServer!.prompt),
              );
              return 0;
            }
            await writeFile(join(directory, "src/nested/app.ts"), "fixed\n");
            await writeFile(
              join(directory, "src/nested/generated.txt"),
              "new generated fix\n",
            );
            git("add", "-f", "src/nested/generated.txt");
            output?.stdout.write(
              JSON.stringify({
                patches: [
                  {
                    occurrenceId: "occ_1",
                    status: "verified",
                    files:
                      selection === "file"
                        ? [`${prefix}/app.ts`, `${prefix}/generated.txt`]
                        : [prefix],
                    verification: "Synthetic check.",
                  },
                ],
              }),
            );
            return 0;
          },
        },
      );
      expect(outcome.exitCode, outcome.stderr).toBe(0);
      expect(calls).toBe(2);
      const commit = git("rev-parse", "HEAD");
      expect(
        repositoryGit(remote)("show", `${commit}:src/nested/generated.txt`),
      ).toBe("new generated fix");
      expect(git("show", "HEAD:unrelated.txt")).toBe("baseline");
      expect(git("ls-files", "--stage", "--debug", "--", "unrelated.txt")).toBe(
        unrelated,
      );
      expect(git("diff", "--cached", "--name-only")).toBe("unrelated.txt");
    },
  );

  for (const mode of ["saved", "supplied"]) {
    test.each([
      "file",
      "directory",
      "info",
      "global",
      "unchanged",
      "unchanged-directory",
      "removed",
      "removed-unignored",
      "force-added",
      "new",
    ])(
      `preserves pre-existing ignored paths during ${mode} publication (%s)`,
      async (kind) => {
        const { directory: root, git, remote } = await publicationRepository();
        const removed = kind === "removed" || kind === "removed-unignored";
        const forced = kind === "force-added";
        const directory = kind === "unchanged-directory" || removed || forced;
        const file =
          kind === "directory"
            ? "cache/nested/local.txt"
            : directory
              ? "src/local.pyc"
              : "local.env";
        const pattern = `${kind === "directory" ? "cache/" : file}\n`;
        const unchanged =
          kind === "unchanged" || kind === "unchanged-directory";
        const rule =
          kind === "info"
            ? join(root, ".git", "info", "exclude")
            : kind === "global"
              ? join(remote, "excludes")
              : join(root, ".gitignore");
        await writeFile(
          join(root, ".gitignore"),
          rule === join(root, ".gitignore") ? pattern : "",
        );
        git("add", ".gitignore");
        git("commit", "-m", "Synthetic ignore rule");
        await writeFile(rule, pattern);
        if (kind === "global") git("config", "core.excludesFile", rule);
        if (kind !== "new") {
          await mkdir(dirname(join(root, file)), { recursive: true });
          await writeFile(join(root, file), "synthetic local data\n");
        }
        const head = git("rev-parse", "HEAD");
        let expectedIndex = git("write-tree");
        const result = resultWithFindings(["high"]);
        result.findings.findings[0]!.locations[0]!.path = file;
        const blocked = !unchanged && !removed && kind !== "new";
        const outcome = await runWorkflow(
          [
            "patch",
            ...(mode === "saved"
              ? ["--scan", "scan-1"]
              : ["Synthetic ignore update"]),
            "--create-pr",
            "--json",
          ],
          {
            ...savedPatchFixture(root, result),
            onRepositoryCommand: runPublicationCommand,
            onCodex: async (_args, output) => {
              if (!unchanged && kind !== "removed" && !forced)
                await writeFile(rule, "");
              if (kind === "new")
                await writeFile(join(root, file), "synthetic generated data\n");
              if (unchanged || removed || forced)
                await writeFile(join(root, "src/finding-1.ts"), "fixed\n");
              if (removed) await rm(join(root, file));
              if (forced) {
                git("add", "--force", file);
                expectedIndex = git("write-tree");
              }
              output?.stdout.write(
                verifiedPatchResponse(
                  directory
                    ? [
                        "src",
                        ...(kind === "removed-unignored" ? [".gitignore"] : []),
                      ]
                    : unchanged
                      ? ["src/finding-1.ts"]
                      : [".gitignore", file],
                  "Synthetic verification.",
                ),
              );
              return 0;
            },
          },
        );
        expect(outcome.exitCode, outcome.stderr).toBe(blocked ? 2 : 0);
        if (blocked) {
          expect(outcome.stderr).toContain(
            "uncommitted changes before patching",
          );
          expect(git("rev-parse", "HEAD")).toBe(head);
          expect(git("write-tree")).toBe(expectedIndex);
          expect(git("ls-remote", "origin")).toBe("");
          expect(await readFile(rule, "utf8")).toBe(forced ? pattern : "");
        } else {
          expect(git("ls-remote", "origin")).toContain(
            git("rev-parse", "HEAD"),
          );
          expect(
            git("show", `HEAD:${kind === "new" ? file : "src/finding-1.ts"}`),
          ).toBe(kind === "new" ? "synthetic generated data" : "fixed");
        }
        if (unchanged || removed)
          expect(
            git("ls-tree", "-r", "--name-only", "HEAD").split("\n"),
          ).not.toContain(file);
        if (removed)
          await expect(
            readFile(join(root, file), "utf8"),
          ).rejects.toMatchObject({ code: "ENOENT" });
        else
          expect(await readFile(join(root, file), "utf8")).toBe(
            kind === "new"
              ? "synthetic generated data\n"
              : "synthetic local data\n",
          );
      },
    );
  }
});

describe("directory replacement publication", () => {
  for (const state of ["clean", "unrelated", "dirty-nested", "staged-nested"])
    test(`directory replacement ${state}`, async () => {
      const root = await fixtures.create("synthetic-directory-replacement-");
      const git = initializePatchGit(root);
      await mkdir(join(root, "entry"));
      await writeFile(join(root, "entry/old.ts"), "original\n");
      await writeFile(join(root, "other.ts"), "unrelated\n");
      git("add", ".");
      git("commit", "-m", "Synthetic baseline");
      const dirtyNested = state.endsWith("nested");
      if (state !== "clean")
        await writeFile(join(root, "other.ts"), "unrelated local edits\n");
      if (dirtyNested)
        await writeFile(
          join(root, "entry/old.ts"),
          "original plus local edits\n",
        );
      if (state === "staged-nested") git("add", "entry/old.ts");
      await addPublicationOrigin(fixtures, git);
      const before = git("rev-parse", "HEAD");
      const result = resultWithFindings(["high"]);
      result.findings.findings[0]!.locations[0]!.path = "entry";
      const outcome = await runPublicationWorkflow("scan", {
        ...savedPatchFixture(root, result),
        onRepositoryCommand: (command, args, cwd, options) => {
          return command === "git"
            ? runGitRepositoryCommand(command, args, cwd, options)
            : args[0] === "repo"
              ? "synthetic-repository-id"
              : args[1] === "list"
                ? "[]"
                : "https://github.example.test/synthetic/project/pull/1";
        },
        onCodex: async (args, output) => {
          const previous = await readFile(join(root, "entry/old.ts"), "utf8");
          await rm(join(root, "entry"), { recursive: true });
          await writeFile(join(root, "entry"), `fixed\n${previous}`);
          completePatches(args, output);
          return 0;
        },
      });
      const after = git("rev-parse", "HEAD"),
        remoteRef = git("ls-remote", "origin");
      expect(outcome.exitCode, outcome.stderr).toBe(dirtyNested ? 2 : 0);
      if (dirtyNested) {
        expect(outcome.stderr).toContain("uncommitted changes before patching");
        expect(after).toBe(before);
        expect(remoteRef).toBe("");
        expect(await readFile(join(root, "entry"), "utf8")).toContain(
          "original plus local edits",
        );
      } else {
        expect(git("show", "HEAD:entry")).toBe("fixed\noriginal");
        expect(remoteRef).toContain(after);
      }
      expect(await readFile(join(root, "other.ts"), "utf8")).toBe(
        state === "clean" ? "unrelated\n" : "unrelated local edits\n",
      );
    });
});

describe("supplied issue publication controls", () => {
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
      onRepositoryCommand: runPublicationCommand,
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
      onCodex: async (_args, output) => {
        if (output?.telemetryCommand !== "assess-patch-risk") {
          writeSource(fixture.currentDirectory, "src/finding-1.ts", "fixed\n");
          return 0;
        }
        writeSource(
          fixture.currentDirectory,
          "src/finding-1.ts",
          "later edit\n",
        );
        output.stdout.write(patchRiskReportForPrompt(output.appServer!.prompt));
        return 0;
      },
      onRepositoryCommand: runPublicationCommand,
    });
    expect(outcome.exitCode, outcome.stderr).toBe(2);
    expect(outcome.stderr).toContain("differs from the verified changes");
    const branch = fixture.git("branch", "--show-current");
    expect(branch).toBe("main");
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
        onCodex: async (_args, output) => {
          if (output?.telemetryCommand === "assess-patch-risk") {
            const artifact = patchArtifactFromPrompt(output.appServer!.prompt);
            output.stdout.write(
              patchRiskAssessment(
                undefined,
                patchRiskReceipt({ ...artifact, [field]: value }),
              ).report,
            );
            return 0;
          }
          await writeFile(
            join(fixture.currentDirectory, "src", "finding-1.ts"),
            "fixed",
          );
          return 0;
        },
        onRepositoryCommand: runPublicationCommand,
      });
      expect(outcome.exitCode, outcome.stderr).toBe(2);
      expect(outcome.stderr).toContain(`patch.${field}`);
      expect(outcome.stderr).not.toContain(patchRiskSummary());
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
      onRepositoryCommand: runPublicationCommand,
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
