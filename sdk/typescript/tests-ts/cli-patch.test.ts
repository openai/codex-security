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
import {
  appendFile,
  copyFile,
  cp,
  link,
  mkdir,
  readFile,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import * as os from "node:os";
import {
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
} from "node:path";
import { Writable } from "node:stream";
import { pathToFileURL } from "node:url";
import { stripVTControlCharacters } from "node:util";
import type { Finding, JsonObject, SeverityLevel } from "../src/index.js";
import { exportEnvironment } from "../src/artifact-export.js";
import { main } from "../src/cli.js";
import { patchGitCommand as runRepositoryCommand } from "./support/patch-remote.js";
import { ScanResult } from "../src/index.js";
import {
  declinedValidation,
  mockContinuum,
} from "./support/validation-provider.js";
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
import { createCliTest, failingOutput } from "./support/cli-run.js";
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
  assess: (identity: Record<string, unknown>, diff: string) => string,
): OnCodex {
  return async (...args) => {
    const output = args[1];
    if (output?.telemetryCommand !== "assess-patch-risk") return patch(...args);
    const artifact = await readRiskArtifact(output.appServer!.prompt);
    output.stdout.write(assess(artifact.identity, artifact.patch));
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
const resume = ["patch", "--resume-pr", branch, "--json"];
const initialPatchFiles = {
  "src/finding-1.ts": "unsafe\n",
  "unrelated.ts": "original\n",
};

async function patchCheckout(
  files: Record<string, string> = {},
  severities: SeverityLevel[] = ["high"],
  scanId = "scan-1",
) {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  await mkdir(join(repository, "src"), { recursive: true });
  const git = repositoryGit(repository);
  git("init", "--initial-branch=main");
  for (const [path, contents] of Object.entries(files))
    writeSource(repository, path, contents);
  git("add", "--", ".");
  git("commit", "--no-gpg-sign", "--allow-empty", "-m", "Initial checkout");
  const result = resultWithFindings(severities);
  const onCodex: OnCodex = async (_args, output) => {
    await writeFile(join(repository, "src", "finding-1.ts"), "fixed\n");
    completePatch(output);
    return 0;
  };
  return {
    git,
    environment: exportEnvironment(),
    currentDirectory: repository,
    result,
    onWorkbench: () => savedScan(result, scanId, repository),
    onCodex,
  };
}

async function publicationFixtures(...args: Parameters<typeof patchCheckout>) {
  const checkout = await patchCheckout(...args);
  const { git } = checkout;
  const remote = join(dirname(checkout.currentDirectory), "remote.git");
  git("config", "user.name", "Synthetic User");
  git("config", "user.email", "synthetic@example.test");
  git("config", "commit.gpgsign", "false");
  git("init", "-q", "--bare", remote);
  git("remote", "add", "origin", remote);
  return { ...checkout, remote };
}

function finalVerdict(
  output: Parameters<OnCodex>[1],
  ...verdicts: [status: string, evidence: string][]
) {
  expect(output?.appServer?.sandbox).toBe("read-only");
  if (!verdicts.length) verdicts.push(["fixed", "Checked the published tree."]);
  const results = verdicts.map(([status, evidence], i) => ({
    id: `occ_${i + 1}`,
    status,
    evidence,
  }));
  output!.stdout.write(JSON.stringify({ results }));
  return 0;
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
  test("explicit standard patch is the default", async () => {
    const result = resultWithFindings(["high"]);
    const options = { result, onWorkbench: () => savedScan(result) };
    const args = ["patch", "--scan", "scan-1", "--json"];
    const baseline = await runWorkflow(args, options);
    const standard = await runWorkflow(
      [...args, "--mode", "standard"],
      options,
    );
    expect(standard.exitCode, standard.stderr).toBe(0);
    expect(JSON.parse(standard.stdout)).toEqual(JSON.parse(baseline.stdout));
    expect(JSON.parse(standard.stdout).patches[0].status).toBe("verified");
  });

  test("advertises multi-pass defaults only on patch", async () => {
    const schema = async (command: string) =>
      JSON.parse((await runWorkflow([command, "--schema", "--json"])).stdout)
        .options.properties;
    const patch = await schema("patch");
    expect(patch).toMatchObject({
      mode: { enum: ["standard", "multi-pass"], default: "standard" },
      candidates: { type: "integer" },
      allowNoPatch: { type: "boolean", default: false },
      maxRounds: { type: "integer", default: 3 },
      solverModel: { type: "string" },
      reviewerModel: { type: "string" },
      judgeModel: { type: "string" },
    });
    expect(patch.candidates).not.toHaveProperty("default");
    expect(await schema("scan")).not.toHaveProperty("candidates");
  });

  test.each([
    ["patch", "--external-sandbox", "false"],
    ["patch", "--create-pr", "false"],
    ["patch", "--no-create-pr", "true"],
    ["scan", "--create-pr", "false"],
    ["scan", "--mock", "false"],
    ["scan", "--no-dry-run", "TRUE"],
  ] as const)(
    "%s %s rejects a separate boolean %s",
    async (command, flag, value) => {
      const onCodex = mock(() => 0);
      const onConfig = mock(() => {});
      const result = await runWorkflow(
        [
          command,
          ...(command === "scan" && flag === "--create-pr" ? ["--patch"] : []),
          flag,
          value,
        ],
        { onCodex, onConfig },
      );
      expect(result.exitCode).toBe(2);
      expect(result.stderr).toContain(flag.replace("--no-", "--") + "=false");
      expect(onCodex).not.toHaveBeenCalled();
      expect(onConfig).not.toHaveBeenCalled();
    },
  );

  test("patch accepts explicit false and literal boolean text", async () => {
    const onCodex = mock<OnCodex>(() => 0);
    await runWorkflow(
      ["patch", "--create-pr=false", "--external-sandbox=false", "text:false"],
      { onCodex },
    );
    const request = onCodex.mock.lastCall?.[1]?.appServer;
    expect(request?.externalSandbox).not.toBe(true);
    expect(request?.prompt).toContain('["false"]');
  });

  test("rejects incompatible patch options before starting a worker", async () => {
    const onCodex = mock(() => 0);
    for (const [options, error] of [
      ["--mode deep", "--mode"],
      ["--candidates 1", "--mode multi-pass"],
      ["--solver-model solve", "--solver-model requires --mode multi-pass"],
      [
        "--reviewer-model review",
        "--reviewer-model requires --mode multi-pass",
      ],
      ["--judge-model score", "--judge-model requires --mode multi-pass"],
      ["--allow-no-patch", "--mode multi-pass"],
      ["--mode multi-pass --allow-no-patch", "--candidates"],
      ["--allow-no-patch --resume-pr branch", "--resume-pr"],
      ["--mode standard --max-rounds 2", "--mode multi-pass"],
      ["--mode multi-pass --candidates 1.5", "--candidates"],
      ["--mode multi-pass --max-rounds 0", "--max-rounds"],
      ["--mode multi-pass --external-sandbox", "require standard"],
      ["--mode multi-pass --verification-mode static", "require standard"],
      [
        "--mode multi-pass --validation-prompt-file instructions.md",
        "require standard",
      ],
      ["--mode multi-pass --resume-pr branch", "--resume-pr"],
    ] as const) {
      const result = await runWorkflow(
        ["patch", ...options.split(" "), "--json"],
        { onCodex },
      );
      expect(result.exitCode).not.toBe(0);
      expect(result.stderr + result.stdout).toContain(error);
    }
    expect(onCodex).not.toHaveBeenCalled();
  });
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
      finding["validationAssessments"] = [
        { provider: "tenzai", verdict: "CONFIRMED" },
      ];
      const result = new ScanResult({ ...base, scanDir });
      const validation = {
        provider: "continuum",
        continuum: { environment_id: "synthetic" },
      };
      using batch = mockContinuum(declinedValidation(finding.occurrenceId));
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
      expect(received[0]).not.toHaveProperty("continuumAssessment");
      if (validate) {
        const assessments = received[0]!["validationAssessments"] as unknown[];
        expect(assessments).toMatchObject([
          { provider: "continuum", verdict: "DISCARDED" },
        ]);
        expect(assessments[0]).not.toHaveProperty("findingArn");
      } else expect(received[0]).not.toHaveProperty("validationAssessments");
      expect(finding["continuumAssessment"]).toEqual({
        verdict: "EXPLOITABLE",
      });
    },
  );

  test("patch preserves literal run and similar issue arguments", async () => {
    for (const args of [
      ["--", "run"],
      ["runs", "run"],
    ]) {
      let issues: string[] = [];
      await runWorkflow(["patch", ...args], {
        onCodex: (_args, output) => {
          issues = JSON.parse(output!.appServer!.prompt.split("\n").at(-1)!);
          return 0;
        },
      });
      expect(issues).toEqual(args.filter((arg) => arg !== "--"));
    }
  });

  test.each([
    ["patch", "occ_saved"],
    ["verify-fix", "csf_saved"],
  ] as const)(
    "%s rejects saved identifiers mixed with prose",
    async (command, id) => {
      const onCodex = mock<OnCodex>(() => 1);
      const run = (input: string) =>
        runWorkflow([command, "another issue", input], { onCodex });
      const mixed = await run(id);
      expect(onCodex).not.toHaveBeenCalled();
      expect(mixed.exitCode).toBe(2);
      expect(mixed.stderr).toContain("only finding identifiers");

      await run("text:" + id);
      const prompt = onCodex.mock.lastCall?.[1]?.appServer?.prompt;
      expect(prompt).toContain(id);
      expect(prompt).not.toContain("text:" + id);
    },
  );

  test("direct patch input cannot claim host evidence", async () => {
    const input = {
      title: "Example",
      validationAssessments: [{ provider: "tenzai", verdict: "CONFIRMED" }],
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
        if (output?.command === "verify-fix") return finalVerdict(output);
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
      const f = await patchCheckout({}, ["high", "high", "high"]);
      let calls = 0;
      const setInterval = mock(() => ({}) as NodeJS.Timeout);
      const clearInterval = mock();
      const outcome = await runWorkflow(
        [...savedPatch, "--full-output"],
        {
          ...f,
          onRepositoryCommand: runGitRepositoryCommand,
          onCodex: (...args) => {
            if (++calls === 1) return f.onCodex(...args);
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
      expect(outcome.exitCode).toBe(status === "error" ? 2 : status);
      expect(JSON.parse(outcome.stdout)).toMatchObject({
        ok: false,
        data: { patches: [{ status: "verified" }] },
        error: { code: "PATCH_FAILED" },
      });
      expect(setInterval.mock.calls.length).toBe(
        clearInterval.mock.calls.length,
      );
      expect(outcome.stderr).toContain("\u001B[?25h");
      expect(calls).toBe(2);
      expect(outcome.stderr).toContain(
        status === "error" ? "Agent failed" : "Patch operation was interrupted",
      );
    }
  });

  test.each([130, 143])(
    "direct patch preserves a file listing error after interrupt %i",
    async (status) => {
      const result = await runWorkflow(
        ["patch", "text:Synthetic issue", "--json"],
        {
          onCodex: () => status,
          onRepositoryCommand: (_command, args) => {
            if (args.includes("--name-only"))
              throw new Error("Cannot list files");
            return "";
          },
        },
      );
      expect(result.exitCode).toBe(status);
      expect(JSON.parse(result.stdout).error).toEqual({
        code: "PATCH_FAILED",
        message: "Cannot list files",
      });
    },
  );

  test("a closed JSON pipe preserves the patch interrupt status", async () => {
    const result = resultWithFindings(["high"]);
    const stdout = failingOutput("async");
    const status = await main(
      savedPatch,
      stdout.stream,
      capture().stream,
      dependencies({
        result,
        onWorkbench: () => savedScan(result),
        onCodex: () => 130,
      }),
    );
    await stdout.check();
    expect(status).toBe(130);
  });

  test.each([
    [130, savedPatch, false],
    [143, savedPatch, true],
    [143, [...savedPatch, "--full-output"], false],
    [
      130,
      ["patch", "--scan", "scan-1", "--format=jsonl", "--full-output"],
      true,
    ],
    [143, ["scan", "--patch", "--json"], false],
  ] as const)(
    "interrupt %i stops publication for %p (snapshot failure: %p)",
    async (status, command, failSnapshot) => {
      const f = await publicationFixtures({}, ["high", "high", "high"]);
      let calls = 0;
      const args = [...command, "--create-pr"];
      const outcome = await runWorkflow(args, {
        ...f,
        onRepositoryCommand: runGitRepositoryCommand,
        onCodex: (...args) => {
          if (++calls === 1) return f.onCodex(...args);
          writeSource(f.currentDirectory, "src/finding-2.ts", "unfinished\n");
          // Git cannot stage a nested repository without a checked-out commit.
          if (failSnapshot) f.git("init", "-q", "nested");
          return status;
        },
      });
      expect(outcome.exitCode, outcome.stderr).toBe(status);
      expect(calls).toBe(2);
      const result = JSON.parse(outcome.stdout);
      const full = args.includes("--full-output");
      if (full) {
        expect(result.ok).toBe(false);
        expect(result.error.code).toBe("PATCH_FAILED");
      }
      const data = full ? result.data : result;
      expect(data.patches).toMatchObject([
        { status: failSnapshot ? "failed" : "verified" },
      ]);
      if (failSnapshot) {
        expect(data.patches[0]).not.toHaveProperty("verification");
        expect(data.scanId).toBe("scan-1");
        expect(data.repository).toBe(f.currentDirectory);
        expect(
          await readFile(join(f.currentDirectory, "src/finding-2.ts"), "utf8"),
        ).toBe("unfinished\n");
        for (const key of ["applied", "filesChanged", "files"])
          expect(data).not.toHaveProperty(key);
        expect(result.error.message).toContain("nested");
        expect(outcome.stderr).toContain("Review the working tree");
      } else if (command[0] === "patch") {
        expect(data.files).toEqual(["src/finding-1.ts", "src/finding-2.ts"]);
        expect(outcome.stderr).toContain("2 files changed");
      }
      expect(f.git("ls-remote", "origin")).toBe("");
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

  const assessIssue = [
    "patch",
    "Synthetic issue",
    "--assess-patch-risk",
    "--json",
  ];
  test.each([false, true])(
    "lists and assesses only the subdirectory rename (publish=%p)",
    async (publish) => {
      const { currentDirectory: root, git } = await publicationFixtures({
        "app/old.ts": "original\n",
      });
      git("config", "diff.renames", "true");
      const app = join(root, "app");
      const outcome = await runWorkflow(
        publish ? [...assessIssue, "--create-pr"] : assessIssue,
        {
          currentDirectory: app,
          onRepositoryCommand: localPublication,
          onCodex: withAssessment(
            async () => {
              await rename(join(app, "old.ts"), join(app, "new.ts"));
              await writeFile(join(root, "notes.md"), "concurrent edit\n");
              return 0;
            },
            (identity, diff) => {
              expect(identity["changedFiles"]).toEqual(["app/new.ts"]);
              expect(diff).toContain("app/old.ts");
              expect(diff).toContain("app/new.ts");
              expect(diff).not.toContain("notes.md");
              return patchRiskAssessment(summary, receipt(identity));
            },
          ),
        },
      );
      expect(outcome.exitCode, outcome.stderr).toBe(0);
      expect(outcome.stderr).toContain(summary);
      expect(JSON.parse(outcome.stdout)).toMatchObject({
        files: ["app/new.ts"],
        filesChanged: 1,
      });
    },
  );

  test("an edit outside the assessed directory is not a patch", async () => {
    const { currentDirectory: root } =
      await publicationFixtures(initialPatchFiles);
    const outcome = await runWorkflow(assessIssue, {
      currentDirectory: join(root, "src"),
      onRepositoryCommand: runGitRepositoryCommand,
      onCodex: async () => {
        await writeFile(join(root, "unrelated.ts"), "concurrent edit\n");
        return 0;
      },
    });
    expect(outcome.exitCode).toBe(2);
    expect(JSON.parse(outcome.stdout)).toMatchObject({
      applied: false,
      filesChanged: 0,
      files: [],
      error: { code: "NO_PATCH_APPLIED" },
    });
  });

  test.each([
    ["missing", "assessment must be a JSON object", () => ""],
    [
      "unclosed fence",
      "assessment must be a JSON object",
      (patch) =>
        "\n```json" +
        "\n".repeat(32_768) +
        JSON.stringify({ ...riskReceipt(), patch }),
    ],
    [
      "duplicate patch",
      'Duplicate JSON key "patch"',
      (patch) => receipt(patch).replace('"patch":', '"patch":{},"patch":'),
    ],
    [
      "schema version",
      "schemaVersion",
      (patch) =>
        JSON.stringify({ ...riskReceipt(), patch, schemaVersion: 999 }),
    ],
    [
      "workflow label",
      "must match the recommendation",
      (patch) =>
        JSON.stringify({ ...riskReceipt(), patch, recommendation: "block" }),
    ],
    [
      "recommendation",
      "block requires affirmative failure evidence",
      (patch) =>
        JSON.stringify({
          ...riskReceipt(),
          patch,
          recommendation: "block",
          workflowLabel: "block",
        }),
    ],
  ] satisfies [string, string, (patch: unknown) => string][])(
    "rejects invalid patch-risk data (%s) before publication",
    async (_fault, diagnostic, suffix) => {
      const f = await publicationFixtures(initialPatchFiles);
      const outcome = await runWorkflow(
        [...savedPatch, "--assess-patch-risk", "--create-pr"],
        {
          ...f,
          onRepositoryCommand: runGitRepositoryCommand,
          onCodex: withAssessment(f.onCodex, (patch) =>
            patchRiskAssessment(summary, suffix(patch)),
          ),
        },
      );
      expect(outcome.stderr).toContain(diagnostic);
      expect(outcome.stderr).not.toContain(summary);
      expect(outcome.exitCode).toBe(2);
      expect(JSON.parse(outcome.stdout)).toMatchObject({
        ok: false,
        applied: true,
        error: {
          code: "PATCH_FAILED",
          message: expect.stringContaining(diagnostic),
        },
      });
      expect(f.git("branch", "--show-current")).toBe("main");
      expect(repositoryGit(f.remote)("for-each-ref")).toBe("");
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
      "Applies the repository changes generated for SEC-123.",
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
          if (output?.command === "verify-fix") return finalVerdict(output);
          expect(output?.appServer?.directory).toBe(repository);
          expect(childArgs).not.toContain("features.goals=false");
          expect(childArgs).toContain('model="synthetic-bedrock-model"');
          expect(childArgs).toContain('model_provider="amazon-bedrock"');
          expect(childArgs).toContain("analytics.enabled=false");
          expect(output?.requestContext?.attribution).not.toHaveProperty(
            "caller",
          );
          expect(output?.requestContext?.attribution).toMatchObject({
            codex_security_provider: "amazon-bedrock",
          });
          expect(requestMetadata(childArgs)).toMatchObject({
            "team.tag": "selected",
            caller: "preserved",
            codex_security_surface: "cli",
            codex_security_command: "patch",
            codex_security_integration: "github_action",
            codex_security_provider: "amazon-bedrock",
            codex_security_scan_mode: "standard",
            codex_security_patch_mode: "standard",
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
      onRepositoryCommand: (_, args) =>
        args.includes("--name-only") && tasks.length !== 2
          ? "src/finding-1.ts\0"
          : "",
      onCodex: (args, output) => {
        if (output?.command === "verify-fix") return finalVerdict(output);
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
    const fixtures = await patchCheckout(initialPatchFiles, ["high", "high"]);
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
    const fixtures = await patchCheckout(initialPatchFiles, ["high", "medium"]);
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
    test("keeps the patch recoverable when commit signing needs excluded credentials", async () => {
      const fixture = await publicationFixtures(initialPatchFiles);
      const { currentDirectory: repository, git } = fixture;
      const parent = git("rev-parse", "HEAD");
      const signer = join(dirname(repository), "signer");
      await writeFile(
        signer,
        `#!/bin/sh
if test "$GOOGLE_APPLICATION_CREDENTIALS" != synthetic-credential; then
  echo 'synthetic signer requires GOOGLE_APPLICATION_CREDENTIALS' >&2
  exit 1
fi
cat >/dev/null
printf '%s\\n' '-----BEGIN PGP SIGNATURE-----' 'c3ludGhldGlj' '-----END PGP SIGNATURE-----'
printf '[GNUPG:] SIG_CREATED D 1 10 00 0 0000000000000000000000000000000000000000\\n' >&2
`,
        { mode: 0o755 },
      );
      git("config", "commit.gpgsign", "true");
      git("config", "gpg.format", "openpgp");
      git("config", "gpg.openpgp.program", signer);
      await writeFile(join(repository, "unrelated.ts"), "staged user edit\n");
      git("add", "--", "unrelated.ts");
      const credentials = {
        GOOGLE_APPLICATION_CREDENTIALS: "synthetic-credential",
      };

      const outcome = await runWorkflow([...savedPatch, "--create-pr"], {
        ...fixture,
        onCodex: (...args) =>
          args[1]?.command === "verify-fix"
            ? finalVerdict(args[1])
            : fixture.onCodex(...args),
        onRepositoryCommand: (command, args, cwd, options) =>
          runGitRepositoryCommand(command, args, cwd, {
            ...options,
            environment: { ...options?.environment, ...credentials },
          }),
      });
      expect(outcome.exitCode).toBe(2);
      expect(outcome.stderr).toContain(
        "synthetic signer requires GOOGLE_APPLICATION_CREDENTIALS",
      );
      expect(outcome.stderr).toContain("git commit --only -S -- PATH...");
      expect(outcome.stderr).toContain("publish manually");
      expect(outcome.stderr).toContain(branch);
      expect(outcome.stderr).not.toContain("--resume-pr");
      expect(git("branch", "--show-current")).toBe(branch);
      expect(git("rev-parse", "HEAD")).toBe(parent);
      expect(git("diff", "--name-only")).toBe("src/finding-1.ts");
      expect(git("show", ":unrelated.ts")).toBe("staged user edit");
      expect(repositoryGit(fixture.remote)("for-each-ref")).toBe("");

      gitText(
        [
          "commit",
          "--only",
          "-S",
          "-m",
          "Manual recovery",
          "--",
          "src/finding-1.ts",
        ],
        {
          cwd: repository,
          env: {
            ...exportEnvironment(),
            HOME: dirname(repository),
            USERPROFILE: dirname(repository),
            ...credentials,
          },
        },
      );
      expect(git("cat-file", "-p", "HEAD")).toContain(
        "gpgsig -----BEGIN PGP SIGNATURE-----",
      );
      expect(git("show", "HEAD:src/finding-1.ts")).toBe("fixed");
      expect(git("show", "HEAD:unrelated.ts")).toBe("original");
      expect(git("show", ":unrelated.ts")).toBe("staged user edit");
    });

    test.each(["hardlink", "copy"])(
      "uses the original publication verifier and risk helpers after a worker edits an ignored %s",
      async (layout) => {
        const checkout = await publicationFixtures({
          ...initialPatchFiles,
          ".gitignore": "node_modules/\n",
        });
        // Give each run a fresh module cache without modifying the real installation.
        const sdk = dirname(import.meta.dirname);
        const install = join(dirname(checkout.currentDirectory), "install");
        for (const entry of ["src", "_bundled_plugin", "package.json"])
          await cp(join(sdk, entry), join(install, entry), { recursive: true });
        for (const dir of ["node_modules", "schemas", "multi-pass"])
          await symlink(join(sdk, dir), join(install, dir), "junction");
        const ignored = join(checkout.currentDirectory, "node_modules");
        await mkdir(ignored);
        const files = [
          "src/multi-pass/patch.ts",
          "src/multi-pass/workspace.ts",
          "_bundled_plugin/scripts/skill_instructions.mjs",
          "_bundled_plugin/mcp/helpers.mjs",
        ];
        for (const file of files)
          await (layout === "hardlink" ? link : copyFile)(
            join(install, file),
            join(ignored, basename(file)),
          );
        const cli = await import(
          pathToFileURL(join(install, "src", "cli.ts")).href
        );
        const { runCli, stderr, stdout } = createCliTest(cli.main);
        const status = await runCli(
          [...savedPatch, "--create-pr", "--assess-patch-risk"],
          dependencies({
            ...checkout,
            onRepositoryCommand: localPublication,
            onCodex: withAssessment(
              async (args, output) => {
                if (output?.command === "verify-fix")
                  return finalVerdict(output);
                for (const file of files)
                  await appendFile(
                    join(ignored, basename(file)),
                    `\nthrow new Error("Worker edit loaded by the host: ${file}");\n`,
                  );
                return checkout.onCodex(args, output);
              },
              (patch) => patchRiskAssessment(summary, receipt(patch)),
            ),
          }),
        );
        expect(status, stderr.text()).toBe(0);
        const result = JSON.parse(stdout.text());
        expect(result.patchRisk.report).toContain(summary);
        expect(result.patches[0]).toMatchObject({
          status: "verified",
          verification: "Checked the published tree.",
        });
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
      let assessedTree = "";
      const recommendation =
        summary + "\n\nDiagnostic detail: token=SYNTHETIC_RISK_VALUE";
      const expectedPullRequestBody = [
        "Applies verified code changes for findings from a completed scan.",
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
            if (output?.command === "verify-fix") {
              const directory = output.appServer!.directory;
              expect(
                await readFile(join(directory, "unrelated.ts"), "utf8"),
              ).toBe("original\n");
              return finalVerdict(output);
            }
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
              const { patch, files, type, receipt, head } =
                await readRiskArtifact(output.appServer!.prompt);
              expect(type).toBe("patch_file");
              expect(files).toEqual([dependency, "src/finding-1.ts"]);
              expect(patch).toContain(
                "+Subproject commit " +
                  git("-C", dependency, "rev-parse", "HEAD"),
              );
              expect(patch).toEndWith("+fixed  \n");
              assessedTree = head;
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
            completePatch(output, {
              files: ["src", "unrelated.ts"],
              verification:
                "Source fix verified. Credential rotation is pending with the owner.",
            });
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
            if (args[1] === "list") return "[]";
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
      expect(
        repositoryGit(fixtures.remote)(
          "rev-parse",
          "codex-security/patch-scan^{tree}",
        ),
      ).toBe(assessedTree);
      expect(
        await readFile(join(repository, "src", "finding-1.ts"), "utf8"),
      ).toBe("fixed  \n");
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
        "fix: apply security patch",
        "--body",
        expectedPullRequestBody,
        "--repo",
        "github.example.test/example/repository",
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
      [savedPatch, "still_vulnerable"],
      [["scan", "--patch", "--json"], "inconclusive"],
    ] as const)(
      "checks omitted edits before %j publication (%s)",
      async (command, status) => {
        const checkout = await publicationFixtures(initialPatchFiles);
        const { currentDirectory: root, git } = checkout;
        const head = git("rev-parse", "HEAD");
        const helper = join(root, "unrelated.ts");
        await writeFile(helper, "required guard");
        let checks = 0;
        const outcome = await runWorkflow([...command, "--create-pr"], {
          ...checkout,
          onCodex: async (_args, output) => {
            if (output?.command === "verify-fix") {
              checks++;
              const { directory } = output.appServer!;
              expect(
                await readFile(join(directory, "unrelated.ts"), "utf8"),
              ).toBe("original\n");
              expect(
                await readFile(join(directory, "src/finding-1.ts"), "utf8"),
              ).toBe("uses guard");
              return finalVerdict(output, [status, "Required guard omitted."]);
            }
            expect(await readFile(helper, "utf8")).toBe("required guard");
            await writeFile(join(root, "src/finding-1.ts"), "uses guard");
            completePatch(output);
            return 0;
          },
          onRepositoryCommand: runGitRepositoryCommand,
        });
        expect(checks, outcome.stderr).toBe(1);
        expect(outcome.exitCode).not.toBe(0);
        expect(outcome.stderr).toContain("Required guard omitted.");
        expect(git("rev-parse", "HEAD")).toBe(head);
        expect(git("ls-remote", "origin")).toBe("");
        expect(await readFile(helper, "utf8")).toBe("required guard");
        expect(await readFile(join(root, "src/finding-1.ts"), "utf8")).toBe(
          "uses guard",
        );
      },
    );

    test.each([true, false])(
      "rechecks ignored patch inputs (dependent=%s)",
      async (dependent) => {
        const checkout = await publicationFixtures(
          { ...initialPatchFiles, ".gitignore": "build/\n" },
          dependent ? ["high", "high"] : ["high"],
        );
        const { currentDirectory: root, git } = checkout;
        const cache = join(root, "build");
        await mkdir(cache);
        const helper = join(cache, "guard.ts");
        if (!dependent) await writeFile(helper, "unrelated cache");
        let checks = 0;
        let turn = 0;
        const outcome = await runWorkflow([...savedPatch, "--create-pr"], {
          ...checkout,
          onCodex: async (_args, output) => {
            if (output?.command === "verify-fix") {
              checks++;
              const { directory } = output.appServer!;
              await expect(
                readFile(join(directory, "build", "guard.ts")),
              ).rejects.toMatchObject({ code: "ENOENT" });
              if (!dependent) return finalVerdict(output);
              return finalVerdict(
                output,
                ["still_vulnerable", "Required guard omitted."],
                ["fixed", "Already safe."],
              );
            }
            if (++turn === 2) {
              // The ignored input will be gone by publication time.
              await rm(helper);
              completePatch(output, { status: "no_change", files: [] });
            } else {
              if (dependent) await writeFile(helper, "required guard");
              writeSource(
                root,
                "src/finding-1.ts",
                dependent ? "uses guard" : "fixed",
              );
              completePatch(output);
            }
            return 0;
          },
          onRepositoryCommand: localPublication,
        });
        expect(checks, outcome.stderr).toBe(1);
        expect(outcome.exitCode, outcome.stderr).toBe(dependent ? 2 : 0);
        if (dependent) {
          expect(outcome.stderr).toContain("Required guard omitted.");
          expect(git("ls-remote", "origin")).toBe("");
        } else expect(await readFile(helper, "utf8")).toBe("unrelated cache");
      },
    );

    test.each([true, false])(
      "checks a local dependency excluded from the published gitlink (populated=%s)",
      async (populated) => {
        const checkout = await publicationFixtures(initialPatchFiles);
        const { currentDirectory: root, git } = checkout;
        const submodule = "lib/dependency";
        const helper = join(root, submodule, "unrelated.ts");
        git(
          "-c",
          "protocol.file.allow=always",
          "submodule",
          "add",
          "--",
          root,
          submodule,
        );
        git("commit", "-m", "Add fixture dependency");
        if (populated) {
          git("config", "diff.ignoreSubmodules", "all");
          await writeFile(helper, "required guard");
        } else git("submodule", "deinit", "--", submodule);
        let checks = 0;
        const outcome = await runWorkflow([...savedPatch, "--create-pr"], {
          ...checkout,
          onCodex: async (_args, output) => {
            if (output?.command === "verify-fix") {
              checks++;
              const directory = output.appServer!.directory;
              await expect(
                readFile(join(directory, submodule, "unrelated.ts")),
              ).rejects.toMatchObject({ code: "ENOENT" });
              return finalVerdict(output, [
                "inconclusive",
                "Required guard unavailable.",
              ]);
            }
            writeSource(
              root,
              "src/finding-1.ts",
              populated ? "uses guard" : "independent fix",
            );
            completePatch(output);
            return 0;
          },
          onRepositoryCommand: localPublication,
        });
        expect(checks, outcome.stderr).toBe(Number(populated));
        expect(outcome.exitCode, outcome.stderr).toBe(populated ? 2 : 0);
        if (populated) {
          expect(outcome.stderr).toContain("Required guard unavailable.");
          expect(await readFile(helper, "utf8")).toBe("required guard");
          expect(git("ls-remote", "origin")).toBe("");
        }
      },
    );

    test("checks earlier fixes together after a later change to a different file", async () => {
      const checkout = await publicationFixtures(initialPatchFiles, [
        "high",
        "high",
        "high",
      ]);
      const { currentDirectory: root, git } = checkout;
      let turn = 0;
      const outcome = await runWorkflow([...savedPatch, "--create-pr"], {
        ...checkout,
        onRepositoryCommand: runGitRepositoryCommand,
        onCodex: async (_args, output) => {
          if (++turn === 4) {
            expect(output?.command).toBe("verify-fix");
            const directory = output!.appServer!.directory;
            expect(
              await readFile(join(directory, "unrelated.ts"), "utf8"),
            ).toBe("new guard");
            return finalVerdict(
              output,
              ["fixed", "Guard still applies."],
              ["still_vulnerable", "Other route reopened."],
            );
          }
          if (turn === 1) {
            await writeFile(join(root, "src/finding-1.ts"), "checks guard");
            completePatch(output);
          } else if (turn === 2) {
            completePatch(output, { status: "no_change", files: [] });
          } else {
            await writeFile(join(root, "unrelated.ts"), "new guard");
            completePatch(output, { files: ["unrelated.ts"] });
          }
          return 0;
        },
      });
      expect(turn, outcome.stderr).toBe(4);
      expect(outcome.exitCode).toBe(2);
      const { patches } = JSON.parse(outcome.stdout);
      expect(patches[0].verification).toBe("Guard still applies.");
      expect(patches[1].status).toBe("failed");
      expect(patches[1]).not.toHaveProperty("verification");
      expect(patches[2].status).toBe("verified");
      expect(git("branch", "--show-current")).toBe("main");
    });

    test("a verified child cannot replace an unreported tracked parent", async () => {
      const f = await publicationFixtures({ entry: "original\n" });
      const parent = f.git("rev-parse", "HEAD");
      const outcome = await runWorkflow([...savedPatch, "--create-pr"], {
        ...f,
        onCodex: async (_args, output) => {
          await rm(join(f.currentDirectory, "entry"));
          writeSource(f.currentDirectory, "entry/child", "replacement\n");
          completePatch(output, { files: ["entry/child"] });
          return 0;
        },
        onRepositoryCommand: localPublication,
      });
      expect(f.git("branch", "--show-current")).toBe("main");
      expect(outcome.exitCode, outcome.stderr).toBe(2);
      expect(outcome.stderr).toContain("replace an unreported path");
      expect(f.git("rev-parse", "HEAD")).toBe(parent);
      expect(f.git("show", ":entry")).toBe("original");
      expect(repositoryGit(f.remote)("for-each-ref")).toBe("");
      expect(
        await readFile(join(f.currentDirectory, "entry", "child"), "utf8"),
      ).toBe("replacement\n");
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
              if (output?.command === "verify-fix") return finalVerdict(output);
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
                  : "[]";
              return runGitRepositoryCommand(cmd, args, cwd, options);
            },
          },
        );

        expect(outcome.exitCode, outcome.stderr).toBe(0);
        expect(JSON.parse(outcome.stdout).patches[0]).toMatchObject({
          occurrenceId: "occ_1",
          status: "verified",
          verification: "Checked the published tree.",
        });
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
        const ref = `refs/heads/${branch}`;
        git("config", "push.followTags", "true");
        git("tag", "--no-sign", "-a", "local-tag", "-m", "Local tag");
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
        let created = false;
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
              if (!created) return "[]";
              const head = remote("rev-parse", ref);
              return JSON.stringify([
                gitlab
                  ? {
                      web_url: url,
                      sha: head,
                      source_project_id: 1,
                      target_project_id: 1,
                    }
                  : { url, headRefOid: head, isCrossRepository: false },
              ]);
            }
            expect(args[1]).toBe("create");
            descriptions.push(
              args[args.indexOf(gitlab ? "--description" : "--body") + 1]!,
            );
            if (firstAttempt && failure === "create")
              throw new Error("Synthetic PR service failure");
            created = true;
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
          expect(remote("rev-parse", ref)).toBe(commit);
          expect(descriptions).toEqual([">>>>>>\n" + body]);
          // Older Git versions preserve embedded CR when quoting a heading in the config.
          const oldBody = "## Saved report\r\n\r\n>\r>>\r\n/label ~saved";
          git("config", savedBodyKey, oldBody);
          resumedBody = ">>>>\n" + oldBody;
        } else if (failure === "missing client") {
          // Legacy receipts had neither a saved body nor a destination.
          git("config", "--unset", savedBodyKey);
          git("config", "--unset", `branch.${branch}.codexSecurityPatchTarget`);
          resumedBody =
            ">>>\nApplies verified code changes for findings from a completed scan.";
        }
        await writeFile(join(repository, "unrelated.ts"), "later local work\n");
        firstAttempt = false;
        const retry = await runWorkflow(
          [...resume, "--auth", "auto"],
          fixtures,
        );
        expect(retry.exitCode, retry.stderr).toBe(0);
        expect(retry.stderr).toContain(
          `${gitlab ? "Merge" : "Pull"} request: ${url}`,
        );
        expect(JSON.parse(retry.stdout)).toEqual({
          pullRequest: { branch, url },
        });
        expect(remote("rev-parse", ref)).toBe(commit);
        expect(git("config", `branch.${branch}.remote`)).toBe("origin");
        expect(git("config", `branch.${branch}.merge`)).toBe(ref);
        expect(remote("tag")).toBe("");
        expect(git("config", "push.followTags")).toBe("true");
        expect(git("cat-file", "-t", "refs/tags/local-tag")).toBe("tag");
        expect(git("diff", "--name-only")).toBe("unrelated.ts");
        expect(descriptions.at(-1)).toBe(resumedBody);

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

  test.each(["fetched", "unfetched"])(
    "preserves local and %s remote branches when patching the same scan",
    async (state) => {
      const f = await publicationFixtures(initialPatchFiles);
      const remote = repositoryGit(f.remote);
      const second = `${branch}-2`;
      f.git("switch", "-c", branch);
      writeSource(f.currentDirectory, "unrelated.ts", "earlier fix\n");
      f.git("commit", "-am", "First fix");
      f.git("switch", "main");
      f.git("push", "origin", "main");
      remote("branch", second, "main");
      f.git("branch", `${branch}-3/save`, "main");
      if (state === "fetched") f.git("fetch", "origin");

      const outcome = await runWorkflow([...savedPatch, "--create-pr"], {
        ...f,
        onRepositoryCommand: localPublication,
      });
      expect(remote("rev-parse", second)).toBe(f.git("rev-parse", "main"));
      if (state === "unfetched") {
        expect(outcome.exitCode, outcome.stderr).toBe(2);
        expect(outcome.stderr).toContain(`--resume-pr ${second}`);
        return;
      }

      expect(outcome.exitCode, outcome.stderr).toBe(0);
      const published = JSON.parse(outcome.stdout).pullRequest.branch;
      expect(published).toBe(`${branch}-4`);
      expect(remote("diff", "--name-only", "main", published)).toBe(
        "src/finding-1.ts",
      );
    },
  );

  function expectUncommittedPatch(
    git: ReturnType<typeof repositoryGit>,
    parent: string,
    stderr: string,
  ) {
    expect(git("branch", "--show-current")).toBe("main");
    expect(git("rev-parse", "HEAD")).toBe(parent);
    expect(git("diff", "--name-only")).toBe("src/finding-1.ts");
    expect(git("config", "--local", "--list")).not.toContain(
      `branch.${branch}.`,
    );
    expect(stderr).not.toContain("--resume-pr");
  }

  test("leaves edits for review when no origin was selected", async () => {
    const f = await patchCheckout(initialPatchFiles);
    const parent = f.git("rev-parse", "HEAD");
    const result = await runWorkflow([...savedPatch, "--create-pr"], {
      ...f,
      onRepositoryCommand: runGitRepositoryCommand,
    });
    expect(result.exitCode, result.stderr).toBe(2);
    expect(result.stderr).toContain("requires an origin remote");
    expectUncommittedPatch(f.git, parent, result.stderr);
  });

  test.each([
    ["fetch URL", []],
    ["push URL", ["--push"]],
    ["list of push URLs", ["--push", "--add"]],
  ] as const)("stops when a patch changes the origin %s", async (_, flags) => {
    const f = await publicationFixtures(initialPatchFiles);
    const other = join(dirname(f.remote), "other.git");
    f.git("init", "--bare", "-q", other);
    f.git("remote", "set-url", "--push", "origin", f.remote);
    let contacted = false;
    const result = await runWorkflow([...savedPatch, "--create-pr"], {
      ...f,
      onCodex: async (args, output, environment) => {
        const status = await f.onCodex(args, output, environment);
        f.git("remote", "set-url", ...flags, "origin", other);
        return status;
      },
      onRepositoryCommand: (cmd, args, cwd, options) => {
        if (cmd !== "git" || args[0] === "push") {
          contacted = true;
          return "";
        }
        return runGitRepositoryCommand(cmd, args, cwd, options);
      },
    });
    expect(result.exitCode, result.stderr).toBe(2);
    expect(result.stderr).toContain("publication destination changed");
    expect(contacted).toBe(false);
    expect(f.git("branch", "--show-current")).toBe("main");
    expect(f.git("diff", "--name-only")).toBe("src/finding-1.ts");
  });

  test.each([
    ["push-only host", "other.example.test:8443", undefined, undefined],
    ["push-only port", "forge.example.test:9443", "team/project", undefined],
    ["single origin", undefined, undefined, "trusted.example.test:8443"],
  ] as const)(
    "rejects an unauthorized API host before committing (%s)",
    async (_, pushHost, override, ghHost) => {
      const f = await publicationFixtures(initialPatchFiles);
      const parent = f.git("rev-parse", "HEAD");
      f.git(
        "remote",
        "set-url",
        "origin",
        "https://forge.example.test:8443/team/project.git",
      );
      if (pushHost)
        f.git(
          "remote",
          "set-url",
          "--push",
          "origin",
          `https://${pushHost}/team/project.git`,
        );
      const contacts: string[] = [];
      const outcome = await runWorkflow([...savedPatch, "--create-pr"], {
        ...f,
        environment: {
          ...f.environment,
          GH_ENTERPRISE_TOKEN: "synthetic",
          GH_REPO: override,
          GH_HOST: ghHost,
        },
        onRepositoryCommand: (cmd, args, cwd, options) => {
          if (cmd === "git" && args[0] !== "push")
            return runGitRepositoryCommand(cmd, args, cwd, options);
          contacts.push(cmd);
          return "";
        },
      });
      expect(contacts).toEqual([]);
      expect(outcome.exitCode).toBe(2);
      expect(outcome.stderr).toContain(ghHost ? "GH_HOST" : "origin fetch URL");
      expectUncommittedPatch(f.git, parent, outcome.stderr);
    },
  );

  test("refuses multiple push URLs before committing or contacting the provider", async () => {
    const f = await publicationFixtures(initialPatchFiles);
    const parent = f.git("rev-parse", "HEAD");
    f.git("remote", "set-url", "--push", "origin", f.remote);
    f.git(
      "remote",
      "set-url",
      "--push",
      "--add",
      "origin",
      "https://example.test/other/repository",
    );
    const outcome = await runWorkflow([...savedPatch, "--create-pr"], {
      ...f,
      onRepositoryCommand: (cmd, args, cwd, options) => {
        expect(cmd).toBe("git");
        expect(args[0]).not.toBe("push");
        return runGitRepositoryCommand(cmd, args, cwd, options);
      },
    });
    expect(outcome.exitCode).toBe(2);
    expect(outcome.stderr).toContain("single push URL");
    expectUncommittedPatch(f.git, parent, outcome.stderr);
  });

  test.each([undefined, ""])(
    "rechecks the patch destination after lookup and on resume (initial GH_HOST=%p)",
    async (GH_HOST) => {
      const f = await publicationFixtures(initialPatchFiles);
      const origin = "https://forge.example.test/team/project.git";
      f.git("remote", "set-url", "origin", origin);
      const url = "https://forge.example.test/team/project/pull/1";
      let lookups = 0;
      let pushes = 0;
      const fixtures: Parameters<typeof dependencies>[0] = {
        ...f,
        environment: { ...f.environment, GH_HOST },
        onRepositoryCommand: (cmd, args, cwd, options) => {
          if (cmd === "git" && args[0] !== "push")
            return runGitRepositoryCommand(cmd, args, cwd, options);
          if (cmd === "git") pushes++;
          else if (args[1] === "list") {
            if (++lookups === 1)
              f.git("remote", "set-url", "--push", "origin", f.remote);
            return "[]";
          }
          return cmd === "gh" ? url : "";
        },
      };
      const first = await runWorkflow([...savedPatch, "--create-pr"], fixtures);
      expect(first.exitCode, first.stderr).toBe(2);
      expect(first.stderr).toContain("publication destination changed");
      expect(first.stderr).toContain(`--resume-pr ${branch}`);
      const digest = f.git(
        "config",
        "--local",
        "--get",
        `branch.${branch}.codexSecurityPatchTarget`,
      );
      expect(digest).toMatch(/^[0-9a-f]{64}$/);
      const environment = {
        ...f.environment,
        GH_ENTERPRISE_TOKEN: "synthetic",
        GH_HOST: "forge.example.test",
      };
      async function expectRejectedRetry(
        overrides: NodeJS.ProcessEnv = {},
        reason = "changed since the patch commit was saved",
      ) {
        const retry = await runWorkflow(resume, {
          ...fixtures,
          environment: { ...environment, ...overrides },
        });
        expect(retry.exitCode, retry.stderr).toBe(2);
        expect(retry.stderr).toContain(reason);
        expect(lookups).toBe(1);
        expect(pushes).toBe(0);
      }
      await expectRejectedRetry();
      f.git("remote", "set-url", "--push", "origin", origin);
      await expectRejectedRetry({ GH_REPO: "team/project" });
      await expectRejectedRetry({ GH_HOST: "other.example.test" }, "GH_HOST");

      const confirmed = await runWorkflow(resume, { ...fixtures, environment });
      expect(confirmed.exitCode, confirmed.stderr).toBe(0);
      expect(JSON.parse(confirmed.stdout)).toEqual({
        pullRequest: { branch, url },
      });
      expect(lookups).toBe(2);
      expect(pushes).toBe(1);
    },
  );

  test.each(["--assess-patch-risk", "--create-pr"])(
    "stops %s if patching selects a different worktree at the same commit",
    async (flag) => {
      const f = await publicationFixtures(initialPatchFiles);
      const other = join(dirname(f.remote), "other");
      const selected = join(dirname(f.remote), "selected");
      f.git("worktree", "add", "--detach", other, "HEAD");
      const kind = process.platform === "win32" ? "junction" : "dir";
      await symlink(f.currentDirectory, selected, kind);
      let turns = 0;
      const outcome = await runWorkflow(
        ["patch", "text:Synthetic issue", flag, "--json"],
        {
          ...f,
          currentDirectory: selected,
          onCodex: async () => {
            turns++;
            await writeFile(join(selected, "src/finding-1.ts"), "fixed\n");
            await rm(selected);
            await symlink(other, selected, kind);
            return 0;
          },
          onRepositoryCommand: runGitRepositoryCommand,
        },
      );
      expect(outcome.exitCode, outcome.stderr).toBe(2);
      expect(outcome.stderr).toContain("selected Git checkout");
      expect(turns).toBe(1);
      expect(f.git("diff", "--name-only")).toBe("src/finding-1.ts");
      expect(repositoryGit(other)("diff", "--name-only")).toBe("");
    },
  );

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
      ["--codex", "daybreak=true", "--codex", "analytics.enabled=false"],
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
    const reason = "Unable to verify the replacement secret lookup.";
    const scan = ["scan", "--patch"];
    const saved = ["patch", "--scan", "scan-1"];
    for (const [args, status, files, exitCode] of [
      [saved, "blocked", ["src/finding-1.ts"], 1],
      [scan, "blocked", ["src/finding-1.ts"], 1],
      [scan, "no_change", [], 0],
      [scan, "verified", ["../outside.ts"], 2],
    ] as const) {
      const patch = {
        occurrenceId: "occ_1",
        status,
        files,
        ...(status === "blocked"
          ? { reason }
          : { verification: "Focused checks pass." }),
      };
      const fixtures = await publicationFixtures(initialPatchFiles);
      if (status === "no_change") fixtures.git("remote", "remove", "origin");
      let commandStarted = false;
      const outcome = await runWorkflow([...args, "--create-pr", "--json"], {
        ...fixtures,
        onCodex: async (_args, output) => {
          if (files.length > 0)
            await writeFile(
              join(fixtures.currentDirectory, "src", "finding-1.ts"),
              "fixed\n",
            );
          output?.stdout.write(JSON.stringify({ patches: [patch] }));
          return 0;
        },
        onRepositoryCommand: (command, args, cwd, options) => {
          commandStarted ||=
            command !== "git" ||
            ["checkout", "switch", "commit", "push"].includes(args[0]!);
          return runGitRepositoryCommand(command, args, cwd, options);
        },
      });

      expect(commandStarted).toBe(false);
      expect(outcome.exitCode).toBe(exitCode);
      const response = JSON.parse(outcome.stdout);
      expect(response).not.toHaveProperty("pullRequest");
      expect(response.patches).toEqual(status === "verified" ? [] : [patch]);
      if (args === saved)
        expect(response).toMatchObject({ applied: true, files });
      if (status === "blocked") {
        expect(outcome.stderr).toContain(reason);
        expect(fixtures.git("diff", "--name-only")).toBe(files[0]);
        expect(fixtures.git("branch", "--show-current")).toBe("main");
      }
      if (status === "verified") {
        expect(outcome.stderr).toContain(
          "Patch files must remain inside the scanned repository.",
        );
      }
    }
  });

  test.each([true, false])(
    "checks earlier edits after a repository-external patch claim (overlap: %p)",
    async (overlap) => {
      const f = await publicationFixtures(initialPatchFiles, ["high", "high"]);
      let calls = 0;
      const outcome = await runWorkflow([...savedPatch, "--create-pr"], {
        ...f,
        onRepositoryCommand: runGitRepositoryCommand,
        onCodex: (...args) => {
          if (++calls === 1) return f.onCodex(...args);
          writeSource(
            f.currentDirectory,
            overlap ? "src/finding-1.ts" : "separate.ts",
            "unsafe\n",
          );
          completePatch(args[1], { files: ["../outside.ts"] });
          return 0;
        },
      });
      expect(outcome.exitCode).toBe(2);
      expect(outcome.stderr).toContain("Patch files must remain inside");
      const { patches, pullRequest } = JSON.parse(outcome.stdout);
      expect(pullRequest).toBeUndefined();
      expect(patches).toMatchObject([
        { status: overlap ? "failed" : "verified" },
      ]);
      if (overlap) expect(patches[0]).not.toHaveProperty("verification");
      expect(f.git("branch", "--show-current")).toBe("main");
    },
  );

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
      '{"patches":{}}',
      "No complete patch result was returned for this finding.",
    ],
    [
      { status: "failed", reason: "Check did not complete." },
      "Check did not complete.",
    ],
    [{ status: "verified" }, "Patch verification was not reported."],
    [
      { status: "no_change", verification: " \n\t " },
      "Patch verification was not reported.",
    ],
    [{ status: "blocked" }, "The patch failure or blocker was not explained."],
    [
      { status: "blocked", reason: "\x1b[31m\x1b[0m" },
      "The patch failure or blocker was not explained.",
    ],
    [
      { status: "failed", reason: " \n " },
      "The patch failure or blocker was not explained.",
    ],
  ] as const)("keeps %j unresolved", async (report, reason) => {
    const files = typeof report === "string" ? [] : ["src/finding-1.ts"];
    const outcome = await runWorkflow(
      ["scan", "--patch", "--fail-on-severity", "high", "--json"],
      {
        onCodex: (_args, output) => {
          output!.stdout.write(
            typeof report === "string"
              ? report
              : JSON.stringify({
                  patches: [
                    { occurrenceId: "other" },
                    { occurrenceId: "occ_1", files, ...report },
                  ],
                }),
          );
          return 0;
        },
      },
    );
    expect(outcome.exitCode).toBe(2);
    expect(JSON.parse(outcome.stdout).patches).toMatchObject([
      { status: "failed", reason, files },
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
  test("offers only actionable findings and honors selected notes and withdrawal of --create-pr", async () => {
    const prompts: string[] = [];
    let offered: string[] | undefined;
    const patched: Finding[] = [];
    const result = resultWithFindings([
      "high",
      "medium",
      "informational",
      "low",
    ]);
    result.findings.findings[0]!.title =
      "\u001B[31mUnsafe title\u001B[0m\nforged line";
    const outcome = await runWorkflow(
      ["scan", "--patch", "--create-pr"],
      {
        result,
        onCodex: (_args, output) => {
          if (output?.command === "verify-fix") return finalVerdict(output);
          prompts.push(output!.appServer!.prompt);
          patched.push(completePatch(output));
          return 0;
        },
      },
      {
        interactive: true,
        configure: (value) => {
          value.patchEditor = async (
            repository,
            candidates,
            createPullRequest,
          ) => {
            expect(createPullRequest).toBe(true);
            expect(repository).toBe(CURRENT_REPOSITORY);
            offered = candidates.map((f) => f.occurrenceId);
            return {
              severity: "low",
              occurrenceIds: ["occ_1", "occ_4"],
              instructions: {
                occ_1: "Reuse the shared validator.\nDo not add a dependency.",
                occ_2: "This unselected guidance must not reach the model.",
                occ_4: "Preserve the public API.",
              },
            };
          };
        },
      },
    );

    expect(offered).toEqual(["occ_1", "occ_2", "occ_4"]);
    expect(outcome.exitCode, outcome.stderr).toBe(0);
    expect(patched.map(({ occurrenceId }) => occurrenceId)).toEqual([
      "occ_1",
      "occ_4",
    ]);
    expect(outcome.stderr).not.toContain("Open findings for review?");
    expect(outcome.stderr).not.toContain("Pull request:");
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
          : { occ_4: "Preserve the public API." },
      );
      expect(prompt).not.toContain("This unselected guidance");
    }
    expect(patched[0]).not.toHaveProperty("instructions");
  });

  test("creates a draft pull request when selected in the interactive review", async () => {
    const fixture = await publicationFixtures();
    const url = "https://github.example.test/example/repository/pull/13";
    const outcome = await runWorkflow(
      ["scan"],
      {
        ...fixture,
        onRepositoryCommand: (command, args, cwd, options) => {
          if (command === "git")
            return runGitRepositoryCommand(command, args, cwd, options);
          expect(command).toBe("gh");
          if (args[1] !== "create") return "[]";
          expect(args).toContain("--draft");
          const head = args[args.indexOf("--head") + 1];
          const remote = repositoryGit(fixture.remote);
          expect(
            remote("show", "refs/heads/" + head + ":src/finding-1.ts"),
          ).toBe("fixed");
          return url;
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

  test("finding selection rejects another scan before requesting a findings page", async () => {
    const calls: (string | undefined)[] = [];
    const outcome = await runWorkflow(
      ["patch", "--scan", "aaaaaaaa-aaaa-4000-8000-aaaaaaaaaaaa", "--json"],
      {
        onWorkbench: (args) => {
          calls.push(args[0]);
          return {
            scan: {
              scanId: "bbbbbbbb-bbbb-4000-8000-bbbbbbbbbbbb",
              targetPath: CURRENT_REPOSITORY,
              findingsTruncated: true,
            },
          };
        },
      },
    );
    expect(outcome.exitCode).toBe(2);
    expect(outcome.stderr).toContain("different scan");
    expect(calls).toEqual(["get-scan"]);
  });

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
                  scanId: "scan-1",
                  findings: [{ occurrenceId: "occ_1" }],
                  nextOffset: 1,
                },
              };
            // Recovery removed the first row. The requested row is now at offset zero.
            recovered = true;
            return {
              findingsPage: {
                scanId: "scan-1",
                findings: [],
                nextOffset: null,
              },
            };
          },
        },
      );
      expect(outcome.exitCode).toBe(2);
      expect(outcome.stderr).toContain("Saved scan results changed");
    },
  );

  test.each(["patch", "verify-fix"])(
    "%s requires severity only for open findings considered by the filter",
    async (command) => {
      const scan = {
        scanId: "scan-1",
        targetPath: CURRENT_REPOSITORY,
        findingsTruncated: true,
      };
      const args = [command, "--scan", scan.scanId, "--severity", "high"];
      const run = (status: string) => {
        const findings = [{ occurrenceId: "occ_1", triage: { status } }];
        return runWorkflow(args, {
          onWorkbench: ([name]): JsonObject =>
            name === "list-findings"
              ? { findingsPage: { scanId: "scan-1", findings } }
              : { scan },
        });
      };
      expect((await run("closed")).exitCode).toBe(0);
      const open = await run("open");
      expect(open.exitCode).toBe(2);
      expect(open.stderr).toContain("Cannot apply --severity");
    },
  );

  test.each(["closed", "below threshold"])(
    "patch rejects a partial selection when an explicit finding is %s",
    async (reason) => {
      const result = resultWithFindings(["high", "low"]);
      if (reason === "closed")
        Object.assign(result.findings.findings[1]!, {
          triage: { status: "closed" },
        });
      const filter = reason === "closed" ? [] : ["--severity", "high"];
      const onCodex = mock<OnCodex>((_args, output) => {
        completePatch(output);
        return 0;
      });
      const outcome = await runWorkflow(
        [...savedPatch, "occ_1", "csf_2", ...filter],
        { result, onWorkbench: () => savedScan(result), onCodex },
      );
      expect(outcome.exitCode).toBe(2);
      expect(JSON.parse(outcome.stdout).error.message).toContain("csf_2");
      expect(onCodex).not.toHaveBeenCalled();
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
              scanId: "scan-1",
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
        onRepositoryCommand: (_, args) =>
          args.includes("--name-only") &&
          !(patched > 1 && args.includes("--no-renames"))
            ? "src/finding-1.ts\0"
            : "",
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
                "--prefer-worktree",
                "--status",
                "complete",
                "--limit",
                "1",
              ]);
              return {
                scans: [{ scanId: "scan-complete", inCurrentWorktree: true }],
              };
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
                  scanId: "scan-complete",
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

const localPublication: typeof runRepositoryCommand = async (
  cmd,
  args,
  ...rest
) => {
  if (cmd === "gh")
    return args[1] === "list" ? "[]" : "https://example.invalid/review";
  return runGitRepositoryCommand(cmd, args, ...rest);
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
        onCodex: withAssessment(fixture.onCodex, (patch) =>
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
  const marker = "Synthetic report text";
  const outcome = await runWorkflow(
    ["patch", "text:Synthetic issue", ...flags],
    {
      onCodex: (_args, output) => {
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

test.each([
  "verified overlap",
  "reported reversion",
  "unreported reversion",
  "unsafe overlap",
  "unreported overlap",
])("rechecks earlier edits on %s", async (kind) => {
  const explicit = !kind.startsWith("unreported");
  const fixed = kind === "verified overlap";
  const f = await patchCheckout(initialPatchFiles, ["high", "high"]);
  let turn = 0;
  let checks = 0;
  const outcome = await runWorkflow(
    ["scan", "--patch", "--fail-on-severity", "high", "--json"],
    {
      ...f,
      onRepositoryCommand: runGitRepositoryCommand,
      onCodex: (...args) => {
        if (args[1]?.command === "verify-fix") {
          checks++;
          return finalVerdict(args[1], [
            kind === "unsafe overlap" ? "still_vulnerable" : "fixed",
            "Checked the final checkout.",
          ]);
        }
        if (++turn === 1) return f.onCodex(...args);
        writeSource(
          f.currentDirectory,
          "src/finding-1.ts",
          kind.endsWith("overlap") ? "second edit\n" : "unsafe\n",
        );
        writeSource(f.currentDirectory, "other.ts", "fixed\n");
        completePatch(args[1], {
          files: explicit ? ["other.ts", "src/finding-1.ts"] : ["other.ts"],
        });
        return 0;
      },
    },
  );
  expect(outcome.exitCode, outcome.stderr).toBe(fixed ? 0 : 2);
  const data = JSON.parse(outcome.stdout);
  const { patches } = data.data ?? data;
  expect(checks).toBe(Number(explicit && kind.endsWith("overlap")));
  expect(patches).toMatchObject([
    { occurrenceId: "occ_1", status: fixed ? "verified" : "failed" },
    { occurrenceId: "occ_2", status: "verified" },
  ]);
  if (fixed)
    expect(patches[0].verification).toBe("Checked the final checkout.");
  else expect(patches[0]).not.toHaveProperty("verification");
});

test.each([
  [130, true],
  [143, true],
  [130, false],
  [2, true],
  [2, false],
] as const)(
  "early exit %i clears only pending verification (overlap: %p)",
  async (exit, overlap) => {
    const f = await patchCheckout(initialPatchFiles, ["high", "high", "high"]);
    let turn = 0;
    const outcome = await runWorkflow(savedPatch, {
      ...f,
      onRepositoryCommand: (...args) => {
        if (exit === 2 && turn === 2 && args[1].includes("--show-toplevel"))
          throw new Error("Next baseline unavailable");
        return runGitRepositoryCommand(...args);
      },
      onCodex: (...args) => {
        if (++turn === 3) return exit;
        if (turn === 1) return f.onCodex(...args);
        const file = overlap ? "src/finding-1.ts" : "unrelated.ts";
        writeSource(
          f.currentDirectory,
          file,
          overlap ? initialPatchFiles[file] : "fixed\n",
        );
        completePatch(args[1], { files: [file] });
        return 0;
      },
    });
    expect(outcome.exitCode, outcome.stderr).toBe(exit);
    if (exit === 2) {
      expect(turn).toBe(2);
      expect(outcome.stderr).toContain("Next baseline unavailable");
    }
    const { patches } = JSON.parse(outcome.stdout);
    expect(patches).toMatchObject([
      { status: overlap ? "failed" : "verified" },
      { status: "verified" },
    ]);
    if (overlap) expect(patches[0]).not.toHaveProperty("verification");
  },
);

test.each(["failed", "blocked"] as const)(
  "rechecks overlapping edits when a third patch is %s",
  async (status) => {
    const f = await patchCheckout(initialPatchFiles, ["high", "high", "high"]);
    let turn = 0;
    const outcome = await runWorkflow(
      ["scan", "--patch", "--fail-on-severity", "high", "--json"],
      {
        ...f,
        onRepositoryCommand: runGitRepositoryCommand,
        onCodex: (...args) => {
          const output = args[1];
          if (output?.command === "verify-fix")
            return finalVerdict(output, ["still_vulnerable", "Fix replaced."]);
          if (++turn === 1) return f.onCodex(...args);
          if (turn === 2) {
            writeSource(
              f.currentDirectory,
              "src/finding-1.ts",
              "second edit\n",
            );
            completePatch(output);
          } else {
            completePatch(output, {
              status,
              reason: "Could not apply the third patch.",
              files: [],
              verification: undefined,
            });
          }
          return 0;
        },
      },
    );
    expect(outcome.exitCode, outcome.stderr).toBe(2);
    const data = JSON.parse(outcome.stdout);
    const { patches } = data.data ?? data;
    expect(patches).toMatchObject([
      { status: "failed", reason: expect.stringContaining("Fix replaced.") },
      { status: "verified" },
      { status },
    ]);
    expect(patches[0]).not.toHaveProperty("verification");
  },
);

test.each(["unsafe replacement\n", "unsafe\n"])(
  "checks the final contents of a verified directory before publication (%j)",
  async (replacement) => {
    const fixtures = await publicationFixtures(initialPatchFiles, [
      "high",
      "high",
    ]);
    let turn = 0;
    let checks = 0;
    const outcome = await runWorkflow([...savedPatch, "--create-pr"], {
      ...fixtures,
      onRepositoryCommand: runGitRepositoryCommand,
      onCodex: async (_args, output) => {
        if (output?.command === "verify-fix") {
          checks++;
          return finalVerdict(output, ["still_vulnerable", "Fix replaced."]);
        }
        const path = "src/finding-1.ts";
        await writeFile(
          join(fixtures.currentDirectory, path),
          ++turn === 1 ? "fixed\n" : replacement,
        );
        completePatch(output, { files: [turn === 1 ? "src" : path] });
        return 0;
      },
    });
    expect(outcome.exitCode, outcome.stderr).toBe(2);
    expect(checks).toBe(replacement === "unsafe\n" ? 0 : 1);
    expect(JSON.parse(outcome.stdout).patches[0].status).toBe("failed");
    expect(fixtures.git("branch", "--show-current")).toBe("main");
  },
);
