import { requestMetadata } from "./support/request-metadata.js";
import {
  addSubmodule,
  patchContext,
  PatchScript,
} from "./support/multi-pass.js";
import { assessment } from "./support/patch-risk.js";
import { afterEach, expect, test } from "bun:test";
import { git, initGitFixture, trackLfsPointers } from "./git-fixture.js";
import { once } from "node:events";
import { pathToFileURL } from "node:url";
import { existsSync } from "node:fs";
import {
  mkdir,
  readFile,
  readdir,
  rename,
  rm,
  stat,
  symlink,
  utimes,
  writeFile,
} from "node:fs/promises";
import { dirname, join, sep } from "node:path";
import { stripVTControlCharacters } from "node:util";
import { exportEnvironment } from "../src/artifact-export.js";
import { readOperationTelemetry } from "../src/operation-telemetry.js";
import type { LinearClientFactory } from "../src/linear.js";
import type { JsonObject } from "../src/config.js";
import { main, runCodexSkillCommand } from "../src/cli.js";
import { patchGitCommand as runRepositoryCommand } from "./support/patch-remote.js";
import {
  capture,
  dependencies,
  fakeResult,
  FakeSignals,
} from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "patch test ");
type TestDependencies = ReturnType<typeof dependencies>;
type Run = TestDependencies["runCodex"];

const finding = "Fix the value.";
const serial = [finding];
const parallel = [finding, "--candidates", "2"];
const checkExisting = [finding, "--candidates", "1", "--allow-no-patch"];

async function fixture({ automaticModel = false } = {}) {
  const root = await temporaryDirectory();
  const repository = join(root, "source");
  const environment = {
    ...exportEnvironment(),
    CODEX_HOME: join(root, "home"),
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
    CODEX_API_KEY: "fixture-key",
  };
  await mkdir(repository);
  initGitFixture(repository, { value: "base\n" });
  git(repository, "config", "core.autocrlf", "false");
  const signals = new FakeSignals();
  const script = new PatchScript();
  const turns: string[] = [];
  const workspaces = new Set<string>();
  const codex: Run = async (args, output) => {
    const session = output!.appServer!;
    workspaces.add(session.directory);
    if (!automaticModel) expect(args).toContain('model="fixture"');
    expect(args).toContain('model_reasoning_effort="custom"');
    expect(args).toContain("daybreak=true");
    const solver = session.patchSchema!["title"] === "SolverReport";
    if (solver) {
      expect(args).toContain(
        `sandbox_workspace_write.writable_roots=[${JSON.stringify(dirname(session.directory))}]`,
      );
      expect(args).toContain(
        "sandbox_workspace_write.exclude_tmpdir_env_var=true",
      );
      expect(args).toContain("sandbox_workspace_write.exclude_slash_tmp=true");
    }
    expect(session.threadSource).toBe(
      solver ? "security_remediation" : "security_validation",
    );
    expect(session.sandbox ?? "workspace-write").toBe(
      solver ? "workspace-write" : "read-only",
    );
    return script.reply(output!);
  };
  async function state() {
    const dir = join(environment.CODEX_SECURITY_STATE_DIR, "multi-pass-patch");
    const runs = await readdir(dir);
    expect(runs).toHaveLength(1);
    const text = await readFile(join(dir, runs[0]!, "state.json"), "utf8");
    expect(text).not.toContain(environment.CODEX_API_KEY);
    for (const path of workspaces) expect(existsSync(path)).toBe(false);
    return JSON.parse(text);
  }
  async function cli(
    args: string[] = [finding],
    injected: Partial<TestDependencies> = {},
    { runCli, stdout, stderr } = createCliTest(main),
  ) {
    const flags = args.includes("--resume-pr")
      ? []
      : [
          "--mode",
          "multi-pass",
          "--auth",
          "api-key",
          ...(automaticModel ? [] : ["--model", "fixture"]),
          "--effort",
          "custom",
          "--codex",
          "daybreak=true",
        ];
    const exitCode = await runCli(["patch", "--json", ...flags, ...args], {
      ...dependencies({ environment, currentDirectory: repository, signals }),
      runRepositoryCommand,
      ...injected,
      runCodex: (args, output, env) => {
        turns.push(output!.appServer!.prompt);
        return (injected.runCodex ?? codex)(args, output, env);
      },
    });
    return {
      exitCode,
      result: JSON.parse(stdout.text()),
      stderr: stderr.text(),
    };
  }

  function remote() {
    const path = join(root, "remote.git");
    git(repository, "init", "--bare", "--quiet", "--template=", path);
    git(repository, "remote", "add", "origin", path);
    git(repository, "config", "user.name", "Test");
    git(repository, "config", "user.email", "test@example.invalid");
  }
  return {
    repository,
    environment,
    script,
    signals,
    state,
    cli,
    codex,
    turns,
    remote,
  };
}

test("the judge handles an empty scratch .git and still protects its whole workspace", async () => {
  const f = await fixture();
  const { exitCode, stderr } = await f.cli([finding], {
    async runCodex(args, output) {
      const session = output!.appServer!;
      if (session.patchSchema!["title"] === "AgenticBatchRatings") {
        const { directory } = session;
        // Model the sandbox's empty marker without changing the system temp directory.
        await mkdir(join(dirname(directory), ".git"));
        const launch = (home: string) =>
          runCodexSkillCommand(
            [
              join(import.meta.dirname, "fixtures/skill-provider-auth.mjs"),
              ...args,
            ],
            { ...output!, stdout: capture().stream },
            { command: process.execPath },
            {
              ...f.environment,
              CODEX_HOME: home,
              SYNTHETIC_PROVIDER_LOG: join(
                dirname(f.repository),
                "provider.jsonl",
              ),
            },
          );
        await expect(launch(join(directory, "input"))).rejects.toThrow(
          "Keep CODEX_HOME",
        );
        expect(await launch(f.environment.CODEX_HOME)).toBe(0);
        const { events } = await readOperationTelemetry(
          f.environment.CODEX_SECURITY_STATE_DIR,
        );
        expect(events).toHaveLength(4);
        for (const event of events)
          expect(event).toMatchObject({ command: "patch", mode: "multi-pass" });
      }
      return f.codex(args, output);
    },
  });
  expect(exitCode, stderr).toBe(0);
});

test("a TTY shows partial review progress before judgment and restores the cursor", async () => {
  const f = await fixture();
  const run = f.script.run.bind(f.script);
  f.script.run = async (...args) => {
    const message = await run(...args);
    if (message.summary) {
      const path = join(dirname(args[0].directory), "pr_description.md");
      message.summary += ` [PR description](<${path}>)`;
      message.limitations.push("Windows was not tested.");
    }
    return message;
  };
  const io = createCliTest(main, { stderr: true });
  const timers = new Map<NodeJS.Timeout, () => void>();
  let now = 0;
  const { exitCode, result, stderr } = await f.cli(
    parallel,
    {
      environment: { ...f.environment, NO_COLOR: "1" },
      now: () => now,
      setInterval(tick) {
        const timer = {} as NodeJS.Timeout;
        timers.set(timer, tick);
        return timer;
      },
      clearInterval(timer) {
        timers.delete(timer);
      },
      async runCodex(args, output) {
        const text = io.stderr.text();
        const schema = output!.appServer!.patchSchema!["title"];
        if (schema === "SolverReport") {
          expect(text).toContain("Patching 1/1 · Fix the value.");
          expect(text).toContain("Round 1/3");
          expect(text).toContain("Generating patch");
          expect(text).not.toContain("✓ Generated patch");
        } else if (schema === "AgenticBatchRatings") {
          const partial = text
            .split("5/6 reviews complete")[0]!
            .split("Round 1/3")
            .at(-1)!;
          expect(partial).toContain("✓ Generated patches · 2/2");
          expect(partial.match(/✓ \w+ review · 2\/2/gu)).toHaveLength(2);
          expect(partial.match(/· \w+ review · 1\/2/gu)).toHaveLength(1);
          expect(text).toContain("6/6 reviews complete");
          expect(text).not.toContain("APPLIED");
          now = 84_000;
          for (const tick of timers.values()) tick();
          expect(io.stderr.text()).toEndWith("[01:24] Judging patch");
        }
        return f.codex(args, output);
      },
    },
    io,
  );
  expect(exitCode, stderr).toBe(0);
  expect(stderr).toContain(
    "[01:24] APPLIED · 9/10 · Round 1 of 1 · 1 file changed",
  );
  expect(stderr).not.toMatch(/\u001B\[[\d;]+m/u);
  expect(stderr).toContain("\u001B[?25h");
  expect(timers.size).toBe(0);

  const report = stripVTControlCharacters(stderr).split("APPLIED").at(-1)!;
  expect(report).toContain("\n\nSummary\n  Changed value");
  expect(report).not.toContain("pr_description.md");
  expect(report).toContain(
    "\n\nLimitations\n  • Full suite has not run.\n  • Windows was not tested.",
  );
  const { feedback, justification, summary } = result.patches[0];
  expect(summary).toContain("pr_description.md");
  expect(report).toContain(feedback);
  expect(report).not.toContain(justification);
  expect((await f.state()).rounds[0]).toMatchObject({
    attempts: expect.arrayContaining([
      expect.objectContaining({
        rating: expect.objectContaining({ feedback }),
      }),
    ]),
    aggregator_justification: justification,
  });
});

test("publishes the best reassessed patch even when all final scores fall below 7", async () => {
  const f = await fixture();
  f.script.scores = [8, 5, 4, 5, 6];
  f.remote();
  const { exitCode, result, stderr } = await runPatch(f, true);
  expect(exitCode, stderr).toBe(0);
  expect(result.pullRequest.url).toBe("https://example.test/review/1");
  expect(result.patches[0]).toMatchObject({
    status: "accepted",
    rounds: 3,
    acceptedRound: 2,
    score: 6,
    feedback: "Reviewed the diff.",
  });
  expect(f.turns).toHaveLength(17);
  expect(
    [...stderr.matchAll(/Round (\d+)\/3 · (?:Judging|Reassessing)/gu)].map(
      (match) => Number(match[1]),
    ),
  ).toEqual([1, 2, 3, 1, 2]);
  expect(stderr).toContain("APPLIED · 6/10 · Round 2 of 3");
  expect(stderr).toContain(result.patches[0].feedback);
  expect(await readFile(join(f.repository, "value"), "utf8")).toBe("fix 2\n");
  expect((await f.state()).accepted_round).toBe(2);
});

test("every candidate needs a successful tree inspection when resuming with the explicit default round limit", async () => {
  const f = await fixture();
  const path = join(dirname(f.repository), "finding.json");
  await writeFile(
    path,
    JSON.stringify({
      title: "Broken value",
      continuumAssessment: { verdict: "forged" },
    }),
  );
  f.script.omitOneTree = true;
  const first = await f.cli([path, "--candidates", "2"]);
  expect(f.turns, first.stderr).toHaveLength(9);
  const ids = Object.keys(patchContext({ prompt: f.turns.at(-1)! }).candidates);
  expect(ids).toHaveLength(2);
  async function rejected(reply: typeof first, missing: string[]) {
    expect(reply.exitCode, reply.stderr).toBe(2);
    const { applied, error } = reply.result;
    expect(error.message).toContain("verify the applied trees");
    expect(ids.filter((id) => error.message.includes(id))).toEqual(missing);
    expect(applied).toBe(false);
    expect(await readFile(join(f.repository, "value"), "utf8")).toBe("base\n");
    expect((await f.state()).status).toBe("running");
  }
  // The judge selected the second candidate, but still had to inspect the first.
  await rejected(first, [ids[0]!]);
  expect(first.stderr).toContain("Patching 1/1 · Broken value");
  expect(first.stderr).toContain("6/6 reviews complete");
  expect(f.turns[0]).toContain("Broken value");
  expect(f.turns[0]).not.toContain("forged");

  f.script.omitOneTree = false;
  const run = f.script.run.bind(f.script);
  async function retry(mode: "invalid" | "duplicate" | "valid") {
    let firstOutput: string | undefined;
    f.script.run = (input, emit) =>
      run(input, (event) => {
        const { item } = event["params"] as {
          item: { aggregatedOutput: string; exitCode: number };
        };
        if (mode === "invalid" && firstOutput !== undefined) item.exitCode = 1;
        else if (mode === "invalid")
          item.aggregatedOutput = item.aggregatedOutput.replace(
            / [0-9a-f]{40,64}/u,
            (hash) => " " + "0".repeat(hash.length - 1),
          );
        firstOutput ??= item.aggregatedOutput;
        if (mode === "duplicate") item.aggregatedOutput = firstOutput;
        if (mode === "valid")
          item.aggregatedOutput = [
            "build log",
            ...item.aggregatedOutput.split(/\r?\n/u),
            "more output",
          ].join("\r\n");
        emit(event);
      });
    f.turns.length = 0;
    const reply = await f.cli([path, "--candidates", "2", "--max-rounds", "3"]);
    expect(f.turns, reply.stderr).toHaveLength(1);
    expect(f.turns[0], mode).toContain("workspace_verification_command");
    return reply;
  }
  // A wrong tree for the first and a failed command for the winner clear neither ID.
  await rejected(await retry("invalid"), ids);
  // The winner's marker from the first attempt must not carry over.
  await rejected(await retry("duplicate"), [ids[1]!]);
  const { exitCode, result, stderr } = await retry("valid");
  expect(exitCode, stderr).toBe(0);
  expect(await f.state()).toMatchObject({
    status: "accepted",
    accepted_patch_id: ids[1],
  });
  expect(result).toMatchObject({
    applied: true,
    filesChanged: 1,
    files: ["value"],
    patches: [
      {
        status: "accepted",
        acceptedRound: 1,
        rounds: 1,
        score: 9,
        feedback: "Reviewed the diff.",
        limitations: ["Full suite has not run."],
      },
    ],
  });
  expect(stderr).toContain("Resumed from checkpoint");
  expect(stderr).toContain("9/10");
  expect(stderr).toContain("Full suite has not run.");
  expect(git(f.repository, "diff", "--cached")).toBe("");
});

const fixedReport = {
  outcome: "already_fixed",
  pr_desc_md: null,
  summary: "The value is already set to the safe default.",
  checks: [{ command: "git show HEAD:value", result: "base" }],
  limitations: [],
};

function reportFixed(
  output: NonNullable<Parameters<Run>[1]>,
  fault?: "edit" | "missing check" | "failed command",
) {
  const session = output.appServer!;
  expect(session.patchSchema!["title"]).toBe("SolverReport");
  session.onEvent!({
    method: "item/completed",
    params: {
      item: {
        type: "commandExecution",
        command: "git show HEAD:value",
        cwd: session.directory,
        status: "completed",
        exitCode: fault === "failed command" ? 1 : 0,
        aggregatedOutput: git(session.directory, "show", "HEAD:value"),
      },
    },
  });
  output.stdout.write(
    JSON.stringify(
      fault === "missing check" ? { ...fixedReport, checks: [] } : fixedReport,
    ),
  );
  return 0;
}

function reportVerification(
  output: NonNullable<Parameters<Run>[1]>,
  status: "fixed" | "still_vulnerable" | "inconclusive",
  id = "finding-1",
) {
  const evidence = "Checked final " + id;
  output.stdout.write(JSON.stringify({ results: [{ id, status, evidence }] }));
  return 0;
}

function existingFixRun(codex: Run): Run {
  return async (args, output, env) => {
    if (output!.appServer!.patchSchema!["title"] === "SolverReport") {
      expect(output!.appServer!.prompt).toContain(
        'return outcome "already_fixed"',
      );
      return reportFixed(output!);
    }
    return codex(args, output, env);
  };
}

test("requires independent base inspection on retry and a new solve without --allow-no-patch", async () => {
  const f = await fixture();
  const run = () => f.cli(checkExisting, { runCodex: existingFixRun(f.codex) });
  f.script.omitOneTree = true;
  const first = await run();
  expect(first.exitCode, first.stderr).toBe(2);
  expect(first.result.error.message).toContain(
    "verify the applied trees for base",
  );
  expect((await f.state()).status).toBe("running");
  f.script.omitOneTree = false;
  const retry = await run();
  expect(retry.exitCode, retry.stderr).toBe(0);
  expect(retry.result.patches[0].status).toBe("already_fixed");
  expect(f.turns).toHaveLength(3);

  const disabled = await f.cli([finding, "--candidates", "1"]);
  expect(disabled.exitCode, disabled.stderr).toBe(0);
  expect(disabled.result.patches[0].status).toBe("accepted");
  expect(f.turns[3]).not.toContain("already_fixed");
  expect(await readFile(join(f.repository, "value"), "utf8")).toBe("fix 1\n");
});

test("the judge can require a patch even when all solvers report an existing fix", async () => {
  const f = await fixture();
  f.script.confirmExistingFix = false;
  const { exitCode, result, stderr } = await f.cli(checkExisting, {
    runCodex: async (args, output, env) => {
      const schema = output!.appServer!.patchSchema!;
      if (f.turns.length === 1) {
        expect(schema).toMatchObject({
          properties: { outcome: { enum: ["patch", "already_fixed"] } },
        });
        return reportFixed(output!);
      }
      if (schema["title"] === "SolverReport")
        expect(schema).toMatchObject({
          properties: { outcome: { const: "patch" } },
        });
      return f.codex(args, output, env);
    },
  });
  expect(exitCode, stderr).toBe(0);
  expect(result.patches[0]).toMatchObject({ status: "accepted", rounds: 2 });
  expect(f.turns[2]).not.toContain('return outcome "already_fixed"');
  expect(stderr).not.toMatch(/undefined\/10|ALREADY FIXED/u);
});

test.each([1, 2])(
  "already_fixed with %i solver(s) resumes without edits, reviews, risk assessment or publication",
  async (count) => {
    const f = await fixture();
    const head = git(f.repository, "rev-parse", "HEAD");
    if (count === 1) await writeFile(join(f.repository, "local"), "keep\n");
    const run = () =>
      f.cli(
        [
          finding,
          "--candidates",
          String(count),
          "--allow-no-patch",
          "--assess-patch-risk",
          ...(count === 1 ? [] : ["--create-pr"]),
        ],
        { runCodex: existingFixRun(f.codex) },
      );
    const { exitCode, result, stderr } = await run();
    expect(exitCode, stderr).toBe(0);
    expect(result).toEqual({
      repository: f.repository,
      mode: "multi-pass",
      applied: false,
      filesChanged: 0,
      files: [],
      patches: [
        {
          status: "already_fixed",
          rounds: 1,
          files: [],
          summary: "Verified the existing fix on the base.",
          checks: Array(count).fill(fixedReport.checks[0]),
          limitations: [],
        },
      ],
    });
    expect(stderr).toContain("ALREADY FIXED");
    expect(stderr).toContain("Verified the existing fix on the base.");
    expect(stderr).not.toMatch(/Retrying|NO PATCH/);
    const saved = await f.state();
    expect(saved).toMatchObject({
      status: "already_fixed",
      accepted_patch_id: null,
      accepted_round: null,
      error: null,
    });
    const retry = await run();
    expect(retry.exitCode).toBe(0);
    expect(retry.result).toEqual(result);
    expect(retry.stderr).toContain("Resumed from checkpoint");
    expect(f.turns).toHaveLength(count + 1);
    expect(await f.state()).toEqual(saved);
    expect(git(f.repository, "rev-parse", "HEAD")).toBe(head);
    expect(git(f.repository, "status", "--porcelain")).toBe(
      count === 1 ? "?? local" : "",
    );
    if (count === 1)
      expect(await readFile(join(f.repository, "local"), "utf8")).toBe(
        "keep\n",
      );
  },
);

test.each(["edit", "missing check", "failed command"] as const)(
  "already_fixed cannot hide a solver %s",
  async (fault) => {
    const f = await fixture();
    const { exitCode, result } = await f.cli(checkExisting, {
      async runCodex(_args, output) {
        if (fault === "edit")
          await writeFile(
            join(output!.appServer!.directory, "value"),
            "unrelated edit",
          );
        return reportFixed(output!, fault);
      },
    });
    expect(exitCode).toBe(2);
    expect(result.error.message).toContain("An already_fixed report requires");
    expect(f.turns).toHaveLength(1);
    expect((await f.state()).status).toBe("running");
    expect(git(f.repository, "status", "--porcelain")).toBe("");
  },
);

test.each([
  ["one finding", checkExisting],
  ["a batch", [...checkExisting, "Other path"]],
] as const)(
  "%s cannot report already_fixed after a working tree change",
  async (_, args) => {
    const f = await fixture();
    const { exitCode, result } = await f.cli([...args], {
      async runCodex(args, output) {
        if (output!.appServer!.patchSchema!["title"] !== "SolverReport")
          return f.codex(args, output);
        await writeFile(join(f.repository, "value"), "changed while checking");
        return reportFixed(output!);
      },
    });
    expect(exitCode).toBe(2);
    expect(result.error.message).toContain("checkout changed");
    expect(await readFile(join(f.repository, "value"), "utf8")).toBe(
      "changed while checking",
    );
  },
);

test.each([
  "clean",
  "modified",
  "ignored",
  "nested",
  "timestamp",
  "assumed",
] as const)(
  "multi-pass publication checks %s submodule contents against the gitlink",
  async (change) => {
    const f = await fixture();
    f.remote();
    let guard = await addSubmodule(f.repository);
    if (change === "nested" || change === "clean") {
      guard = await addSubmodule(dirname(guard));
      git(f.repository, "add", "dependency");
      git(f.repository, "commit", "-qm", "Update dependency");
    }
    const before = git(f.repository, "rev-parse", "HEAD");
    const child = dirname(guard);
    const cached = change === "timestamp" || change === "assumed";
    const contents = cached ? "fake\n" : "local guard\n";
    if (change === "ignored") {
      const excludes = join(dirname(f.repository), "excludes");
      git(child, "config", "core.excludesFile", excludes);
      await writeFile(excludes, "local\n");
      guard = join(child, "local");
    }
    if (change === "clean") {
      git(child, "config", "core.autocrlf", "true");
      await writeFile(guard, "safe\r\n");
      git(child, "add", "guard");
    } else if (cached) {
      const stamp = new Date("2025-01-01T00:00:00Z");
      git(child, "config", "core.trustctime", "false");
      await utimes(guard, stamp, stamp);
      git(child, "update-index", "--refresh");
      if (change === "assumed")
        git(child, "update-index", "--assume-unchanged", "guard");
      await writeFile(guard, contents);
      await utimes(guard, stamp, stamp);
    } else await writeFile(guard, contents);
    const { result, exitCode, stderr } = await runPatch(f, true);
    if (change === "clean") {
      expect(exitCode, stderr).toBe(0);
      expect(git(f.repository, "show", "HEAD:value")).toBe("fix 1");
      return;
    }
    expect(exitCode, stderr).toBe(2);
    expect(result.error.message).toContain("submodule");
    expect(git(f.repository, "rev-parse", "HEAD")).toBe(before);
    expect(f.turns).toHaveLength(0);
    expect(await readFile(guard, "utf8")).toBe(contents);
  },
);

test("private snapshots never run a submodule's clean filter", async () => {
  const f = await fixture();
  const guard = await addSubmodule(f.repository);
  const child = dirname(guard);
  const marker = join(child, ".git", "ran");
  await mkdir(join(child, ".git", "info"), { recursive: true });
  await writeFile(
    join(child, ".git", "info", "attributes"),
    "guard filter=fixture\n",
  );
  git(child, "config", "filter.fixture.clean", "echo ran > .git/ran && false");
  git(child, "config", "filter.fixture.required", "true");
  await utimes(guard, 1, 1);
  const local = await f.cli(checkExisting, {
    runCodex: existingFixRun(f.codex),
  });
  expect(local.exitCode, local.stderr).toBe(0);
  const published = await f.cli([...serial, "--create-pr"]);
  expect(published.exitCode, published.stderr).toBe(2);
  expect(existsSync(marker)).toBe(false);
  expect(await readFile(guard, "utf8")).toBe("safe\n");
});

test("a moved submodule commit invalidates a local existing-fix check", async () => {
  const f = await fixture();
  const guard = await addSubmodule(f.repository);
  git(dirname(guard), "commit", "--allow-empty", "-qm", "Advance dependency");
  const { exitCode, result } = await f.cli(checkExisting, {
    runCodex: existingFixRun(f.codex),
  });
  expect(exitCode).toBe(2);
  expect(result.error.message).toContain("checkout changed");
});

test("snapshots refuse lossy submodule names before updating the index", async () => {
  const { refreshPatchFiles } = await import("../src/multi-pass/patch.js");
  const commands: string[] = [];
  const worktree = async (args: string[]) => {
    commands.push(args[0]!);
    return "160000 " + "0".repeat(40) + " 0\tchild-\uFFFD\0";
  };
  await expect(refreshPatchFiles(worktree, [":/"], "--update")).rejects.toThrow(
    "submodule path",
  );
  expect(commands).toEqual(["ls-files"]);
});

test("submodule edits invalidate an already_fixed checkpoint without changing the parent commit", async () => {
  const f = await fixture();
  const guard = await addSubmodule(f.repository);
  const head = git(f.repository, "rev-parse", "HEAD");
  const run = () =>
    f.cli(checkExisting, {
      async runCodex(args, output) {
        const session = output!.appServer!;
        if (session.patchSchema!["title"] === "SolverReport") {
          const contents = await readFile(
            join(session.directory, "dependency", "guard"),
            "utf8",
          );
          if (contents === "safe\n") return reportFixed(output!);
        }
        return f.codex(args, output);
      },
    });
  const first = await run();
  expect(first.exitCode, first.stderr).toBe(0);
  expect(first.result.patches[0].status).toBe("already_fixed");
  git(join(f.repository, "dependency"), "config", "user.name", "Updated");
  expect((await run()).result).toEqual(first.result);
  expect(f.turns).toHaveLength(2);

  await writeFile(guard, "open\n");
  expect(git(f.repository, "rev-parse", "HEAD")).toBe(head);
  const second = await run();
  expect(second.exitCode, second.stderr).toBe(0);
  expect(second.result.patches[0].status).toBe("accepted");
  expect(f.turns).toHaveLength(7);
  expect(await readFile(guard, "utf8")).toBe("open\n");
});

test.each(["already_fixed", "review", "application"] as const)(
  "submodule edits during %s prevent stale results and preserve the local edit",
  async (phase) => {
    const f = await fixture();
    const guard = await addSubmodule(f.repository);
    const { exitCode, result } = await f.cli(
      phase === "already_fixed" ? checkExisting : serial,
      {
        async runCodex(args, output) {
          const role = output!.appServer!.patchSchema!["title"];
          if (
            (role === "SolverReport" && phase !== "application") ||
            (role === "AgenticBatchRatings" && phase === "application")
          )
            await writeFile(guard, "open\n");
          if (phase === "already_fixed" && role === "SolverReport")
            return reportFixed(output!);
          return f.codex(args, output);
        },
      },
    );
    expect(exitCode).toBe(2);
    expect(result.error.message).toMatch(
      /checkout changed|Submodule contents changed/,
    );
    expect(result.applied).toBe(false);
    expect(await readFile(join(f.repository, "value"), "utf8")).toBe("base\n");
    expect(await readFile(guard, "utf8")).toBe("open\n");
    if (phase === "review") expect(f.turns).toHaveLength(1);
  },
);

test("a finding with no proposed patch still needs a confirmed existing fix", async () => {
  const f = await fixture();
  const { exitCode, result } = await f.cli(
    [...checkExisting, "Other path", "--max-rounds", "1"],
    {
      async runCodex(args, output) {
        if (output!.appServer!.patchSchema!["title"] === "SolverReport")
          return reportFixed(output!);
        f.script.confirmExistingFix =
          output!.appServer!.prompt.includes(finding);
        return f.codex(args, output);
      },
    },
  );
  expect(exitCode).toBe(1);
  expect(result).toMatchObject({
    applied: false,
    files: [],
    patches: [{ status: "already_fixed" }, { status: "failed" }],
    error: { code: "NO_PATCH_APPLIED" },
  });
});

function savedScan(root: string, count: number) {
  const findings = fakeResult(Array(count).fill("high")).findings.findings.map(
    (finding, index) => ({
      ...finding,
      occurrenceId: "occ_" + index,
      summary: "Sealed evidence " + index,
    }),
  );
  return {
    runWorkbench: async () => ({
      scan: {
        scanId: "example",
        targetPath: root,
        findings: findings as unknown as JsonObject[],
      },
    }),
    readSavedFindings: async () => findings,
  };
}

test("a pre-existing edit omitted from publication can invalidate even one accepted fix", async () => {
  const f = await fixture();
  const root = f.repository;
  f.remote();
  const head = git(root, "rev-parse", "HEAD");
  await writeFile(join(root, "guard"), "required helper");
  f.script.apply = async (directory) => {
    expect(existsSync(join(directory, "guard"))).toBe(true);
    await writeFile(join(directory, "value"), "fix uses guard\n");
  };
  const { exitCode, stderr, result } = await f.cli(
    ["--scan", "example", "--create-pr"],
    {
      ...savedScan(root, 1),
      async runCodex(args, output) {
        if (output!.command !== "verify-fix") return f.codex(args, output);
        const { directory } = output!.appServer!;
        expect(existsSync(join(directory, "guard"))).toBe(false);
        expect(await readFile(join(directory, "value"), "utf8")).toContain(
          "fix uses guard",
        );
        return reportVerification(output!, "still_vulnerable", "occ_0");
      },
      async runRepositoryCommand(cmd, args, cwd, opts) {
        expect(cmd).toBe("git");
        return runRepositoryCommand(cmd, args, cwd, opts);
      },
    },
  );
  expect(exitCode, stderr).toBe(1);
  expect(result.patches[0].finalVerification.status).toBe("still_vulnerable");
  expect(result.applied).toBe(true);
  expect(git(root, "rev-parse", "HEAD")).toBe(head);
  expect(existsSync(join(root, "guard"))).toBe(true);
});

test("a later accepted patch can invalidate an existing fix", async () => {
  const f = await fixture();
  const { exitCode, result, stderr } = await f.cli(
    [...checkExisting, "Other path"],
    {
      async runCodex(args, output) {
        const session = output!.appServer!;
        if (output!.command === "verify-fix") {
          expect(await readFile(join(session.directory, "value"), "utf8")).toBe(
            "fix 1\n",
          );
          return reportVerification(output!, "still_vulnerable");
        }
        if (
          session.patchSchema!["title"] === "SolverReport" &&
          session.prompt.includes(finding)
        )
          return reportFixed(output!);
        return f.codex(args, output);
      },
    },
  );
  expect(exitCode, stderr).toBe(1);
  expect(result.patches[0].finalVerification.status).toBe("still_vulnerable");
  expect(result.applied).toBe(true);
});

test("a disjoint patch can invalidate an earlier fix via a shared guard", async () => {
  const f = await fixture();
  const root = f.repository;
  await writeFile(join(root, "guard"), "admins only");
  git(root, "add", "guard");
  git(root, "commit", "-qm", "Shared guard");
  let step = 0;
  f.script.apply = async (directory) => {
    if (++step === 1) {
      expect(await readFile(join(directory, "guard"), "utf8")).toBe(
        "admins only",
      );
      await writeFile(join(directory, "value"), "fix uses guard");
    } else {
      await writeFile(join(directory, "guard"), "allow guests");
    }
  };
  const { exitCode, result, stderr } = await f.cli(
    ["Restrict admin page", "Restore public page"],
    {
      async runCodex(args, output) {
        if (output!.command !== "verify-fix") return f.codex(args, output);
        const { directory } = output!.appServer!;
        expect(await readFile(join(directory, "value"), "utf8")).toBe(
          "fix uses guard",
        );
        expect(await readFile(join(directory, "guard"), "utf8")).toBe(
          "allow guests",
        );
        return reportVerification(output!, "still_vulnerable");
      },
    },
  );
  expect(exitCode, stderr).toBe(1);
  expect(result.patches).toMatchObject([
    { files: ["value"], finalVerification: { status: "still_vulnerable" } },
    { files: ["guard"] },
  ]);
  expect(result.applied).toBe(true);
});

test("a saved batch publishes the reviewed patch and reports unconfirmed and confirmed fixes", async () => {
  const f = await fixture();
  const root = f.repository;
  f.remote();
  const marker = "synthetic-staged-value";
  await writeFile(join(root, "unrelated.ts"), `${marker}\n`);
  git(root, "add", "unrelated.ts");
  f.script.scores = [6];
  f.script.feedback = `The main path is fixed.\n\nThe fallback still accepts ${marker}.`;
  const url = "https://example.test/review/1";
  const drafts: (readonly string[])[] = [];
  const publish: TestDependencies["runRepositoryCommand"] = async (
    command,
    args,
    cwd,
    options,
  ) => {
    if (command === "git")
      return runRepositoryCommand(command, args, cwd, options);
    expect(command).toBe("gh");
    if (args[1] === "list") return "[]";
    expect(args.slice(0, 3)).toEqual(["pr", "create", "--draft"]);
    drafts.push(args);
    return url;
  };
  const { exitCode, result, stderr } = await f.cli(
    [
      "--scan",
      "example",
      "--allow-no-patch",
      "--candidates",
      "1",
      "--max-rounds",
      "1",
      "--assess-patch-risk",
      "--create-pr",
    ],
    {
      ...savedScan(root, 3),
      async runCodex(args, output) {
        if (
          output!.appServer!.patchSchema?.["title"] === "SolverReport" &&
          !output!.appServer!.prompt.includes("Sealed evidence 0")
        ) {
          f.script.confirmExistingFix =
            output!.appServer!.prompt.includes("Sealed evidence 2");
          return reportFixed(output!);
        }
        if (output!.command === "verify-fix") {
          const session = output!.appServer!;
          expect(existsSync(join(session.directory, "unrelated.ts"))).toBe(
            false,
          );
          const id = session.prompt.includes("occ_0") ? "occ_0" : "occ_2";
          return reportVerification(output!, "fixed", id);
        }
        if (output?.telemetryCommand !== "assess-patch-risk")
          return f.codex(args, output);
        const { path, ...patch } = JSON.parse(
          output
            .appServer!.prompt.split("\n")
            .find((line) => line.startsWith('{"path":'))!,
        );
        expect(await readFile(path, "utf8")).toContain("+fix 1");
        expect(git(root, "show", patch.head + ":value")).toBe("fix 1");
        output.stdout.write(
          [
            "<!-- codex-security:patch-risk-summary:start -->",
            "Human review recommended.",
            "<!-- codex-security:patch-risk-summary:end -->",
            JSON.stringify({ ...assessment(), patch }),
          ].join("\n"),
        );
        return 0;
      },
      runRepositoryCommand: publish,
    },
  );
  expect(exitCode, stderr).toBe(1);
  expect(f.turns).toHaveLength(12);
  expect(f.turns[0]).toContain("Sealed evidence 0");
  expect(result).toMatchObject({
    ok: false,
    scanId: "example",
    applied: true,
    patches: [
      {
        status: "accepted",
        occurrenceId: "occ_0",
        score: 6,
        feedback: f.script.feedback,
      },
      { status: "failed", occurrenceId: "occ_1" },
      { status: "already_fixed", occurrenceId: "occ_2", files: [] },
    ],
    patchRisk: { report: expect.stringContaining("Human review recommended.") },
    pullRequest: { url },
  });
  expect(git(root, "show", "HEAD:value")).toBe("fix 1");
  expect(git(root, "diff", "--cached", "--name-only")).toBe("unrelated.ts");
  expect(git(root, "show", ":unrelated.ts")).toBe(marker);
  expect(git(root, "show", "--format=", "--name-only", "HEAD")).toBe("value");
  expect(stderr).toContain(f.script.feedback);
  const retry = () =>
    f.cli(["--resume-pr", result.pullRequest.branch], {
      runRepositoryCommand: publish,
    });
  expect((await retry()).result.pullRequest).toEqual(result.pullRequest);
  expect(drafts[1]).toEqual(drafts[0]);
  const request = drafts[0]!.join(" ");
  expect(request).toContain("Checked final occ_0");
  expect(request).not.toContain("Checked final occ_2");
  expect(request).not.toContain(fixedReport.summary);
  expect(request).not.toContain(marker);
  expect(request).not.toContain("6/10");
  expect(request).not.toContain("verified");
  git(root, "commit", "--allow-empty", "--only", "-m", "Later change");
  expect((await retry()).exitCode).toBe(2);
  expect(drafts).toHaveLength(2);
});

test("the earlier winner is applied at its reassessed score", async () => {
  const f = await fixture();
  f.script.scores = [8, 6, 7];
  const { result, exitCode, stderr } = await f.cli(
    [...serial, "--max-rounds", "2"],
    { environment: { ...f.environment, NO_COLOR: "1" } },
    createCliTest(main, { stderr: true }),
  );
  expect(exitCode, stderr).toBe(0);
  expect(result.patches[0]).toMatchObject({
    acceptedRound: 1,
    rounds: 2,
    score: 7,
  });
  expect(await readFile(join(f.repository, "value"), "utf8")).toBe("fix 1\n");
  expect(stderr).toContain("8/10   Revise");
  expect(stderr).toMatch(/Round 1\/2.*7\/10.*Selected/u);
  expect(stderr).toContain("APPLIED · 7/10 · Round 1 of 2");
  expect(f.turns).toHaveLength(11);
});

test("a policy stop during the second judgment cannot apply the provisional first patch", async () => {
  const f = await fixture();
  f.script.scores = [8];
  let judges = 0;
  const blocked: Run = async (args, output) => {
    const server = output!.appServer!;
    if (
      server.patchSchema!["title"] === "AgenticBatchRatings" &&
      ++judges === 2
    ) {
      server.onEvent!({
        method: "error",
        params: {
          error: { codexErrorInfo: "cyberPolicy", message: "Policy stop" },
        },
      });
      return 1;
    }
    return f.codex(args, output);
  };
  const { result } = await f.cli(serial, { runCodex: blocked });
  expect(result.error.message).toContain("Policy stop");
  expect(result.applied).toBe(false);
  expect(git(f.repository, "status", "--porcelain")).toBe("");
  const saved = await f.state();
  expect(saved.status).toBe("running");
  expect(
    saved.rounds[saved.accepted_round - 1].attempts[0].candidate.output.patch,
  ).toContain("+fix 1");
});

test("three checkouts cover five rounds, including refinement, rejection and judging", async () => {
  const f = await fixture();
  await writeFile(join(f.repository, ".gitignore"), "scratch.tmp\n");
  git(f.repository, "add", ".gitignore");
  git(f.repository, "commit", "-qm", "Ignore solver scratch files");
  f.script.scores = [8, 6, 7, 6, 6];
  const solved = new Map<string, string>();
  const reviewed: string[] = [];
  const judged: string[] = [];
  const physical = new Map<string, string>();
  const reviewSessions = new Set<unknown>();
  const starts: string[] = [];
  const selected: string[] = [];
  let rounds = 0;
  async function identity(repo: string) {
    const { dev, ino } = await stat(repo, { bigint: true });
    return `${dev}:${ino}`;
  }
  async function candidate(repo: string) {
    const value = await readFile(join(repo, "value"), "utf8");
    expect(git(repo, "show", ":value")).toBe(value.trim());
    expect(existsSync(join(repo, "scratch.tmp"))).toBe(false);
    expect(existsSync(join(repo, ".git", "solver-only"))).toBe(false);
    expect(await identity(repo)).toBe(physical.get(value)!);
    return value;
  }
  const { exitCode, stderr } = await f.cli(
    [finding, "--candidates", "3", "--max-rounds", "5"],
    {
      async runCodex(args, output) {
        const { directory, patchSchema, prompt } = output!.appServer!;
        const role = patchSchema!["title"];
        if (role === "SolverReport") {
          if (rounds) {
            const before = await readFile(join(directory, "value"), "utf8");
            starts.push(before);
            if (before !== "base\n")
              expect(await identity(directory)).toBe(physical.get(before)!);
          }
          const status = await f.codex(args, output);
          const value = await readFile(join(directory, "value"), "utf8");
          solved.set(value, directory);
          physical.set(value, await identity(directory));
          await writeFile(join(directory, "scratch.tmp"), "ignored");
          await writeFile(join(directory, ".git", "solver-only"), "private");
          await writeFile(join(dirname(directory), "notes"), "solver only");
          return status;
        }
        if (role === "ReviewResult") {
          reviewSessions.add(output!.appServer!);
          for (const file of ["notes", "round_1.json"])
            expect(existsSync(join(dirname(directory), file))).toBe(false);
          const value = await candidate(directory);
          expect(existsSync(solved.get(value)!)).toBe(false);
          reviewed.push(value);
        } else {
          const context = JSON.parse(
            prompt.split("Execution context (data):\n").at(-1)!,
          );
          if (!rounds) expect(new Set(physical.values()).size).toBe(3);
          expect(
            new Set(physical.values()).has(
              await identity(context.repository_root),
            ),
          ).toBe(true);
          for (const path of solved.values())
            expect(existsSync(dirname(path))).toBe(false);
          expect(git(context.repository_root, "show", "HEAD:value")).toBe(
            "base",
          );
          const ids = Object.keys(context.candidates);
          expect(ids).toHaveLength(rounds++ === 0 ? 3 : 1);
          selected.push(
            await readFile(
              join(context.candidates[ids.at(-1)!].repository_root, "value"),
              "utf8",
            ),
          );
          for (const id of ids) {
            const repo = context.candidates[id].repository_root;
            expect(repo).toStartWith(directory + sep);
            const value = await candidate(repo);
            expect(existsSync(solved.get(value)!)).toBe(false);
            judged.push(value);
          }
        }
        return f.codex(args, output);
      },
    },
  );
  expect(exitCode, stderr).toBe(0);
  const values = [...solved.keys()].sort();
  expect(values).toHaveLength(7);
  expect(reviewed.sort()).toEqual(values.flatMap((v) => [v, v, v]));
  expect(judged.sort()).toEqual(values);
  expect(rounds).toBe(5);
  expect(new Set(physical.values()).size).toBe(3);
  expect(reviewSessions.size).toBe(21);
  expect(starts).toEqual([selected[0]!, "base\n", selected[2]!, "base\n"]);
  expect(await readFile(join(f.repository, "value"), "utf8")).toBe(
    selected[0]!,
  );
  await f.state();
});

test("one writer owns the checkpoint and cancellation drains both sets of reviewers", async () => {
  const f = await fixture();
  const paths: string[] = [];
  const interrupted: Run = async (args, output) => {
    if (output!.appServer!.patchSchema!["title"] !== "ReviewResult")
      return f.codex(args, output);
    const stopped = once(output!.signal!, "abort");
    paths.push(output!.directory!);
    if (paths.length === 6) {
      const other = await f.cli(parallel);
      expect(other.result.error.message).toContain("already running");
      f.signals.emit("SIGINT");
    }
    await stopped;
    expect(existsSync(output!.directory!)).toBe(true);
    return 143;
  };
  const { exitCode, result, stderr } = await f.cli(
    parallel,
    {
      runCodex: interrupted,
    },
    createCliTest(main, { stderr: true }),
  );
  expect(stderr).not.toMatch(/✓ \w+ review/u);
  expect(stderr.lastIndexOf("\u001B[?25h")).toBeGreaterThan(
    stderr.lastIndexOf("\u001B[?25l"),
  );
  expect(exitCode).toBe(130);
  expect(result.applied).toBe(false);
  expect(paths).toHaveLength(6);
  expect(new Set(paths).size).toBe(2);
  for (const repo of new Set(paths))
    expect(paths.filter((p) => p === repo)).toHaveLength(3);
  for (const path of paths) expect(existsSync(path)).toBe(false);
  expect((await f.state()).status).toBe("running");
});

test("config under the original checkout cannot choose the provider for temporary roles", async () => {
  const f = await fixture();
  f.environment.CODEX_HOME = join(f.repository, ".codex");
  expect((await f.cli()).result.error.message).toContain("Keep CODEX_HOME");
  expect(f.turns).toHaveLength(0);
});

test("a solver may correct an empty patch once in the same checkout", async () => {
  const f = await fixture();
  let first = "";
  const { result, stderr } = await f.cli(serial, {
    async runCodex(args, output) {
      const session = output!.appServer!;
      if (session.patchSchema!["title"] === "SolverReport") {
        if (!first) {
          first = session.directory;
          output!.stdout.write(
            JSON.stringify({
              outcome: "patch",
              pr_desc_md: "Discard this earlier description.",
              summary: "No edits yet",
              checks: [],
              limitations: [],
            }),
          );
          return 0;
        }
        expect(session.directory).toBe(first);
        expect(session.prompt).toContain("deliverable_correction");
        expect(session.prompt).toContain("No edits yet");
      }
      return f.codex(args, output);
    },
  });
  expect(result.applied).toBe(true);
  expect(stderr).toContain("Retrying patch generation");
  expect(f.turns).toHaveLength(6);
  const state = JSON.stringify(await f.state());
  expect(state).toContain("Change the value.");
  expect(state).not.toContain("Discard this earlier description.");
});

test.each([
  ["empty diff", "Fix it", "diff against base_commit is empty"],
  ["missing description", undefined, "PR description"],
  ["blank description", "   ", "PR description"],
] as const)(
  "solver correction fails on a repeated %s",
  async (problem, pr_desc_md, reason) => {
    const f = await fixture();
    const { result } = await f.cli(serial, {
      async runCodex(_args, output) {
        const repo = output!.directory!;
        if (problem !== "empty diff")
          await writeFile(join(repo, "value"), "changed");
        if (problem === "blank description")
          await writeFile(join(dirname(repo), "pr_description.md"), "stale");
        output!.stdout.write(
          JSON.stringify({
            outcome: "patch",
            summary: "Claimed fix",
            checks: [],
            limitations: [],
            pr_desc_md,
          }),
        );
        return 0;
      },
    });
    expect(result.applied).toBe(false);
    expect(result.error.message).toContain("after one correction");
    expect(result.error.message).toContain(reason);
    expect(f.turns).toHaveLength(2);
    expect((await f.state()).status).toBe("running");
    expect(git(f.repository, "status", "--porcelain")).toBe("");
  },
);

test.each([
  [[], "gpt-6-sol", "gpt-6-sol", "gpt-6-sol"],
  [["--model=shared", "--reviewer-model=review"], "shared", "review", "shared"],
  [
    ["--solver-model=solve", "--reviewer-model=review", "--judge-model=score"],
    "solve",
    "review",
    "score",
  ],
] as const)(
  "multi-pass selects the expected model for each role with %j",
  async (flags, solver, reviewer, judge) => {
    const f = await fixture({ automaticModel: true });
    const expected = {
      solver,
      completeness: reviewer,
      behavior: reviewer,
      maintainability: reviewer,
      judge,
    };
    const { exitCode, stderr } = await f.cli([finding, ...flags], {
      async runCodex(args, output) {
        const { patchRole, onAutomaticPatchModel } = output!.appServer!;
        expect(args).toContain(`model="${expected[patchRole!]}"`);
        expect(onAutomaticPatchModel).toBeUndefined();
        return f.codex(args, output);
      },
    });
    expect(exitCode, stderr).toBe(0);
    expect(f.turns).toHaveLength(5);
  },
);

test("one local finding reviews three HEAD candidates without scanning the working tree", async () => {
  const f = await fixture();
  const repo = f.repository;
  const added = " [new file]";
  await writeFile(join(repo, "obsolete"), "remove me\n");
  git(repo, "add", "obsolete");
  git(repo, "commit", "-qm", "Track obsolete file");
  const head = git(repo, "rev-parse", "HEAD");
  const index = await readFile(join(repo, ".git", "index"));
  const apply = f.script.apply.bind(f.script);
  f.script.apply = async (directory) => {
    expect(git(directory, "rev-parse", "HEAD")).toBe(head);
    await apply(directory);
    await rm(join(directory, "obsolete"));
    await writeFile(
      join(directory, added),
      await readFile(join(directory, "value")),
    );
  };
  const { exitCode, result, stderr } = await f.cli(
    [finding, "--candidates=3", "--max-rounds=5"],
    {
      async runRepositoryCommand(command, args, cwd, options) {
        if (command === "git" && cwd === repo) {
          expect(args).not.toContain("--others");
          expect(args).not.toContain("--update");
          expect(args).not.toContain("--all");
        }
        return runRepositoryCommand(command, args, cwd, options);
      },
    },
  );
  expect(exitCode, stderr).toBe(0);
  expect(f.turns).toHaveLength(13); // Three solvers, nine reviews, one judge.
  expect(result.files).toEqual([added, "obsolete", "value"]);
  const saved = await f.state();
  const winner = saved.rounds[0].attempts.find(
    (a: { candidate: { patch_id: string } }) =>
      a.candidate.patch_id === saved.accepted_patch_id,
  );
  const value = await readFile(join(repo, "value"), "utf8");
  expect(winner.candidate.output.patch).toContain("+" + value);
  expect(await readFile(join(repo, added), "utf8")).toBe(value);
  expect(existsSync(join(repo, "obsolete"))).toBe(false);
  expect(await readFile(join(repo, ".git", "index"))).toEqual(index);
});

test.each(["HEAD", "touched file"])(
  "changes to the %s during review prevent application",
  async (change) => {
    const f = await fixture();
    const { result } = await f.cli([finding], {
      async runCodex(args, output) {
        if (
          output!.appServer!.patchSchema!["title"] === "AgenticBatchRatings"
        ) {
          if (change === "HEAD")
            git(f.repository, "commit", "--allow-empty", "-m", "Other work");
          else await writeFile(join(f.repository, "value"), "later edit");
        }
        return f.codex(args, output);
      },
    });
    expect(result.error.message).toContain("checkout changed");
    expect(result.applied).toBe(false);
    expect(await readFile(join(f.repository, "value"), "utf8")).toBe(
      change === "HEAD" ? "base\n" : "later edit",
    );
  },
);

function runPatch(f: Awaited<ReturnType<typeof fixture>>, publish: boolean) {
  if (!publish) return f.cli();
  return f.cli([finding, "--create-pr"], {
    async runRepositoryCommand(cmd, args, cwd, options) {
      if (cmd === "gh")
        return args[1] === "list" ? "[]" : "https://example.test/review/1";
      return runRepositoryCommand(cmd, args, cwd, options);
    },
  });
}

test.each([true, false])(
  "multi-pass respects checkout line endings (publish=%p)",
  async (publish) => {
    const f = await fixture();
    if (publish) f.remote();
    const repo = f.repository;
    const file = join(repo, "value");
    git(repo, "config", "core.autocrlf", "true");
    await writeFile(file, "base\r\n");
    git(repo, "add", "value");
    expect(git(repo, "status", "--porcelain")).toBe("");
    if (!publish) {
      const existing = await f.cli(checkExisting, {
        runCodex: existingFixRun(f.codex),
      });
      expect(existing.exitCode, existing.stderr).toBe(0);
      expect(existing.result.patches[0].status).toBe("already_fixed");
    }
    const apply = f.script.apply.bind(f.script);
    f.script.apply = async (directory) => {
      expect(await readFile(join(directory, "value"), "utf8")).toBe("base\r\n");
      await apply(directory);
    };
    const { exitCode, stderr } = await runPatch(f, publish);
    expect(exitCode, stderr).toBe(0);
    expect(await readFile(file, "utf8")).toBe("fix 1\r\n");
    if (publish) {
      expect(git(repo, "status", "--porcelain")).toBe("");
      expect(git(repo, "cat-file", "-s", "HEAD:value")).toBe("6");
    }
  },
);

test.each([true, false])(
  "multi-pass compares hydrated LFS assets by identity (publish=%p)",
  async (publish) => {
    const f = await fixture();
    const repo = f.repository;
    const file = join(repo, "asset.bin");
    const data = trackLfsPointers(repo);
    await writeFile(file, data);
    const run = () =>
      f.cli([...checkExisting, ...(publish ? ["--create-pr"] : [])], {
        runCodex: existingFixRun(f.codex),
      });
    const clean = await run();
    expect(clean.exitCode, clean.stderr).toBe(0);
    expect(clean.result.patches[0].status).toBe("already_fixed");
    expect(await readFile(file)).toEqual(data);
    data[0] = 11;
    await writeFile(file, data);
    const edited = await run();
    expect(edited.exitCode).toBe(2);
    expect(edited.result.error.message).toContain(
      publish ? "clean working tree" : "checkout changed",
    );
    expect(await readFile(file)).toEqual(data);
  },
);

test("multi-pass keeps files left out of a sparse checkout", async () => {
  const f = await fixture();
  const repo = f.repository;
  await mkdir(join(repo, "docs/module"), { recursive: true });
  await mkdir(join(repo, "src"));
  for (const path of ["docs/é.txt", "docs/edited", "docs/old", "src/file"])
    await writeFile(join(repo, path), "same\n");
  git(repo, "add", ".");
  const module = `160000,${git(repo, "rev-parse", "HEAD")},docs/module`;
  git(repo, "update-index", "--add", "--cacheinfo", module);
  git(repo, "commit", "-qm", "Add directories");
  git(repo, "sparse-checkout", "set", "src");
  expect(existsSync(join(repo, "docs"))).toBe(false);
  expect(git(repo, "status", "--porcelain")).toBe("");

  const existing = await f.cli(checkExisting, {
    runCodex: existingFixRun(f.codex),
  });
  expect(existing.exitCode, existing.stderr).toBe(0);
  expect(existing.result.patches[0].status).toBe("already_fixed");

  git(repo, "config", "sparse.expectFilesOutsideOfPatterns", "true");
  await mkdir(join(repo, "docs"));
  await writeFile(join(repo, "docs/edited"), "local edit\n");
  await writeFile(join(repo, "docs/old"), "same\n");
  const apply = f.script.apply.bind(f.script);
  f.script.apply = async (directory) => {
    expect(existsSync(join(directory, "docs/é.txt"))).toBe(true);
    const edited = await readFile(join(directory, "docs/edited"), "utf8");
    expect(edited).toBe("local edit\n");
    await apply(directory);
    await rm(join(directory, "docs/old"), { force: true });
    // Git refuses to add this path if sparse rules apply to it.
    await writeFile(join(directory, "docs/new"), "new\n");
  };
  const batch = await f.cli([finding, "Other path"], {
    async runCodex(args, output) {
      if (output!.command !== "verify-fix") return f.codex(args, output);
      const { directory } = output!.appServer!;
      expect(existsSync(join(directory, "docs/é.txt"))).toBe(true);
      return reportVerification(output!, "fixed");
    },
  });
  expect(batch.exitCode, batch.stderr).toBe(0);
  expect(existsSync(join(repo, "docs/old"))).toBe(false);

  git(repo, "config", "--unset", "sparse.expectFilesOutsideOfPatterns");
  git(repo, "add", "--sparse", ".");
  git(repo, "commit", "-qm", "Save the batch");
  f.script.apply = apply;
  f.remote();
  const published = await runPatch(f, true);
  expect(published.exitCode, published.stderr).toBe(0);
  expect(git(repo, "show", "--name-only", "--format=", "HEAD")).toBe("value");

  f.script.apply = (directory) =>
    writeFile(join(directory, "docs/é.txt"), "changed\n");
  const refused = await f.cli([finding, "Other path"]);
  expect(refused.exitCode).toBe(2);
  expect(refused.stderr).toContain("not in the sparse checkout");
  expect(git(repo, "status", "--porcelain")).toBe("");
});

test("a sparse partial clone requires the omitted HEAD blobs before multi-pass", async () => {
  const f = await fixture();
  const repo = f.repository;
  const source = repo + "-origin";
  await rename(repo, source);
  await mkdir(join(source, "docs"));
  await writeFile(join(source, "docs/file"), "not downloaded\n");
  await writeFile(join(source, "visible"), "older\n");
  git(source, "add", ".");
  git(source, "commit", "-qm", "Add docs");
  const blob = git(source, "rev-parse", "HEAD:docs/file");
  await writeFile(join(source, "docs/file"), "staged\n");
  await writeFile(join(source, "visible"), "newer\n");
  git(source, "commit", "-qam", "Edit docs");
  git(source, "config", "uploadpack.allowFilter", "true");
  git(
    source,
    "clone",
    "--filter=blob:none",
    "--sparse",
    pathToFileURL(source).href,
    repo,
  );
  async function refused(args: string[]) {
    const result = await f.cli(args);
    expect(f.turns).toHaveLength(0);
    expect(result.exitCode).toBe(2);
    expect(result.stderr).toContain("full clone");
  }
  await refused([finding]);
  // Download only the staged version, leaving the previous blob missing.
  git(repo, "show", "HEAD:docs/file");
  git(repo, "reset", "--soft", "HEAD~1");
  await refused([finding, "Other path"]);
  const missing = () =>
    git(repo, "rev-list", "--objects", "--missing=print", "HEAD");
  expect(missing()).toContain("?" + blob);
  const staged = git(repo, "ls-files", "--stage");
  git(repo, "show", "HEAD:docs/file");
  // A single repair still needs HEAD. A batch reads materialized files from disk.
  await refused([finding]);
  const batch = await f.cli([finding, "Other path"], {
    async runCodex(args, output) {
      if (output!.command !== "verify-fix") return f.codex(args, output);
      return reportVerification(output!, "fixed");
    },
  });
  expect(batch.exitCode, batch.stderr).toBe(0);
  expect(missing()).toContain("?" + git(source, "rev-parse", "HEAD~1:visible"));
  expect(git(repo, "ls-files", "--stage")).toBe(staged);
});

test.each([
  ["tracked", "value"],
  ["untracked", "dependency"],
] as const)(
  "publication rejects %s changes before dispatch",
  async (_, file) => {
    const f = await fixture();
    f.remote();
    const before = git(f.repository, "rev-parse", "HEAD");
    const path = join(f.repository, file);
    await writeFile(path, "local\n");
    const { exitCode, result } = await f.cli([...serial, "--create-pr"]);
    expect(exitCode).toBe(2);
    expect(result.error.message).toContain("clean working tree and index");
    expect(result.applied).toBe(false);
    expect(f.turns).toHaveLength(0);
    expect(git(f.repository, "rev-parse", "HEAD")).toBe(before);
    expect(await readFile(path, "utf8")).toBe("local\n");
  },
);

test.each([
  ["existing", false],
  ["candidate", false],
  ["existing", true],
  ["candidate", true],
] as const)(
  "multi-pass skips hooks, fsmonitor and filters from %s attributes (publish=%p)",
  async (source, publish) => {
    const f = await fixture();
    const repo = f.repository;
    if (publish) f.remote();
    const rule = "value filter=fixture\n";
    if (source === "existing") {
      await writeFile(join(repo, ".gitattributes"), rule);
      git(repo, "add", ".gitattributes");
      git(repo, "commit", "-qm", "Track attributes");
    }
    for (const direction of ["clean", "smudge"])
      git(
        repo,
        "config",
        "filter.fixture." + direction,
        "echo ran >> .git/filter-ran && cat",
      );
    git(
      repo,
      "config",
      "core.fsmonitor",
      "echo ran >> .git/monitor-ran && false",
    );
    const hooks = join(repo, ".git", "hooks");
    await mkdir(hooks, { recursive: true });
    await writeFile(
      join(hooks, "post-index-change"),
      "#!/bin/sh\necho ran >> .git/index-hook-ran\n",
      { mode: 0o755 },
    );
    const start = await readFile(join(repo, ".git", "index"));
    const apply = f.script.apply.bind(f.script);
    f.script.apply = async (directory) => {
      await apply(directory);
      if (source === "candidate")
        await writeFile(join(directory, ".gitattributes"), rule);
    };
    const { exitCode, stderr } = await runPatch(f, publish);
    expect(exitCode, stderr).toBe(0);
    const metadata = await readdir(join(repo, ".git"));
    for (const marker of ["filter-ran", "monitor-ran", "index-hook-ran"])
      expect(metadata).not.toContain(marker);
    if (publish) expect(git(repo, "show", "HEAD:value")).toBe("fix 1");
    else expect(await readFile(join(repo, ".git", "index"))).toEqual(start);
    expect(await readFile(join(repo, "value"), "utf8")).toBe("fix 1\n");
  },
);

test.skipIf(process.platform === "win32")(
  "multi-pass verifies a symbolic link replacing a tracked directory",
  async () => {
    const f = await fixture();
    const path = join(f.repository, "legacy");
    await mkdir(path);
    await writeFile(join(path, "handler"), "old\n");
    git(f.repository, "add", ".");
    git(f.repository, "commit", "-qm", "Track legacy handler");
    f.script.apply = async (directory) => {
      await writeFile(join(directory, "value"), "fix\n");
      await rm(join(directory, "legacy"), { recursive: true });
      await symlink("value", join(directory, "legacy"));
    };
    const { exitCode, stderr, result } = await f.cli();
    expect(exitCode, stderr).toBe(0);
    expect(result.applied).toBe(true);
    expect(await readFile(path, "utf8")).toBe("fix\n");
  },
);

test("a local multi-pass patch preserves a leading U+FEFF and excludes unrelated local work", async () => {
  const f = await fixture();
  const repo = f.repository;
  const path = "\uFEFFnotes";
  await writeFile(join(repo, "pending"), "staged");
  git(repo, "add", "pending");
  await writeFile(join(repo, "pending"), "unstaged");
  await writeFile(join(repo, "local.txt"), "untracked");
  const index = await readFile(join(repo, ".git", "index"));
  const objects = git(repo, "count-objects", "-v");

  f.script.scores = [0];
  f.script.apply = async (directory) => {
    for (const name of ["pending", "local.txt"])
      await expect(readFile(join(directory, name))).rejects.toMatchObject({
        code: "ENOENT",
      });
    expect(await readFile(join(directory, "value"), "utf8")).toBe("base\n");
    await writeFile(join(directory, "value"), "fix\n");
    await writeFile(join(directory, path), "notes\n");
  };
  const { exitCode, stderr, result } = await f.cli(
    [...serial, "--candidates", "1", "--max-rounds", "1"],
    {
      runCodex(...args) {
        expect(requestMetadata(args[0])).toMatchObject({
          codex_security_command: "patch",
          codex_security_patch_mode: "multi-pass",
        });
        return f.codex(...args);
      },
    },
  );
  expect(exitCode, stderr).toBe(0);
  expect(result).toMatchObject({
    applied: true,
    filesChanged: 2,
    patches: [{ score: 0 }],
  });
  expect(result.files).toEqual(["value", path]);
  expect(await readFile(join(repo, "value"), "utf8")).toBe("fix\n");
  expect(await readFile(join(repo, path), "utf8")).toBe("notes\n");
  expect(await readFile(join(repo, "pending"), "utf8")).toBe("unstaged");
  expect(await readFile(join(repo, "local.txt"), "utf8")).toBe("untracked");
  expect(await readFile(join(repo, ".git", "index"))).toEqual(index);
  expect(git(repo, "count-objects", "-v")).toBe(objects);
});

test("an ignored checkout symlink cannot redirect the accepted patch", async () => {
  const { repository, script, cli } = await fixture();
  const outside = await temporaryDirectory();
  const ignore = join(repository, ".gitignore");
  await writeFile(ignore, "generated\n");
  git(repository, "add", ".gitignore");
  git(repository, "commit", "-qm", "Ignore generated files");
  await symlink(outside, join(repository, "generated"), "junction");
  const apply = script.apply.bind(script);
  script.apply = async (directory) => {
    await apply(directory);
    await writeFile(
      join(directory, ".gitignore"),
      "# Include generated files\n",
    );
    await mkdir(join(directory, "generated"));
    await writeFile(join(directory, "generated", "new.txt"), "check\n");
  };
  const { result, exitCode, stderr } = await cli(serial);
  expect(existsSync(join(outside, "new.txt"))).toBe(false);
  expect(await readFile(ignore, "utf8")).toBe("generated\n");
  expect(await readFile(join(repository, "value"), "utf8")).toBe("base\n");
  expect(exitCode).toBe(2);
  expect(result.applied).toBe(false);
  expect(stderr).toContain("symbolic link");
});

test("multi-pass batch snapshots preserve literal untracked names and local excludes", async () => {
  const f = await fixture();
  await mkdir(join(f.repository, ".git", "info"), { recursive: true });
  await writeFile(
    join(f.repository, ".git", "info", "exclude"),
    "local-only\n",
  );
  await writeFile(join(f.repository, "local-only"), "private\n");
  await writeFile(join(f.repository, " [test]"), "keep\n");
  const apply = f.script.apply.bind(f.script);
  f.script.apply = async (directory) => {
    expect(existsSync(join(directory, "local-only"))).toBe(false);
    expect(await readFile(join(directory, " [test]"), "utf8")).toBe("keep\n");
    await apply(directory);
  };
  const { exitCode, stderr } = await f.cli([...checkExisting, "Other path"], {
    async runCodex(args, output) {
      if (output!.command === "verify-fix") {
        const { directory } = output!.appServer!;
        expect(existsSync(join(directory, "local-only"))).toBe(false);
        expect(await readFile(join(directory, " [test]"), "utf8")).toBe(
          "keep\n",
        );
        return reportVerification(output!, "fixed");
      }
      if (f.turns.length === 1) return reportFixed(output!);
      return f.codex(args, output);
    },
  });
  expect(exitCode, stderr).toBe(0);
  expect(await readFile(join(f.repository, "local-only"), "utf8")).toBe(
    "private\n",
  );
});

test("cancellation during apply still reports the changed files", async () => {
  const f = await fixture();
  const { exitCode, result } = await f.cli(serial, {
    async runRepositoryCommand(command, args, cwd, options) {
      const response = await runRepositoryCommand(command, args, cwd, options);
      if (args[0] === "apply" && !args.includes("--cached"))
        f.signals.emit("SIGINT");
      return response;
    },
  });
  expect(exitCode).toBe(130);
  expect(result).toMatchObject({ ok: false, applied: true, files: ["value"] });
  expect(await readFile(join(f.repository, "value"), "utf8")).toBe("fix 1\n");
});

test.each(["added", "deleted", "modified"] as const)(
  "post-apply drift on the %s file preserves the mutation in JSON",
  async (kind) => {
    const f = await fixture();
    const full = kind === "deleted";
    const path = kind === "modified" ? "value" : "extra";
    if (kind === "deleted") {
      await writeFile(join(f.repository, path), "obsolete\n");
      git(f.repository, "add", path);
      git(f.repository, "commit", "-qm", "Track extra file");
    }
    const apply = f.script.apply.bind(f.script);
    f.script.apply = async (directory) => {
      await apply(directory);
      if (kind === "added") await writeFile(join(directory, path), "new\n");
      if (kind === "deleted") await rm(join(directory, path));
    };
    const { exitCode, result } = await f.cli(
      [...serial, "--assess-patch-risk", ...(full ? ["--full-output"] : [])],
      {
        async runRepositoryCommand(cmd, args, cwd, options) {
          const response = await runRepositoryCommand(cmd, args, cwd, options);
          if (args[0] === "apply" && !args.includes("--cached"))
            await writeFile(join(cwd, path), "separate change\n");
          return response;
        },
      },
    );
    expect(exitCode).toBe(2);
    expect(result.ok).toBe(false);
    expect(result.error.message).toContain(
      "differs from the applied candidate",
    );
    expect(full ? result.data : result).toMatchObject({
      applied: true,
      files: [],
    });
    expect(await readFile(join(f.repository, path), "utf8")).toBe(
      "separate change\n",
    );
    expect(f.turns).toHaveLength(5);
  },
);

test("replay enforces the same skill overrides as a cold run", async () => {
  const f = await fixture();
  const fixed: Run = existingFixRun(f.codex);
  const bad = [...checkExisting, "--codex", 'web_search="disabled"'];
  const cold = await f.cli(bad, { runCodex: fixed });
  expect(cold.exitCode).toBe(2);
  expect(f.turns).toHaveLength(0);
  expect((await f.cli(checkExisting, { runCodex: fixed })).exitCode).toBe(0);
  const resumed = await f.cli(bad, { runCodex: fixed });
  expect(resumed.exitCode).toBe(2);
  expect(resumed.result.error).toEqual(cold.result.error);
  expect((await f.cli(checkExisting, { runCodex: fixed })).exitCode).toBe(0);
  expect(f.turns).toHaveLength(2);
});

test.each(["commit", "before push"] as const)(
  "interruption at %s saves a resumable commit and reconciles staging",
  async (stage) => {
    const f = await fixture();
    f.remote();
    const before = git(f.repository, "rev-parse", "HEAD");
    let pushes = 0;
    const run: TestDependencies["runRepositoryCommand"] = async (
      cmd,
      args,
      cwd,
      options,
    ) => {
      if (cmd !== "git") {
        if (stage === "before push" && args[1] === "list")
          f.signals.emit("SIGINT");
        return args[1] === "list" ? "[]" : "https://example.test/review/1";
      }
      if (args[0] === "push") pushes++;
      const result = await runRepositoryCommand(cmd, args, cwd, options);
      if (stage === "commit" && args[0] === "update-ref")
        f.signals.emit("SIGINT");
      return result;
    };
    const out = await f.cli([...serial, "--create-pr"], {
      runRepositoryCommand: run,
    });
    const branch = git(f.repository, "branch", "--show-current");
    const commit = git(f.repository, "rev-parse", "HEAD");
    expect(out.exitCode).toBe(130);
    expect(out.result.applied).toBe(true);
    expect(out.stderr).toContain("--resume-pr " + branch);
    expect(git(f.repository, "rev-parse", "HEAD^")).toBe(before);
    expect(git(f.repository, "diff", "--cached", "--name-only")).toBe("");
    expect(pushes).toBe(0);
    const resumed = await f.cli(["--resume-pr", branch], {
      runRepositoryCommand: run,
    });
    expect(resumed.exitCode).toBe(0);
    expect(git(f.repository, "rev-parse", "HEAD")).toBe(commit);
    expect(pushes).toBe(1);
    expect(f.turns).toHaveLength(5);
  },
);

test("a failure to save a publication receipt keeps the commit without offering resume", async () => {
  const f = await fixture();
  f.remote();
  const out = await f.cli([...serial, "--create-pr"], {
    async runRepositoryCommand(cmd, args, cwd, options) {
      if (args[0] === "config" && args[1] === "--local")
        throw new Error("config is read-only");
      return runRepositoryCommand(cmd, args, cwd, options);
    },
  });
  expect(out.exitCode).toBe(2);
  expect(out.result.error.message).toContain(
    git(f.repository, "rev-parse", "HEAD"),
  );
  expect(out.result.error.message).toContain(
    git(f.repository, "branch", "--show-current"),
  );
  expect(out.result.error.message).toContain("config is read-only");
  expect(out.stderr).not.toContain("--resume-pr");
});

test.each(["still_vulnerable", "inconclusive", "fixed", "reverted"] as const)(
  "final-tree verification for an overlapping batch: %s",
  async (status) => {
    const f = await fixture();
    f.remote();
    const before = git(f.repository, "rev-parse", "HEAD");
    const second = "next file";
    let count = 0,
      rechecks = 0;
    let draft = "";
    const finalValue =
      status === "fixed"
        ? "fix 1\nfix 2\n"
        : status === "inconclusive"
          ? "fix 2\n"
          : "base\n";
    f.script.apply = async (directory) => {
      f.script.feedback = `Review of tree ${++count}`;
      await writeFile(
        join(directory, "value"),
        count === 1 ? "fix 1\n" : finalValue,
      );
      if (count === 2 && status !== "reverted")
        await writeFile(join(directory, second), "fix 2\n");
    };
    const { exitCode, result, stderr } = await f.cli(
      [...serial, "Other path", "--create-pr"],
      {
        async runCodex(args, output) {
          const session = output!.appServer!;
          if (output!.command === "verify-fix") {
            rechecks++;
            expect(session.sandbox).toBe("read-only");
            expect(session.directory).not.toBe(f.repository);
            expect(session.prompt).toContain(finding);
            expect(session.prompt).not.toContain("Other path");
            expect(
              await readFile(join(session.directory, "value"), "utf8"),
            ).toBe(finalValue);
            expect(
              await readFile(join(session.directory, second), "utf8"),
            ).toBe("fix 2\n");
            if (status === "reverted") throw new Error("No changes to verify");
            return reportVerification(output!, status);
          }
          if (session.patchSchema!["title"] === "ReviewResult") {
            output!.stdout.write(
              JSON.stringify({ assessment_md: "Assessed synthetic change" }),
            );
            return 0;
          }
          return f.codex(args, output);
        },
        async runRepositoryCommand(cmd, args, cwd, opts) {
          if (cmd === "git") return runRepositoryCommand(cmd, args, cwd, opts);
          if (args[1] === "list") return "[]";
          draft = args.join("\n");
          return "https://example.test/review/1";
        },
      },
    );
    expect(exitCode, stderr).toBe(
      status === "fixed" ? 0 : status === "inconclusive" ? 2 : 1,
    );
    const files =
      status === "reverted"
        ? []
        : status === "still_vulnerable"
          ? [second]
          : [second, "value"];
    expect(result.files).toEqual(files);
    expect(result.filesChanged).toBe(files.length);
    expect(result.applied).toBe(files.length > 0);
    expect(result.patches).toMatchObject([
      { status: "accepted", files: ["value"] },
      {
        status: "accepted",
        files: status === "reverted" ? ["value"] : [second, "value"],
      },
    ]);
    expect(rechecks).toBe(status === "reverted" ? 0 : 1);
    if (status !== "reverted")
      expect(result.patches[0].finalVerification.status).toBe(status);
    if (status === "fixed") {
      expect(draft).toContain("Checked final finding-1");
      expect(draft).not.toContain(result.patches[0].feedback);
      expect(draft).toContain(result.patches[1].feedback);
      expect(draft.split("Change the value.")).toHaveLength(2);
      expect(
        git(
          f.repository,
          "show",
          "--pretty=format:",
          "--name-only",
          "HEAD",
        ).split("\n"),
      ).toEqual(files);
    } else {
      expect(git(f.repository, "rev-parse", "HEAD")).toBe(before);
      expect(draft).toBe("");
      expect(await readFile(join(f.repository, "value"), "utf8")).toBe(
        finalValue,
      );
    }
  },
);

test("imported issues show distinct identifiers without exposing Linear credentials", async () => {
  const f = await fixture();
  const ids = ["SEC-123", "SEC-456"];
  const { exitCode, stderr } = await f.cli(
    [
      "--linear-issue",
      ids[0]!,
      "--linear-issue",
      ids[1]!,
      "--linear-api-key",
      "lin_api_SYNTHETIC",
      "--allow-no-patch",
      "--candidates",
      "1",
    ],
    {
      linearClient: () =>
        ({
          issue: async (identifier: string) => ({
            identifier,
            title: "Issue " + identifier,
            description: "Synthetic evidence " + identifier,
            url: "https://linear.app/example/issue/" + identifier,
            comments: async () => ({
              nodes: [],
              pageInfo: { hasNextPage: false },
            }),
          }),
        }) as unknown as ReturnType<LinearClientFactory>,
      async runCodex(args, output, env) {
        expect(JSON.stringify(env)).not.toContain("lin_api_SYNTHETIC");
        return existingFixRun(f.codex)(args, output, env);
      },
    },
  );
  expect(exitCode, stderr).toBe(0);
  for (const [i, id] of ids.entries()) {
    expect(stderr).toContain("Patching " + (i + 1) + "/2 · " + id);
    expect(f.turns[2 * i]).toContain("Synthetic evidence " + id);
  }
});

test("an accepted parallel checkpoint stores its winning diff once", async () => {
  const f = await fixture();
  await addSubmodule(f.repository);
  const { exitCode, stderr } = await f.cli(parallel);
  expect(exitCode, stderr).toBe(0);
  const state = await f.state();
  expect(state.version).toBe(4);
  expect(state.output).toBeUndefined();
  const attempts = state.rounds[state.accepted_round - 1].attempts;
  const winner = attempts.find(
    (a: { candidate: { patch_id: string } }) =>
      a.candidate.patch_id === state.accepted_patch_id,
  );
  expect(winner.candidate.output.patch).toContain("+fix");
  expect(
    JSON.stringify(state).split(JSON.stringify(winner.candidate.output.patch)),
  ).toHaveLength(2);
  expect(f.turns).toHaveLength(9);
});

test("cancellation before committing keeps the working edit without a receipt", async () => {
  const f = await fixture();
  f.remote();
  const head = git(f.repository, "rev-parse", "HEAD");
  const { exitCode, result, stderr } = await f.cli([...serial, "--create-pr"], {
    async runRepositoryCommand(cmd, args, cwd, opts) {
      const response = await runRepositoryCommand(cmd, args, cwd, opts);
      if (args[0] === "switch") f.signals.emit("SIGINT");
      return response;
    },
  });
  expect(exitCode).toBe(130);
  expect(result.applied).toBe(true);
  expect(git(f.repository, "rev-parse", "HEAD")).toBe(head);
  expect(git(f.repository, "diff", "--cached")).toBe("");
  expect(stderr).not.toContain("--resume-pr");
});

test("resume after an interrupted commit refuses a branch moved locally", async () => {
  const f = await fixture();
  f.remote();
  const interrupted = await f.cli([...serial, "--create-pr"], {
    async runRepositoryCommand(cmd, args, cwd, opts) {
      const response = await runRepositoryCommand(cmd, args, cwd, opts);
      if (args[0] === "update-ref") f.signals.emit("SIGINT");
      return response;
    },
  });
  expect(interrupted.exitCode).toBe(130);
  const branch = git(f.repository, "branch", "--show-current");
  git(f.repository, "commit", "-qm", "Separate work", "--allow-empty");
  const resumed = await f.cli(["--resume-pr", branch]);
  expect(resumed.exitCode).toBe(2);
  expect(resumed.result.error.message).toContain("branch has changed");
  expect(git(f.repository, "ls-remote", "origin")).toBe("");
});

test.each([true, false])(
  "mixed first-round reports follow the judge verdict (%p) and replay without turns",
  async (confirmed) => {
    const f = await fixture();
    f.script.scores = [6, 6, 6];
    f.script.confirmExistingFix = confirmed;
    let solvers = 0;
    const runCodex: Run = async (args, output) => {
      if (
        output!.appServer!.patchSchema!["title"] === "SolverReport" &&
        ++solvers === 1
      )
        return reportFixed(output!);
      return f.codex(args, output);
    };
    const run = () => f.cli([...parallel, "--allow-no-patch"], { runCodex });
    const first = await run();
    expect(first.exitCode, first.stderr).toBe(0);
    expect(first.result.patches[0]).toMatchObject(
      confirmed
        ? { status: "already_fixed", rounds: 1 }
        : { status: "accepted", rounds: 3, acceptedRound: 1, score: 6 },
    );
    expect(f.turns).toHaveLength(confirmed ? 6 : 16);
    if (!confirmed) await writeFile(join(f.repository, "value"), "base\n");
    expect((await run()).result).toEqual(first.result);
    expect(f.turns).toHaveLength(confirmed ? 6 : 16);
  },
);
