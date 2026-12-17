import { PatchScript } from "./support/multi-pass.js";
import { assessment } from "./support/patch-risk.js";
import { afterEach, expect, test } from "bun:test";
import { git, initGitFixture } from "./git-fixture.js";
import { once } from "node:events";
import { existsSync } from "node:fs";
import {
  mkdir,
  readFile,
  readdir,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { dirname, join } from "node:path";
import { exportEnvironment } from "../src/artifact-export.js";
import { readOperationTelemetry } from "../src/operation-telemetry.js";
import type { LinearClientFactory } from "../src/linear.js";
import type { JsonObject } from "../src/config.js";
import {
  main,
  runCodexSkillCommand,
  runRepositoryCommand,
} from "../src/cli.js";
import {
  capture,
  dependencies,
  fakeResult,
  FakeSignals,
} from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const fixtures = createApiTestFixtures("patch test ");
afterEach(fixtures.cleanup);
type TestDependencies = ReturnType<typeof dependencies>;
type Run = TestDependencies["runCodex"];

const finding = "Fix the value.";
const serial = [finding];
const parallel = [finding, "--candidates", "2"];
const checkExisting = [finding, "--candidates", "1", "--allow-no-patch"];

async function fixture({ automaticModel = false } = {}) {
  const root = await fixtures.temporaryDirectory();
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
    expect(args).toContain("features.multi_agent_v2=true");
    expect(args).toContain(
      "sandbox_workspace_write.exclude_tmpdir_env_var=true",
    );
    expect(args).toContain("sandbox_workspace_write.exclude_slash_tmp=true");
    expect(session.threadSource).toBe("security_remediation");
    expect(session.sandbox ?? "workspace-write").toBe("workspace-write");
    expect(session.prompt).not.toContain(environment.CODEX_API_KEY);
    return script.reply(output!);
  };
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
    workspaces,
    cli,
    codex,
    turns,
    remote,
  };
}

test("the skill protects its whole workspace and retains patch telemetry", async () => {
  const f = await fixture();
  const { exitCode, stderr } = await f.cli([finding], {
    async runCodex(args, output) {
      const session = output!.appServer!;
      const { directory } = session;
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
      return f.codex(args, output);
    },
  });
  expect(exitCode, stderr).toBe(0);
});

const fixedReport = {
  status: "already_fixed",
  rounds: 1,
  accepted_round: null,
  reviewed_tree: null,
  score: null,
  feedback: "",
  justification: "Checked the base.",
  pr_desc_md: null,
  summary: "The value is already set to the safe default.",
  checks: [{ command: "git show HEAD:value", result: "base" }],
  limitations: [],
};

function reportFixed(output: NonNullable<Parameters<Run>[1]>) {
  output.stdout.write(JSON.stringify(fixedReport));
  return 0;
}

test.each([
  { score: 6 },
  { rounds: 4 },
  { accepted_round: 2 },
  { reviewed_tree: "0".repeat(40) },
  { pr_desc_md: null },
])(
  "an invalid handoff leaves the working tree untouched (%p)",
  async (result) => {
    const f = await fixture();
    f.script.result = result;
    const out = await f.cli();
    expect(out.exitCode).toBe(2);
    expect(out.result.applied).toBe(false);
    expect(git(f.repository, "status", "--porcelain")).toBe("");
  },
);

test("a linked winner is never read", async () => {
  const f = await fixture();
  const out = await f.cli(serial, {
    async runCodex(args, output) {
      await f.codex(args, output);
      const path = join(output!.appServer!.directory, "winner.patch");
      await rm(path);
      await symlink(f.repository, path, "junction");
      return 0;
    },
  });
  expect(out.exitCode).toBe(2);
  expect(out.result.error.message).toContain("regular files");
  expect(git(f.repository, "diff")).toBe("");
});

test("an existing fix needs opt-in, checks and a first-round verdict", async () => {
  const f = await fixture();
  const run = (args: string[], result = {}) =>
    f.cli(args, {
      async runCodex(_, output) {
        output!.stdout.write(JSON.stringify({ ...fixedReport, ...result }));
        return 0;
      },
    });
  expect((await run(parallel)).exitCode).toBe(2);
  expect((await run(checkExisting, { checks: [] })).exitCode).toBe(2);
  expect((await run(checkExisting, { rounds: 2 })).exitCode).toBe(2);
  const out = await run(checkExisting);
  expect(out.exitCode, out.stderr).toBe(0);
  expect(out.result).toMatchObject({
    applied: false,
    patches: [{ status: "already_fixed", checks: fixedReport.checks }],
  });
  expect(f.turns).toHaveLength(4);
});

test("cancellation waits for the skill to stop before cleaning up", async () => {
  const f = await fixture();
  let workspace = "";
  const out = await f.cli(parallel, {
    async runCodex(_, output) {
      workspace = output!.directory!;
      const stopped = once(output!.signal!, "abort");
      f.signals.emit("SIGINT");
      await stopped;
      expect(existsSync(workspace)).toBe(true);
      return 143;
    },
  });
  expect(out.exitCode).toBe(130);
  expect(out.result.applied).toBe(false);
  expect(existsSync(workspace)).toBe(false);
});

test.each([
  ["one finding", checkExisting],
  ["a batch", [...checkExisting, "Other path"]],
] as const)(
  "%s cannot report already_fixed after a working tree change",
  async (_, args) => {
    const f = await fixture();
    const { exitCode, result } = await f.cli([...args], {
      async runCodex(_, output) {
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

async function addSubmodule(repository: string) {
  const dependency = join(repository, "dependency");
  await mkdir(dependency);
  initGitFixture(dependency, { guard: "safe\n" });
  await writeFile(
    join(repository, ".gitmodules"),
    '[submodule "dependency"]\n\tpath = dependency\n\turl = ./dependency.git\n',
  );
  git(repository, "-c", "advice.addEmbeddedRepo=false", "add", ".");
  git(repository, "commit", "-qm", "Add local dependency");
  return join(dependency, "guard");
}

test.each(["already_fixed", "review"] as const)(
  "submodule edits during %s prevent stale results and preserve the local edit",
  async (phase) => {
    const f = await fixture();
    const guard = await addSubmodule(f.repository);
    const { exitCode, result } = await f.cli(
      phase === "already_fixed" ? checkExisting : serial,
      {
        async runCodex(args, output) {
          const dependency = join(output!.directory!, "repo", "dependency");
          expect(await readFile(join(dependency, "guard"), "utf8")).toBe(
            "safe\n",
          );
          expect(existsSync(join(dependency, ".git"))).toBe(false);
          await writeFile(guard, "open\n");
          if (phase === "already_fixed") return reportFixed(output!);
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

test("an existing fix cannot hide another finding's rejection", async () => {
  const f = await fixture();
  f.script.scores = [6];
  const { exitCode, result } = await f.cli(
    [...checkExisting, "Other path", "--max-rounds", "1"],
    {
      async runCodex(args, output) {
        if (output!.appServer!.prompt.includes(finding))
          return reportFixed(output!);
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

test("a saved batch publishes only its accepted winner and reports the rejection and existing fix", async () => {
  const f = await fixture();
  const root = f.repository;
  f.remote();
  await writeFile(join(root, "unrelated.ts"), "staged separately\n");
  git(root, "add", "unrelated.ts");
  const findings = fakeResult(["high", "high", "high"]).findings.findings.map(
    (finding, index) => ({
      ...finding,
      occurrenceId: "occ_" + index,
      summary: "Sealed evidence " + index,
    }),
  );
  f.script.scores = [7, 6];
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
    if (args[1] === "list") return "";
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
      runWorkbench: async () => ({
        scan: {
          scanId: "example",
          targetPath: root,
          findings: findings as unknown as JsonObject[],
        },
      }),
      readSavedFindings: async () => findings,
      async runCodex(args, output) {
        if (output!.appServer!.prompt.includes("Sealed evidence 2"))
          return reportFixed(output!);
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
  expect(f.turns).toHaveLength(4);
  expect(f.turns[0]).toContain("Sealed evidence 0");
  expect(result).toMatchObject({
    ok: false,
    scanId: "example",
    applied: true,
    patches: [
      { status: "accepted", occurrenceId: "occ_0", score: 7 },
      { status: "failed", occurrenceId: "occ_1" },
      { status: "already_fixed", occurrenceId: "occ_2", files: [] },
    ],
    patchRisk: { report: expect.stringContaining("Human review recommended.") },
    pullRequest: { url },
  });
  expect(git(root, "show", "HEAD:value")).toBe("fix 1");
  expect(git(root, "diff", "--cached", "--name-only")).toBe("unrelated.ts");
  expect(git(root, "show", "--format=", "--name-only", "HEAD")).toBe("value");
  const request = drafts[0]!.join(" ");
  expect(request).toContain("7/10");
  expect(request).toContain("Change the value.");
  expect(request).not.toContain(fixedReport.summary);
  expect(request).not.toMatch(/verified|Reviewed the diff/);
  const retry = () =>
    f.cli(["--resume-pr", result.pullRequest.branch], {
      runRepositoryCommand: publish,
    });
  expect((await retry()).result.pullRequest).toEqual(result.pullRequest);
  expect(drafts[1]).toEqual(drafts[0]);
  git(root, "commit", "--allow-empty", "--only", "-m", "Later change");
  expect((await retry()).exitCode).toBe(2);
  expect(drafts).toHaveLength(2);
});

test("config under the original checkout cannot choose the provider for the skill", async () => {
  const f = await fixture();
  f.environment.CODEX_HOME = join(f.repository, ".codex");
  expect((await f.cli()).result.error.message).toContain("Keep CODEX_HOME");
  expect(f.turns).toHaveLength(0);
});

test("one local finding requests three HEAD candidates without scanning the working tree", async () => {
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
  expect(f.turns).toHaveLength(1);
  expect(result.files).toEqual([added, "obsolete", "value"]);
  expect(f.turns[0]).toContain("3 initial candidates");
  expect(f.turns[0]).toContain("at most 5 rounds");
  expect(f.turns[0]).toContain(finding);
  expect(f.turns[0]).toContain("winner.patch");
  for (const root of f.workspaces) expect(existsSync(root)).toBe(false);
  const value = await readFile(join(repo, "value"), "utf8");
  expect(value).toBe("fix 1\n");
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
        if (change === "HEAD")
          git(f.repository, "commit", "--allow-empty", "-m", "Other work");
        else await writeFile(join(f.repository, "value"), "later edit");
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
    const { exitCode, stderr } = await f.cli(
      publish ? [finding, "--create-pr"] : serial,
      {
        async runRepositoryCommand(cmd, args, cwd, options) {
          if (cmd !== "git")
            return args[1] === "list" ? "" : "https://example.test/review/1";
          return runRepositoryCommand(cmd, args, cwd, options);
        },
      },
    );
    expect(exitCode, stderr).toBe(0);
    const metadata = await readdir(join(repo, ".git"));
    for (const marker of ["filter-ran", "monitor-ran", "index-hook-ran"])
      expect(metadata).not.toContain(marker);
    if (publish) expect(git(repo, "show", "HEAD:value")).toBe("fix 1");
    else expect(await readFile(join(repo, ".git", "index"))).toEqual(start);
    expect(await readFile(join(repo, "value"), "utf8")).toBe("fix 1\n");
  },
);

test("an ignored checkout symlink cannot redirect the accepted patch", async () => {
  const { repository, script, cli } = await fixture();
  const outside = await fixtures.temporaryDirectory();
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
    expect(f.turns).toHaveLength(1);
  },
);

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
      if (cmd !== "git")
        return args[1] === "list" ? "" : "https://example.test/review/1";
      if (args[0] === "push") pushes++;
      const result = await runRepositoryCommand(cmd, args, cwd, options);
      if (args[0] === (stage === "commit" ? "update-ref" : "remote"))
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
    expect(f.turns).toHaveLength(1);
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
      count++;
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
            output!.stdout.write(
              JSON.stringify({
                results: [
                  {
                    id: "finding-1",
                    status,
                    evidence: "Checked the final guard.",
                  },
                ],
              }),
            );
            return 0;
          }
          return f.codex(args, output);
        },
        async runRepositoryCommand(cmd, args, cwd, opts) {
          if (cmd === "git") return runRepositoryCommand(cmd, args, cwd, opts);
          if (args[1] === "list") return "";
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
      expect(draft).toContain("Checked the final guard.");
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
      async runCodex(_, output, env) {
        expect(JSON.stringify(env)).not.toContain("lin_api_SYNTHETIC");
        return reportFixed(output!);
      },
    },
  );
  expect(exitCode, stderr).toBe(0);
  for (const [i, id] of ids.entries()) {
    expect(stderr).toContain("Patching " + (i + 1) + "/2 · " + id);
    expect(f.turns[i]).toContain("Synthetic evidence " + id);
  }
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
