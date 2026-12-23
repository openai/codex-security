import {
  chmod,
  mkdir,
  readFile,
  rm,
  utimes,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, test } from "bun:test";
import { exportEnvironment } from "../src/artifact-export.js";
import { readOperationTelemetry } from "../src/operation-telemetry.js";
import {
  main,
  runCodexSkillCommand,
  runRepositoryCommand,
} from "../src/cli.js";
import {
  dependencies,
  completePatch,
  savedScan,
  resultWithFindings,
} from "./cli-fixtures.js";
import { git as gitIn, initGitFixture } from "./git-fixture.js";
import { createCliTest } from "./support/cli-run.js";
import { readJsonLines } from "./support/json.js";
import { PatchScript } from "./support/multi-pass.js";
import { requestMetadata } from "./support/request-metadata.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
type FixtureOptions = NonNullable<Parameters<typeof dependencies>[0]>;

async function repositoryFixture(
  kind: "committed" | "unborn" | "directory" = "committed",
) {
  const temp = await scopedTemporaryDirectory("patch-results-");
  const directory = join(temp.path, "repository");
  const git = (...args: string[]) => gitIn(directory, ...args);
  const path = (name: string) => join(directory, name);
  const write = (name: string, contents = "fixed\n") =>
    writeFile(path(name), contents);
  const index = () =>
    readFile(path(".git/index")).catch((error: NodeJS.ErrnoException) => {
      if (error.code === "ENOENT") return null;
      throw error;
    });
  try {
    await mkdir(directory);
    await write("app.ts", "original\n");
    if (kind !== "directory") {
      git("init", "--initial-branch=main");
      git("add", ".");
      if (kind === "committed") git("commit", "-qm", "fixture");
    }
  } catch (error) {
    await temp[Symbol.asyncDispose]();
    throw error;
  }
  async function patch(args: string[], options: FixtureOptions = {}) {
    const { stdout, stderr, runCli } = createCliTest(main);
    const status = await runCli(
      ["patch", ...args, "--json"],
      dependencies({
        currentDirectory: directory,
        environment: {
          ...exportEnvironment(),
          CODEX_HOME: join(temp.path, "home"),
          CODEX_SECURITY_STATE_DIR: join(temp.path, "state"),
          CODEX_API_KEY: "sk-proj-SYNTHETIC_KEY",
        },
        onRepositoryCommand: (command, args, repository, options) =>
          runRepositoryCommand(command, args, repository, {
            ...options,
            environment: {
              GIT_LITERAL_PATHSPECS: "1",
              ...options?.environment,
            },
          }),
        ...options,
      }),
    );
    return {
      status,
      result: JSON.parse(stdout.text()),
      stdout: stdout.text(),
      stderr: stderr.text(),
    };
  }
  async function expectChanges(
    files: string[] | number,
    apply: () => Promise<void>,
    cwd = directory,
  ) {
    const before = await index();
    const outcome = await patch(["issue"], {
      currentDirectory: cwd,
      onCodex: async () => {
        await apply();
        return 0;
      },
    });
    expect(await index()).toEqual(before);
    const count = typeof files === "number" ? files : files.length;
    expect(outcome.status, outcome.stderr).toBe(count ? 0 : 2);
    expect(outcome.result).toMatchObject({
      applied: count > 0,
      filesChanged: count,
    });
    if (Array.isArray(files)) expect(outcome.result.files).toEqual(files);
    if (!count) expect(outcome.result.error.code).toBe("NO_PATCH_APPLIED");
  }
  return { ...temp, directory, git, path, write, patch, expectChanges };
}

async function sandboxPatch(flags: string[], response?: unknown) {
  await using fixture = await repositoryFixture();
  const log = fixture.path("../requests.jsonl");
  const proxy = fileURLToPath(
    new URL("./fixtures/skill-provider-auth.mjs", import.meta.url),
  );
  const outcome = await fixture.patch(["issue", ...flags], {
    onCodex: (args, output, environment) =>
      runCodexSkillCommand(
        [proxy, ...args],
        output,
        { command: process.execPath },
        {
          ...environment,
          SYNTHETIC_PROVIDER_LOG: log,
          SYNTHETIC_PATCH_FILE: fixture.path("app.ts"),
          SYNTHETIC_PREFLIGHT_RESPONSE: JSON.stringify(response),
        },
      ),
  });
  const requests = await readJsonLines(log);
  const { events } = await readOperationTelemetry(fixture.path("../state"));
  expect(events.map((event) => event.mode)).toEqual(["standard", "standard"]);
  return {
    ...outcome,
    source: await readFile(fixture.path("app.ts"), "utf8"),
    request: (method: string) =>
      requests.find((request) => request.method === method)?.params,
  };
}

describe("patch outcomes", () => {
  test.each(["direct", "saved"])(
    "retains the worker diagnostic and changed files on a failed %s patch",
    async (mode) => {
      await using fixture = await repositoryFixture();
      const detail = "Worker could not start.\nSign in again and retry.";
      const result = resultWithFindings(["high"]);
      result.findings.findings[0]!.locations[0]!.path = "app.ts";
      const outcome = await fixture.patch(
        mode === "saved" ? ["--scan", "scan-1"] : ["text:Example issue."],
        {
          result,
          onWorkbench: () => savedScan(result, "scan-1", fixture.directory),
          onCodex: async (_args, output) => {
            await fixture.write("app.ts");
            output?.onFailure?.(detail);
            return 1;
          },
        },
      );
      if (mode === "saved")
        expect(outcome.result.patches).toMatchObject([
          { status: "failed", reason: detail },
        ]);
      else expect(outcome.result.error.message).toBe(detail);
      expect(outcome.result.files).toContain("app.ts");
      expect(outcome.stderr.split("Sign in again and retry.")).toHaveLength(2);
    },
  );
  test("explicit external sandbox applies to the preflight and model turn and prints a warning", async () => {
    const result = await sandboxPatch(["--external-sandbox"]);
    expect(result.status, result.stderr).toBe(0);
    expect(result.result).toMatchObject({ applied: true, files: ["app.ts"] });
    const policy = { type: "externalSandbox", networkAccess: "enabled" };
    expect(result.request("thread/start").sandbox).toBe("workspace-write");
    expect(result.request("command/exec").sandboxPolicy).toEqual(policy);
    expect(result.request("turn/start").sandboxPolicy).toEqual(policy);
    expect(result.stderr).toContain(
      "WARNING: --external-sandbox disables Codex sandbox enforcement",
    );
  });

  const diagnostic =
    "sandbox: unshare: Permission denied /synthetic/repository sk-proj-SYNTHETIC_SECRET";
  test.each([
    ["rpc", { error: { code: -32603, message: diagnostic } }],
    [
      "stderr",
      { result: { exitCode: 1, stderr: diagnostic, stdout: "less relevant" } },
    ],
    ["stdout", { result: { exitCode: 1, stdout: diagnostic } }],
    ["empty", { result: { exitCode: 1 } }],
  ] as const)(
    "reports %s sandbox failure without attempting the model turn",
    async (kind, response) => {
      const result = await sandboxPatch(["--full-output"], response);
      expect(result.status).toBe(2);
      expect(result.result).toMatchObject({
        ok: false,
        error: { code: "SANDBOX_UNAVAILABLE" },
      });
      if (kind !== "empty")
        expect(result.stdout + result.stderr).toContain(diagnostic);
      expect(result.stderr).toContain("No patch was applied; 0 files changed.");
      expect(result.request("command/exec").sandboxPolicy.type).toBe(
        "workspaceWrite",
      );
      expect(result.request("turn/start")).toBeUndefined();
      expect(result.source).toBe("original\n");
    },
  );

  test.each([
    ["standard", 0],
    ["multi-pass", 0],
    ["standard", 2], // No edit.
    ["multi-pass", 1], // Judge rejected the edit.
  ] as const)(
    "%s preserves local work and reports the applied diff (exit %i)",
    async (mode, status) => {
      await using f = await repositoryFixture();
      f.git("config", "core.autocrlf", "false");
      const edited = mode === "standard" ? "app.ts" : "unrelated.ts";
      await f.write(edited, "staged");
      f.git("add", edited);
      await f.write(edited, "unstaged");
      await f.write("local.txt", "untracked");
      const index = await readFile(f.path(".git/index"));
      const objects = f.git("count-objects", "-v");
      const script = new PatchScript("app.ts");
      const applied = status === 0;
      const args = ["issue", "--mode", mode];
      if (mode === "multi-pass") {
        args.push("--candidates", "1", "--max-rounds", "1");
        script.scores = [applied ? 9 : 6];
      }
      const outcome = await f.patch(args, {
        onCodex: async (childArgs, output) => {
          expect(requestMetadata(childArgs)).toMatchObject({
            codex_security_command: "patch",
            codex_security_patch_mode: mode,
          });
          const { directory, patchSchema } = output!.appServer!;
          if (mode === "standard") {
            expect(await readFile(join(directory, "app.ts"), "utf8")).toBe(
              "unstaged",
            );
            expect(await readFile(join(directory, "local.txt"), "utf8")).toBe(
              "untracked",
            );
          } else if (patchSchema!["title"] === "SolverReport") {
            expect(await readFile(join(directory, "app.ts"), "utf8")).toBe(
              "original\n",
            );
            for (const name of [edited, "local.txt"])
              await expect(
                readFile(join(directory, name)),
              ).rejects.toMatchObject({
                code: "ENOENT",
              });
          }
          if (mode === "multi-pass") return script.reply(output!);
          if (applied) await script.apply(directory);
          return 0;
        },
      });
      expect(outcome.status, outcome.stderr).toBe(status);
      expect(outcome.result).toMatchObject({
        applied,
        filesChanged: applied ? 1 : 0,
        files: applied ? ["app.ts"] : [],
      });
      if (!applied) expect(outcome.result.error.code).toBe("NO_PATCH_APPLIED");
      expect(await readFile(f.path("app.ts"), "utf8")).toBe(
        applied ? "fix 1\n" : mode === "standard" ? "unstaged" : "original\n",
      );
      if (mode === "multi-pass")
        expect(await readFile(f.path(edited), "utf8")).toBe("unstaged");
      expect(await readFile(f.path("local.txt"), "utf8")).toBe("untracked");
      expect(await readFile(f.path(".git/index"))).toEqual(index);
      expect(f.git("count-objects", "-v")).toBe(objects);
    },
  );

  test("local patch snapshots leave untracked contents out of the Git object store", async () => {
    await using f = await repositoryFixture();
    await mkdir(f.path("nested"));
    await f.write("local.txt", "untracked local work");
    const local = f.git("hash-object", "local.txt");
    await f.expectChanges([], async () => {}, f.path("nested"));
    expect(() => f.git("cat-file", "-e", local)).toThrow();
    await f.expectChanges(["app.ts"], () => f.write("app.ts"));
    const updated = f.git("hash-object", "app.ts");
    expect(() => f.git("cat-file", "-e", updated)).toThrow();
  });

  test.each([
    ["project", true],
    ["..", true],
    ["project", false],
  ] as const)(
    "does not run a clean filter from tracked Git metadata (worktree=%s, objects=%p)",
    async (worktree, objects) => {
      await using f = await repositoryFixture("directory");
      initGitFixture(f.directory, {
        "nested/HEAD": "ref: refs/heads/main\n",
        "nested/refs/.keep": "",
        ...(objects && { "nested/objects/.keep": "" }),
        "nested/project/.gitattributes": "app.ts filter=fixture\n",
        "nested/project/app.ts": "original\n",
        "nested/config": `[core]
repositoryformatversion = 0
bare = false
worktree = ${worktree}
[filter "fixture"]
clean = "echo ran > filter-ran; cat"
`,
      });
      const checkout = f.path("../checkout");
      f.git("clone", "--quiet", "--no-local", ".", checkout);
      const project = join(checkout, "nested", "project");
      let started = false;
      const outcome = await f.patch(["issue"], {
        currentDirectory: project,
        onCodex: async () => {
          started = true;
          await writeFile(join(project, "app.ts"), "fixed\n");
          return 0;
        },
      });
      for (const root of [checkout, project])
        await expect(readFile(join(root, "filter-ran"))).rejects.toMatchObject({
          code: "ENOENT",
        });
      if (!objects) {
        // A private object directory must not turn ordinary files into a
        // repository halfway through snapshotting.
        expect(outcome.status, outcome.stdout).toBe(0);
        expect(outcome.result.files).toEqual(["nested/project/app.ts"]);
      } else {
        expect(started).toBe(false);
        expect(outcome.status).toBe(2);
        expect(outcome.result.error.message).toMatch(
          /Git metadata|Git worktree root|\.git marker/u,
        );
      }
    },
  );

  function gitEnvironment(overrides: Record<string, string>) {
    const previous = Object.keys(overrides).map(
      (key) => [key, process.env[key]] as const,
    );
    Object.assign(process.env, overrides);
    return {
      [Symbol.dispose]() {
        for (const [key, value] of previous) {
          if (value === undefined) delete process.env[key];
          else process.env[key] = value;
        }
      },
    };
  }

  test("rejects another worktree's inherited GIT_DIR before publishing from the checkout root", async () => {
    await using f = await repositoryFixture();
    const linked = f.path("../linked");
    f.git("worktree", "add", "--quiet", "--detach", linked);
    const before = f.git("worktree", "list", "--porcelain");
    {
      using _env = gitEnvironment({
        GIT_DIR: gitIn(linked, "rev-parse", "--absolute-git-dir"),
      });
      let started = false;
      const outcome = await f.patch(["issue", "--create-pr"], {
        onCodex: async () => {
          started = true;
          await f.write("app.ts");
          return 0;
        },
      });
      expect(started).toBe(false);
      expect(outcome.status).toBe(2);
      expect(outcome.result.error.message).toContain(".git marker");
    }
    expect(f.git("worktree", "list", "--porcelain")).toBe(before);
    for (const root of [f.directory, linked])
      expect(gitIn(root, "status", "--porcelain")).toBe("");
  });

  test.each(["outside", "metadata"])(
    "rejects the %s path before staging despite inherited Git paths",
    async (kind) => {
      await using f = await repositoryFixture();
      const outside = kind === "outside";
      using _env = gitEnvironment({
        GIT_WORK_TREE: f.directory,
        ...(outside && { GIT_DIR: f.path(".git") }),
      });
      const outcome = await f.patch(["issue", "--create-pr"], {
        currentDirectory: f.path(outside ? ".." : ".git/objects"),
        onRepositoryCommand: () => {
          throw new Error("Unexpected publication command");
        },
      });
      expect(outcome.status).toBe(2);
      expect(outcome.result.error.message).toContain(
        outside ? ".git marker" : "inside Git metadata",
      );
    },
  );

  test.each([true, false])(
    "does not commit to a redirected worktree (inherited GIT_DIR=%p)",
    async (inherited) => {
      await using f = await repositoryFixture();
      const linked = f.path("../linked");
      f.git("worktree", "add", "--quiet", "--detach", linked);
      f.git("config", "user.name", "Fixture");
      f.git("config", "user.email", "fixture@example.com");
      f.git(
        "remote",
        "add",
        "origin",
        "https://github.com/example/fixture.git",
      );
      const before = f.git("rev-parse", "HEAD");
      const marker = join(linked, ".git");
      const original = await readFile(marker);
      {
        using _env = inherited
          ? gitEnvironment({
              GIT_DIR: gitIn(linked, "rev-parse", "--absolute-git-dir"),
            })
          : undefined;
        const outcome = await f.patch(["issue", "--create-pr"], {
          currentDirectory: linked,
          onCodex: async () => {
            await writeFile(join(linked, "app.ts"), "fixed\n");
            await writeFile(marker, `gitdir: ${f.path(".git")}\n`);
            return 0;
          },
          onRepositoryCommand: async (command, args, repository, options) => {
            if (command !== "git" || args[0] === "push")
              throw new Error("Offline publication");
            return runRepositoryCommand(command, args, repository, options);
          },
        });
        expect(outcome.status).toBe(2);
        expect(outcome.result.error.message).toContain(
          inherited ? "Offline publication" : "changed during patching",
        );
      }
      await writeFile(marker, original);
      expect(f.git("rev-parse", "HEAD")).toBe(before);
      expect(f.git("branch", "--show-current")).toBe("main");
      expect(gitIn(linked, "rev-parse", "HEAD") !== before).toBe(inherited);
    },
  );

  test.each([
    ["main", false],
    ["main", true],
    ["linked", false],
    ["linked", true],
  ] as const)(
    "patches a nested project in a %s Git worktree without changing its index (relative Git paths=%p)",
    async (kind, relativePaths) => {
      await using f = await repositoryFixture();
      const source = "nested/app.ts";
      await mkdir(f.path("nested"));
      await f.write(source, "original\n");
      f.git("add", source);
      f.git("commit", "-qm", "nested project");
      let root = f.directory;
      if (kind === "linked") {
        root = f.path("../linked worktree");
        f.git("worktree", "add", "--quiet", "--detach", root);
      }
      const index = gitIn(
        root,
        "rev-parse",
        "--path-format=absolute",
        "--git-path",
        "index",
      );
      const before = await readFile(index);
      const project = join(root, "nested");
      using _env = relativePaths
        ? gitEnvironment({ GIT_DIR: "../.git", GIT_WORK_TREE: ".." })
        : undefined;
      const outcome = await f.patch(["issue"], {
        currentDirectory: project,
        onCodex: async (_args, output) => {
          expect(output!.directory).toBe(project);
          await writeFile(join(project, "app.ts"), "fixed\n");
          return 0;
        },
      });
      expect(outcome.status, outcome.stdout).toBe(0);
      expect(outcome.result.files).toEqual([source]);
      expect(await readFile(index)).toEqual(before);
    },
  );

  test("reports actual changed files in full output", async () => {
    await using f = await repositoryFixture();
    const report = "One\u009ftwo.";
    const result = await f.patch(["issue", "--full-output"], {
      onCodex: async (_args, output) => {
        output!.stdout.write(report);
        await f.write("app.ts");
        await f.write("regression.test.ts");
        return 0;
      },
    });
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).not.toContain("\u009f");
    expect(result.result).toMatchObject({
      ok: true,
      data: {
        report,
        applied: true,
        filesChanged: 2,
        files: ["app.ts", "regression.test.ts"],
      },
    });
  });

  test("without Git, a metadata-only edit fails and a source edit succeeds", async () => {
    await using f = await repositoryFixture("directory");
    await mkdir(f.path(".svn"));
    await f.expectChanges([], () => f.write(".svn/wc.db"));
    await f.expectChanges(["app.ts"], () => f.write("app.ts"));
  });

  test.each(["committed", "unborn"] as const)(
    "ignores tracked and untracked SVN metadata from a %s Git subdirectory",
    async (kind) => {
      await using f = await repositoryFixture(kind);
      const source = "nested/.svn-backup/app.ts";
      const tracked = [".svn/tracked", "nested/.svn/tracked"];
      const untracked = [".svn/wc.db", "nested/.svn/wc.db"];
      for (const dir of [".svn", "nested/.svn", "nested/.svn-backup", "dist"])
        await mkdir(f.path(dir), { recursive: true });
      await f.write(".gitignore", "dist/\n");
      for (const name of [...tracked, source]) await f.write(name, "original");
      f.git("add", ".");
      if (kind === "committed") f.git("commit", "-qm", "tracked metadata");
      for (const name of untracked) await f.write(name, "original");
      await f.expectChanges(
        [source],
        async () => {
          for (const name of [
            ...tracked,
            ...untracked,
            "dist/output",
            ".git/temp",
            source,
          ])
            await f.write(name);
        },
        f.path("nested"),
      );
    },
  );

  test.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
    "patches unborn Git with unreadable tracked and untracked SVN metadata",
    async () => {
      await using f = await repositoryFixture("unborn");
      await mkdir(f.path(".svn"));
      await f.write(".svn/tracked");
      f.git("add", ".");
      await f.write(".svn/wc.db");
      for (const name of [".svn/tracked", ".svn/wc.db"]) {
        await chmod(f.path(name), 0);
        await expect(readFile(f.path(name))).rejects.toMatchObject({
          code: "EACCES",
        });
      }
      await f.expectChanges(["app.ts"], () => f.write("app.ts"));
    },
  );

  test("force-staged ignored paths remain visible in the unborn tree", async () => {
    await using f = await repositoryFixture("unborn");
    await f.write(".gitignore", "ignored*\n");
    const names = [
      "ignored staged",
      "ignored intent",
      "ignored assume-unchanged",
      "ignored skip-worktree",
    ];
    for (const name of names) await f.write(name, "original");
    f.git("add", "--force", names[0]!);
    f.git("add", "--force", "--intent-to-add", ...names.slice(1));
    f.git("update-index", "--assume-unchanged", "ignored assume-unchanged");
    f.git("update-index", "--skip-worktree", "ignored skip-worktree");
    await f.expectChanges(names.sort(), async () => {
      for (const name of names) await f.write(name);
    });
  });

  test.skipIf(process.platform === "win32")(
    "tracks ignored filenames with raw bytes and Git quoting characters",
    async () => {
      await using f = await repositoryFixture("unborn");
      f.git("config", "core.quotePath", "false");
      await f.write(".gitignore", "ignored*\n");
      const source = Buffer.concat([
        Buffer.from(f.path("ignored-")),
        process.platform === "darwin" ? Buffer.from("é") : Buffer.from([0xff]),
        Buffer.from('\n"\\\t\r.ts'),
      ]);
      await writeFile(source, "original\n");
      f.git("add", "--force", ".");
      await f.expectChanges(1, () => writeFile(source, "fixed\n"));
    },
  );

  test.each(["assume-unchanged", "skip-worktree", "core.ignorestat"])(
    "reports edits and deletions despite %s in unborn Git",
    async (flag) => {
      await using f = await repositoryFixture("unborn");
      const names = ["app.ts", "delete.ts", "keep.ts"];
      await f.write("delete.ts");
      await f.write("keep.ts");
      f.git("add", ".");
      if (flag === "core.ignorestat") f.git("config", flag, "true");
      else f.git("update-index", `--${flag}`, ...names);
      await f.expectChanges(["app.ts", "delete.ts"], async () => {
        await f.write("app.ts");
        await rm(f.path("delete.ts"));
      });
    },
  );

  test("detects same-size changes with racy unborn Git index timestamps", async () => {
    await using f = await repositoryFixture("unborn");
    f.git("config", "core.checkStat", "minimal");
    f.git("config", "core.trustctime", "false");
    const timestamp = new Date("2000-01-01T00:00:00Z");
    const reset = (name: string) => utimes(f.path(name), timestamp, timestamp);
    await reset("app.ts");
    f.git("add", "app.ts");
    await reset(".git/index");
    await f.write("app.ts", "unsafe!!\n");
    await reset("app.ts");
    await f.expectChanges(["app.ts"], async () => {
      await f.write("app.ts", "original\n");
      await reset("app.ts");
    });
  });

  test("detects source edits without creating a missing index", async () => {
    await using f = await repositoryFixture("unborn");
    await rm(f.path(".git/index"));
    await f.write(".gitignore", "dist/\n");
    await mkdir(f.path("dist"));
    await f.expectChanges(["app.ts"], async () => {
      await f.write("dist/output");
      await f.write("app.ts");
    });
  });

  test.each([
    ["missing commit", `${"1".repeat(40)}\n`],
    ["malformed ref", "broken\n"],
  ])("does not patch a Git checkout with a %s", async (_kind, ref) => {
    await using fixture = await repositoryFixture("unborn");
    await writeFile(
      join(fixture.directory, ".git", "refs", "heads", "main"),
      ref,
    );
    let started = false;
    const outcome = await fixture.patch(["Synthetic issue"], {
      onCodex: () => {
        started = true;
        return 0;
      },
    });
    expect(outcome.status).toBe(2);
    expect(started).toBe(false);
  });

  test.each(["committed", "directory"] as const)(
    "saved patch excludes pre-existing edits in a %s checkout",
    async (kind) => {
      await using fixture = await repositoryFixture(kind);
      const result = resultWithFindings(["high"]);
      await fixture.write("app.ts", "local edit");
      const outcome = await fixture.patch(["--scan", "scan-1"], {
        result,
        onWorkbench: () => savedScan(result, "scan-1", fixture.directory),
        onCodex: async (_args, output) => {
          await fixture.write("other.ts");
          completePatch(output, { files: ["app.ts"] });
          return 0;
        },
      });
      expect(outcome.status, outcome.stderr).toBe(2);
      expect(outcome.result).toMatchObject({
        files: ["other.ts"],
        patches: [{ status: "failed" }],
        error: { code: "PATCH_FAILED" },
      });
      expect(await readFile(fixture.path("app.ts"), "utf8")).toBe("local edit");
    },
  );

  test("a saved patch can report both sides of a rename", async () => {
    await using fixture = await repositoryFixture();
    const result = resultWithFindings(["high"]);
    const outcome = await fixture.patch(["--scan", "scan-1"], {
      result,
      onWorkbench: () => savedScan(result, "scan-1", fixture.directory),
      onCodex: async (_args, output) => {
        fixture.git("mv", "app.ts", "renamed.ts");
        completePatch(output, { files: ["app.ts", "renamed.ts"] });
        return 0;
      },
    });
    expect(outcome.status, outcome.stderr).toBe(0);
    expect(outcome.result.patches[0].status).toBe("verified");
  });

  test.each([
    ["verified", [], "0 files changed."],
    ["failed", ["app.ts"], "1 file changed."],
    ["failed", ["app.ts", "other.ts"], "2 files changed."],
    ["verified", ["app.ts"], "1 file changed."],
    ["no_change", ["app.ts"], "1 file changed."],
  ] as const)("saved patch %s with %j", async (status, paths, message) => {
    await using fixture = await repositoryFixture();
    const result = resultWithFindings(["high"]);
    result.findings.findings[0]!.locations[0]!.path = "app.ts";
    let turns = 0;
    const args = ["--scan", "scan-1", "--assess-patch-risk"];
    const outcome = await fixture.patch(args, {
      result,
      onWorkbench: () => savedScan(result, "scan-1", fixture.directory),
      onCodex: async (_args, output) => {
        turns++;
        for (const path of paths) await fixture.write(path);
        if (status === "failed") return 1;
        completePatch(output, paths.length ? { status, files: [] } : {});
        return 0;
      },
    });
    expect(turns).toBe(1);
    expect(outcome.stderr).not.toContain("Patch applied.");
    expect(outcome.status).toBe(2);
    expect(outcome.result).toMatchObject({
      ok: false,
      applied: paths.length > 0,
      patches: [{ status: "failed" }],
      files: [...paths],
      filesChanged: paths.length,
      error: {
        code: "PATCH_FAILED",
        message: expect.stringContaining(message),
      },
    });
    expect(outcome.stderr).toContain(
      paths.length ? message : "No patch was applied; 0 files changed.",
    );
  });
});
