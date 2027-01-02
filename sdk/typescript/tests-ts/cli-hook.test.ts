import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import { basename, join, relative } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { installPreCommitHook } from "../src/cli-hook.js";
import { git, gitFixtureEnv, initGitFixture } from "./git-fixture.js";
import { runCommand, writeSource } from "./support/shell.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "cli-hook-");
const linux = test.skipIf(process.platform !== "linux");
const posix = test.skipIf(process.platform === "win32");
const source = join(import.meta.dir, "../src/cli.ts");
const install = (
  target: string,
  cli = source,
  level: "high" | "medium" = "high",
) => installPreCommitHook(target, level, cli, target, gitFixtureEnv());

async function fixture() {
  const root = await temporaryDirectory();
  const repo = join(root, "primary");
  const linked = join(root, "linked checkout");
  const common = join(repo, ".git");
  const hook = join(common, "hooks", "pre-commit");
  const cli = join(root, "cli.js");
  const launcher = join(root, "cli-pre-commit.js");
  fs.writeFileSync(cli, "");
  fs.writeFileSync(
    launcher,
    'require("node:fs").writeFileSync("hook-ran", process.argv.at(-1))',
  );
  initGitFixture(repo, { "cli.js": "", "cli-pre-commit.js": "" });
  function addWorktree(from = repo) {
    git(from, "worktree", "add", "-q", "--detach", linked);
    return git(linked, "rev-parse", "--absolute-git-dir");
  }
  return { root, repo, linked, common, hook, cli, launcher, addWorktree };
}

async function expectCliError(runtime: string, target: string, reason: string) {
  const result = await runCommand(runtime, [source, "install-hook", target], {
    env: gitFixtureEnv(),
  });
  expect(result.status, result.stderr).toBe(2);
  expect(result.stderr).toContain(reason);
}

test("relative hooks require a checkout and reject its sibling's runtime", async () => {
  const { root, repo, linked, cli, addWorktree } = await fixture();
  const admin = join(root, "metadata");
  git(repo, "init", "-q", "--separate-git-dir", admin);
  addWorktree();
  const runtime = join(repo, basename(process.execPath));
  fs.copyFileSync(process.execPath, runtime);
  await expectCliError(runtime, linked, "outside");
  expect(fs.existsSync(join(admin, "hooks", "pre-commit"))).toBe(false);
  git(repo, "config", "core.hooksPath", ".custom hooks");
  await expect(install(linked, join(repo, "cli.js"))).rejects.toThrow(
    "outside",
  );
  const env = {
    ...gitFixtureEnv(),
    [process.platform === "win32" ? "Git_Config" : "GIT_CONFIG"]: "/dev/null",
  };
  await expect(
    installPreCommitHook(admin, "high", cli, admin, env),
  ).rejects.toThrow("core.hooksPath");
  const hook = join(linked, ".custom hooks", "pre-commit");
  expect(fs.existsSync(hook)).toBe(false);
  expect(fs.existsSync(join(admin, ".custom hooks"))).toBe(false);
  expect(await install(linked, cli, "medium")).toBe(hook);
  git(linked, "commit", "--allow-empty", "-qm", "run hook");
  expect(fs.readFileSync(join(linked, "hook-ran"), "utf8")).toBe("medium");
});

test("bare repositories share hooks but cannot use a linked checkout's CLI", async () => {
  const { root, repo, linked, addWorktree } = await fixture();
  const bare = join(root, "store.git");
  git(root, "clone", "-q", "--bare", repo, bare);
  addWorktree(bare);
  await expect(install(bare, join(linked, "cli.js"))).rejects.toThrow(
    "outside",
  );
  expect(await install(bare)).toBe(join(bare, "hooks", "pre-commit"));
});

test.each(["--local", "--worktree"])(
  "protects the primary checkout identified only by %s core.worktree",
  async (scope) => {
    const { root, repo, linked, common, addWorktree } = await fixture();
    const admin = join(root, "metadata");
    fs.renameSync(common, admin);
    if (scope === "--worktree")
      git(admin, "config", "extensions.worktreeConfig", "true");
    git(admin, "config", scope, "core.worktree", "../primary");
    addWorktree(admin);
    await expect(install(linked, join(repo, "cli.js"))).rejects.toThrow(
      "outside",
    );
    expect(fs.existsSync(join(admin, "hooks", "pre-commit"))).toBe(false);
  },
);

test("linked configuration permits relative includes and protects offline worktrees", async () => {
  const { root, repo, linked, common, hook, addWorktree } = await fixture();
  git(repo, "config", "extensions.worktreeConfig", "true");
  const admin = addWorktree();
  writeSource(admin, "local.inc", "[user]\nname = Fixture\n");
  git(linked, "config", "--worktree", "include.path", "local.inc");
  const other = join(root, "other");
  fs.mkdirSync(other);
  git(linked, "config", "--worktree", "core.worktree", relative(admin, other));
  git(linked, "checkout", "--", ".");
  fs.renameSync(linked, join(root, "offline"));
  await expect(install(repo, join(other, "cli.js"))).rejects.toThrow("outside");
  writeSource(common, "worktrees/archive/config.worktree", "[broken\n");
  expect(await install(common)).toBe(hook);
  fs.unlinkSync(hook);
  writeSource(admin, "config.worktree", "[broken\n");
  await expect(install(repo)).rejects.toThrow();
  expect(fs.existsSync(hook)).toBe(false);
});

test("an empty core.hooksPath is different from an explicit checkout root", async () => {
  const { repo } = await fixture();
  const subdir = join(repo, "sub");
  fs.mkdirSync(subdir);
  git(repo, "config", "core.hooksPath", "");
  await expect(install(subdir)).rejects.toThrow();
  expect(fs.existsSync(join(subdir, "pre-commit"))).toBe(false);
  git(repo, "config", "core.hooksPath", ".");
  expect(await install(subdir)).toBe(join(repo, "pre-commit"));
});

posix(
  "rejects hook paths that Git cannot traverse at commit time",
  async () => {
    const { repo } = await fixture();
    git(repo, "config", "core.hooksPath", "missing/../hooks");
    await expect(install(repo)).rejects.toMatchObject({ code: "ENOENT" });
    expect(fs.existsSync(join(repo, "hooks"))).toBe(false);
  },
);

posix("config.worktree FIFOs cannot block installation", async () => {
  const { repo, linked, hook, addWorktree } = await fixture();
  git(repo, "config", "extensions.worktreeConfig", "true");
  const config = join(addWorktree(), "config.worktree");
  execFileSync("mkfifo", [config]);
  // Closing our writer releases a blocked Git reader if the installer times out.
  await using _writer = await fs.promises.open(
    config,
    fs.constants.O_RDWR | fs.constants.O_NONBLOCK,
  );
  for (const target of [repo, linked])
    await expectCliError(process.execPath, target, "config.worktree");
  expect(fs.existsSync(hook)).toBe(false);
});

linux.each([".git", "commondir"])(
  "follows non-UTF-8 %s pointers",
  async (pointer) => {
    const { repo, linked, common, addWorktree } = await fixture();
    const admin = addWorktree();
    const raw = Buffer.concat([
      Buffer.from(pointer === ".git" ? admin : common),
      Buffer.from([255]),
    ]);
    if (pointer === ".git") {
      git(repo, "config", "extensions.worktreeConfig", "true");
      git(linked, "config", "--worktree", "include.path", "local.inc");
      fs.renameSync(admin, raw);
      fs.writeFileSync(
        join(linked, ".git"),
        Buffer.concat([Buffer.from("gitdir: "), raw]),
      );
    } else {
      fs.symlinkSync(common, raw);
      fs.writeFileSync(join(admin, "commondir"), raw);
    }
    await expect(install(repo, join(linked, "cli.js"))).rejects.toThrow(
      "outside",
    );
    if (pointer === ".git") {
      // A replacement-character alias must not select undecodable metadata.
      fs.symlinkSync(raw, raw.toString());
      await expect(install(linked)).rejects.toThrow("UTF-8");
    }
  },
);

linux("rejects lossy launcher and hook text", async () => {
  const { root, repo, launcher, cli, hook } = await fixture();
  const raw = Buffer.concat([Buffer.from(root + "/"), Buffer.from([255])]);
  fs.renameSync(launcher, raw);
  fs.writeFileSync(raw.toString(), "");
  fs.symlinkSync(raw, launcher);
  await expect(install(repo, cli)).rejects.toThrow("UTF-8");
  fs.unlinkSync(launcher);
  fs.symlinkSync(raw.toString(), launcher);
  await install(repo, cli);
  const original = fs.readFileSync(hook);
  const offset = original.lastIndexOf("\uFFFD");
  expect(offset).toBeGreaterThan(0);
  const edited = Buffer.concat([
    original.subarray(0, offset),
    Buffer.from([255]),
    original.subarray(offset + 3),
  ]);
  fs.writeFileSync(hook, edited);
  await expect(install(repo, cli)).rejects.toThrow("already exists");
  expect(fs.readFileSync(hook)).toEqual(edited);
});

test("a source launcher resolves cli.js before the cli.ts fallback", async () => {
  const { root, repo } = await fixture();
  writeSource(root, "cli.ts", "");
  writeSource(root, "cli-pre-commit.ts", 'import "./cli.js";');
  await expect(install(repo, join(root, "cli.ts"))).rejects.toThrow("CLI");
});

posix("rejects launcher aliases outside the CLI directory", async () => {
  const { root, repo, cli, launcher, hook } = await fixture();
  fs.unlinkSync(launcher);
  writeSource(root, "other/resolved.js", 'import "./cli.js";');
  fs.symlinkSync(cli, join(root, "other", "cli.js"));
  fs.symlinkSync("other/resolved.js", launcher);
  await expect(install(repo, cli)).rejects.toThrow("CLI");
  expect(fs.existsSync(hook)).toBe(false);
});

posix("only unedited hooks migrate from a launcher symlink", async () => {
  const { root, repo, cli, launcher, hook } = await fixture();
  await install(repo, cli);
  const legacy = fs.readFileSync(hook, "utf8");
  fs.renameSync(launcher, join(root, "resolved.js"));
  // Resolving ".." before the directory symlink would pick the trusted file.
  fs.mkdirSync(join(repo, "sub"));
  fs.symlinkSync(join(repo, "sub"), join(root, "alias"));
  writeSource(repo, "resolved.js", "");
  fs.symlinkSync("alias/../resolved.js", launcher);
  await expect(install(repo, cli)).rejects.toThrow("CLI");
  expect(fs.readFileSync(hook, "utf8")).toBe(legacy);
  fs.unlinkSync(launcher);
  fs.symlinkSync("resolved.js", launcher);
  const edited = legacy.replace("cli-pre-commit.js", "custom-script.js");
  fs.writeFileSync(hook, edited);
  await expect(install(repo, cli)).rejects.toThrow("already exists");
  expect(fs.readFileSync(hook, "utf8")).toBe(edited);
  fs.writeFileSync(hook, legacy);
  await install(repo, cli, "medium");
  const updated = fs.readFileSync(hook, "utf8");
  expect(updated).toContain("resolved.js");
  expect(updated).toContain("--fail-on-severity medium");
});
