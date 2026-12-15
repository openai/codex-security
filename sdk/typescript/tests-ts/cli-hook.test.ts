import { execFileSync } from "node:child_process";
import { constants } from "node:fs";
import * as fs from "node:fs/promises";
import { basename, dirname, join, relative } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { installPreCommitHook } from "../src/cli-hook.js";
import { git, initGitFixture } from "./git-fixture.js";
import { runCommand } from "./support/shell.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures("cli-hook-");
afterEach(cleanup);

const linux = test.skipIf(process.platform !== "linux");
const posix = test.skipIf(process.platform === "win32");
const source = join(import.meta.dir, "../src/cli.ts");
const cliFiles = { "cli.js": "", "cli-pre-commit.js": "" };
const hookAt = (admin: string) => join(admin, "hooks", "pre-commit");
const install = (
  target: string,
  cli = source,
  level: "high" | "medium" = "high",
) => installPreCommitHook(target, level, cli, process.cwd(), process.env);

async function expectNoHook(path: string) {
  await expect(fs.readFile(path)).rejects.toMatchObject({ code: "ENOENT" });
}

async function expectRejectedHook(
  target: string,
  installation: string,
  admin = join(target, ".git"),
  environment = process.env,
) {
  const cli = join(installation, "cli.js");
  await expect(
    installPreCommitHook(target, "high", cli, target, environment),
  ).rejects.toThrow("outside");
  await expectNoHook(hookAt(admin));
}

async function localRuntime(directory: string) {
  const runtime = join(directory, basename(process.execPath));
  await fs.copyFile(process.execPath, runtime);
  return (target: string) => expectCliError(runtime, target, "outside");
}

async function expectCliError(runtime: string, target: string, reason: string) {
  const result = await runCommand(runtime, [source, "install-hook", target], {
    timeout: 30_000,
  });
  expect(result.status, result.stderr).toBe(2);
  expect(result.stderr).toContain(reason);
}

async function linkedCheckout() {
  const root = await temporaryDirectory();
  const repo = join(root, "primary");
  const linked = join(root, "linked");
  initGitFixture(repo, cliFiles);
  git(repo, "config", "extensions.worktreeConfig", "true");
  git(repo, "worktree", "add", "-q", "--detach", linked);
  const admin = git(linked, "rev-parse", "--absolute-git-dir");
  return { root, repo, linked, admin, common: join(repo, ".git") };
}

test("hooks reject runtimes in a separate primary checkout even with custom hooks", async () => {
  const root = await temporaryDirectory();
  const repo = join(root, "primary");
  const linked = join(root, "linked checkout");
  const admin = join(root, "metadata");
  initGitFixture(repo, { "src/file": "fixture" });
  // Git lists the metadata directory as the primary worktree here.
  git(repo, "init", "-q", "--separate-git-dir", admin);
  git(repo, "worktree", "add", "-q", "--detach", linked);
  const expectRejected = await localRuntime(repo);
  await expectRejected(join(repo, "src"));
  await expectRejected(linked);
  await expectNoHook(hookAt(admin));
  git(repo, "config", "core.hooksPath", ".custom hooks");
  await expectRejected(linked);
  await expectNoHook(join(linked, ".custom hooks", "pre-commit"));
});

test.each(["--local", "--worktree"])(
  "hooks reject a primary checkout identified only by %s core.worktree",
  async (scope) => {
    const root = await temporaryDirectory();
    const repo = join(root, "primary");
    const admin = join(root, "metadata");
    const linked = join(root, "linked");
    initGitFixture(repo, cliFiles);
    await fs.rename(join(repo, ".git"), admin);
    if (scope === "--worktree")
      git(admin, "config", "extensions.worktreeConfig", "true");
    git(admin, "config", scope, "core.worktree", "../primary");
    git(admin, "worktree", "add", "-q", "--detach", linked);
    await expectRejectedHook(linked, repo, admin);
    const empty = join(root, "empty-config");
    await fs.writeFile(empty, "");
    await expectRejectedHook(linked, repo, admin, {
      ...process.env,
      GIT_CONFIG: empty,
    });
  },
);

test("hooks respect linked core.worktree even with the marker offline", async () => {
  const { root, repo, linked, admin } = await linkedCheckout();
  const other = join(root, "other");
  await fs.mkdir(other);
  git(linked, "config", "--worktree", "core.worktree", relative(admin, other));
  git(linked, "checkout", "--", ".");
  await expectRejectedHook(repo, other);
  await fs.rename(linked, join(root, "offline"));
  await expectRejectedHook(repo, other);
});

test("hooks ignore an archived config without a worktree registration", async () => {
  const { repo, common } = await linkedCheckout();
  const archive = join(common, "worktrees", "archive");
  await fs.mkdir(archive);
  const config = join(archive, "config.worktree");
  git(repo, "config", "--file", config, "core.worktree", dirname(source));
  expect(await install(repo)).toBe(hookAt(common));
});

posix("hooks reject a config.worktree FIFO without blocking", async () => {
  const { repo, linked, admin, common } = await linkedCheckout();
  const config = join(admin, "config.worktree");
  execFileSync("mkfifo", [config]);
  // Closing our writer releases a blocked Git reader if the installer times out.
  await using _writer = await fs.open(
    config,
    constants.O_RDWR | constants.O_NONBLOCK,
  );
  for (const target of [repo, linked])
    await expectCliError(process.execPath, target, "config.worktree");
  await expectNoHook(hookAt(common));
});

linux.each([
  [
    ".git",
    // A move leaves the original name under .git/worktrees.
    String.raw`old=$(printf '../linked-\377')
      git config extensions.worktreeConfig true
      git worktree add -q --detach "$old"
      git worktree move "$old" ../linked
      git -C ../linked config --worktree include.path local.inc`,
  ],
  [
    "commondir",
    String.raw`git worktree add -q --detach ../linked
      meta=$(git -C ../linked rev-parse --absolute-git-dir)
      alias=$(printf 'alias-\377')
      ln -s "$PWD/.git" "$meta/$alias"
      printf '%s\n' "$alias" > "$meta/commondir"`,
  ],
] as const)(
  "hooks identify a linked checkout through a non-UTF-8 %s pointer",
  async (_, script) => {
    const root = await temporaryDirectory();
    const repo = join(root, "primary");
    const linked = join(root, "linked");
    initGitFixture(repo, cliFiles);
    const setup = await runCommand("sh", ["-ec", script], { cwd: repo });
    expect(setup.status, setup.stderr).toBe(0);
    await expectRejectedHook(repo, linked);
    const unrelated = join(root, "unrelated");
    git(root, "init", "-q", unrelated);
    expect(await install(unrelated, join(linked, "cli.js"))).toBe(
      hookAt(join(unrelated, ".git")),
    );
  },
);

test("a bare repository shares its hook and rejects tools in linked checkouts", async () => {
  const root = await temporaryDirectory();
  const tools = join(root, "source");
  const bare = join(root, "store.git");
  const linked = join(root, "linked");
  initGitFixture(tools, {
    "cli.js": "",
    "cli-pre-commit.js":
      'require("node:fs").writeFileSync("hook-ran", process.argv.at(-1))',
  });
  git(root, "clone", "-q", "--bare", tools, bare);
  git(bare, "worktree", "add", "-q", "--detach", linked);
  await expectRejectedHook(bare, linked, bare);
  const expectRejected = await localRuntime(linked);
  await expectRejected(bare);
  await expectNoHook(hookAt(bare));
  expect(await install(bare, join(tools, "cli.js"), "medium")).toBe(
    hookAt(bare),
  );
  git(linked, "commit", "--allow-empty", "-qm", "run shared hook");
  expect(await fs.readFile(join(linked, "hook-ran"), "utf8")).toBe("medium");
});

test("Git metadata paths can select a shared hook without a toplevel", async () => {
  const { linked, admin, common } = await linkedCheckout();
  git(linked, "config", "--worktree", "include.path", "local.inc");
  for (const target of [common, admin])
    expect(await install(target)).toBe(hookAt(common));
});

async function launcherFixture() {
  const root = await temporaryDirectory();
  const repo = join(root, "repo");
  git(root, "init", "-q", repo);
  const cli = join(root, "cli.js");
  await fs.writeFile(cli, "");
  const hook = hookAt(join(repo, ".git"));
  const launcher = join(root, "cli-pre-commit.js");
  const run = (level: "high" | "medium" = "high") => install(repo, cli, level);
  async function expectPreserved(edit: Buffer | string) {
    await fs.writeFile(hook, edit);
    await expect(run("medium")).rejects.toThrow("already exists");
    expect(await fs.readFile(hook)).toEqual(Buffer.from(edit));
  }
  return { root, repo, cli, launcher, hook, run, expectPreserved };
}

linux("invalid UTF-8 cannot alias a launcher or an edited hook", async () => {
  const { root, launcher, hook, run, expectPreserved } =
    await launcherFixture();
  const bytes = Buffer.concat([
    Buffer.from(root + "/"),
    Buffer.from([255]),
    Buffer.from(".js"),
  ]);
  const decoded = bytes.toString();
  await fs.writeFile(bytes, "");
  await fs.writeFile(decoded, "");
  await fs.symlink(bytes, launcher);
  await expect(run()).rejects.toThrow("UTF-8");
  await expectNoHook(hook);

  await fs.unlink(launcher);
  await fs.symlink(decoded, launcher);
  await run();
  const original = await fs.readFile(hook);
  const offset = original.lastIndexOf("\uFFFD");
  expect(offset).toBeGreaterThan(0);
  const edited = Buffer.concat([
    original.subarray(0, offset),
    Buffer.from([255]),
    original.subarray(offset + 3),
  ]);
  await expectPreserved(edited);
});

test("a source launcher resolves cli.js before the cli.ts fallback", async () => {
  const { root, repo, hook } = await launcherFixture();
  const sourceCli = join(root, "cli.ts");
  await fs.writeFile(sourceCli, "");
  await fs.writeFile(join(root, "cli-pre-commit.ts"), 'import "./cli.js";');
  await expect(install(repo, sourceCli)).rejects.toThrow("CLI");
  await expectNoHook(hook);
});

posix("a resolved launcher must import the installing CLI", async () => {
  const { root, repo, cli, launcher, hook, run } = await launcherFixture();
  const other = join(root, "other");
  await fs.mkdir(other);
  const imported = join(other, "cli.js");
  const target = join(other, "cli-pre-commit.js");
  await fs.writeFile(target, 'import "./cli.js";');
  await fs.symlink(target, launcher);
  await fs.writeFile(join(repo, "cli.js"), "");
  await fs.symlink(join(repo, "cli.js"), imported);
  await expect(run()).rejects.toThrow("CLI");
  await expectNoHook(hook);
  await fs.unlink(imported);
  await fs.symlink(cli, imported);
  expect(await run()).toBe(hook);
});

posix("only unedited hooks migrate from a launcher symlink", async () => {
  const { root, repo, cli, launcher, hook, run, expectPreserved } =
    await launcherFixture();
  const target = join(root, "resolved.js");
  await fs.writeFile(launcher, "");
  await run();
  const legacy = await fs.readFile(hook, "utf8");
  await fs.rename(launcher, target);
  // Resolve the directory link before "..", even if the lexical path exists.
  await fs.mkdir(join(repo, "sub"));
  await fs.symlink(join(repo, "sub"), join(root, "alias"));
  await fs.writeFile(join(repo, "resolved.js"), "");
  await fs.symlink(cli, join(repo, "cli.js"));
  await fs.symlink("alias/../resolved.js", launcher);
  await expect(run("medium")).rejects.toThrow("outside");
  expect(await fs.readFile(hook, "utf8")).toBe(legacy);
  await fs.unlink(launcher);
  await fs.symlink(target, launcher);

  await expectPreserved(legacy.replace("scan .", "scan /"));

  await fs.writeFile(hook, legacy);
  await run("medium");
  const updated = await fs.readFile(hook, "utf8");
  expect(updated).toContain("resolved.js");
  expect(updated).toContain("--fail-on-severity medium");
});
