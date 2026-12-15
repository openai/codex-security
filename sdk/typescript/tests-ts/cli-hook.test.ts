import {
  copyFile,
  readFile,
  rename,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { basename, join } from "node:path";
import { expect, test } from "bun:test";
import { installPreCommitHook } from "../src/cli-hook.js";
import { git, initGitFixture } from "./git-fixture.js";
import { runCommand } from "./support/shell.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const cliFiles = { "cli.js": "", "cli-pre-commit.js": "" };

async function expectRejectedHook(
  target: string,
  installation: string,
  admin: string,
) {
  const cli = join(installation, "cli.js");
  await expect(
    installPreCommitHook(target, "high", cli, target, process.env),
  ).rejects.toThrow("outside");
  await expect(
    readFile(join(admin, "hooks", "pre-commit")),
  ).rejects.toMatchObject({ code: "ENOENT" });
}

test.each(["--local", "--worktree"])(
  "hooks reject a primary checkout identified only by %s core.worktree",
  async (scope) => {
    await using temp = await scopedTemporaryDirectory("hook-primary-");
    const repo = join(temp.path, "primary");
    const admin = join(temp.path, "metadata");
    const linked = join(temp.path, "linked");
    initGitFixture(repo, cliFiles);
    await rename(join(repo, ".git"), admin);
    if (scope === "--worktree")
      git(admin, "config", "extensions.worktreeConfig", "true");
    git(admin, "config", scope, "core.worktree", "../primary");
    git(admin, "worktree", "add", "-q", "--detach", linked);
    await expectRejectedHook(linked, repo, admin);
  },
);

test.skipIf(process.platform !== "linux")(
  "hooks reject a CLI in a moved worktree with a non-UTF-8 Git directory",
  async () => {
    await using temp = await scopedTemporaryDirectory("hook-moved-");
    const repo = join(temp.path, "primary");
    initGitFixture(repo, cliFiles);
    // Git retains the original directory name in .git/worktrees after a move.
    const moved = await runCommand(
      "sh",
      [
        "-ec",
        String.raw`old=$(printf '../linked-\377')
          git worktree add -q --detach "$old"
          git worktree move "$old" ../linked`,
      ],
      { cwd: repo },
    );
    expect(moved.status, moved.stderr).toBe(0);
    await expectRejectedHook(
      repo,
      join(temp.path, "linked"),
      join(repo, ".git"),
    );
    const unrelated = join(temp.path, "unrelated");
    git(temp.path, "init", "-q", unrelated);
    const cli = join(temp.path, "linked", "cli.js");
    expect(
      await installPreCommitHook(
        unrelated,
        "high",
        cli,
        temp.path,
        process.env,
      ),
    ).toBe(join(unrelated, ".git", "hooks", "pre-commit"));
  },
);

test("a bare repository shares its hook and rejects tools in linked checkouts", async () => {
  await using temp = await scopedTemporaryDirectory("bare-hook-");
  const source = join(temp.path, "source");
  const bare = join(temp.path, "store.git");
  const linked = join(temp.path, "linked");
  initGitFixture(source, {
    "cli.js": "",
    "cli-pre-commit.js":
      'require("node:fs").writeFileSync("hook-ran", process.argv.at(-1))',
  });
  git(temp.path, "clone", "-q", "--bare", source, bare);
  git(bare, "worktree", "add", "-q", "--detach", linked);
  const install = (cli: string) =>
    installPreCommitHook(bare, "medium", cli, temp.path, process.env);

  await expect(install(join(linked, "cli.js"))).rejects.toThrow("outside");
  const runtime = join(linked, basename(process.execPath));
  await copyFile(process.execPath, runtime);
  const cli = join(import.meta.dir, "../src/cli.ts");
  const result = await runCommand(runtime, [cli, "install-hook", bare], {
    timeout: 30_000,
  });
  expect(result.status, result.stderr).toBe(2);
  expect(result.stderr).toContain("outside");

  const hook = join(bare, "hooks", "pre-commit");
  await expect(readFile(hook)).rejects.toMatchObject({ code: "ENOENT" });
  expect(await install(join(source, "cli.js"))).toBe(hook);
  git(linked, "commit", "--allow-empty", "-qm", "run shared hook");
  expect(await readFile(join(linked, "hook-ran"), "utf8")).toBe("medium");
});

test.skipIf(process.platform === "win32")(
  "upgrades an unedited hook pinned to the launcher's symlink",
  async () => {
    await using temp = await scopedTemporaryDirectory("launcher-link-");
    const repo = join(temp.path, "repo");
    git(temp.path, "init", "-q", repo);
    const cli = join(temp.path, "cli.js");
    const launcher = join(temp.path, "cli-pre-commit.js");
    const target = join(temp.path, "resolved.js");
    await writeFile(cli, "");
    await writeFile(launcher, "");
    const install = (level: "high" | "medium") =>
      installPreCommitHook(repo, level, cli, temp.path, process.env);
    const hook = await install("high");
    const legacy = await readFile(hook, "utf8");
    // Earlier installers pinned the sibling path even when it was a symlink.
    await rename(launcher, target);
    const local = join(repo, "local.js");
    await writeFile(local, "");
    await symlink(local, launcher);
    await expect(install("medium")).rejects.toThrow("outside");
    expect(await readFile(hook, "utf8")).toBe(legacy);
    await unlink(launcher);
    await symlink(target, launcher);

    const custom = legacy.replace("scan .", "scan /");
    await writeFile(hook, custom);
    await expect(install("medium")).rejects.toThrow("already exists");
    expect(await readFile(hook, "utf8")).toBe(custom);

    await writeFile(hook, legacy);
    await install("medium");
    const updated = await readFile(hook, "utf8");
    expect(updated).toContain("resolved.js");
    expect(updated).toContain("--fail-on-severity medium");
  },
);
