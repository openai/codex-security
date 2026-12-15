import {
  copyFile,
  mkdir,
  readFile,
  rename,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { basename, join, relative } from "node:path";
import { expect, test } from "bun:test";
import { installPreCommitHook } from "../src/cli-hook.js";
import { git, initGitFixture } from "./git-fixture.js";
import { runCommand } from "./support/shell.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const cliFiles = { "cli.js": "", "cli-pre-commit.js": "" };

async function expectNoHook(path: string) {
  await expect(readFile(path)).rejects.toMatchObject({ code: "ENOENT" });
}

async function expectRejectedHook(
  target: string,
  installation: string,
  admin: string,
  environment = process.env,
) {
  const cli = join(installation, "cli.js");
  await expect(
    installPreCommitHook(target, "high", cli, target, environment),
  ).rejects.toThrow("outside");
  await expectNoHook(join(admin, "hooks", "pre-commit"));
}

async function localRuntime(directory: string) {
  const runtime = join(directory, basename(process.execPath));
  await copyFile(process.execPath, runtime);
  const cli = join(import.meta.dir, "../src/cli.ts");
  return async (target: string) => {
    const result = await runCommand(runtime, [cli, "install-hook", target], {
      timeout: 30_000,
    });
    expect(result.status, result.stderr).toBe(2);
    expect(result.stderr).toContain("outside");
  };
}

test("hooks reject runtimes in a separate primary checkout even with custom hooks", async () => {
  await using temp = await scopedTemporaryDirectory("hook-runtime-");
  const repo = join(temp.path, "primary");
  const linked = join(temp.path, "linked checkout");
  const admin = join(temp.path, "metadata");
  initGitFixture(repo, { "src/file": "fixture" });
  // Git lists the metadata directory as the primary worktree here.
  git(repo, "init", "-q", "--separate-git-dir", admin);
  git(repo, "worktree", "add", "-q", "--detach", linked);
  const expectRejected = await localRuntime(repo);
  await expectRejected(join(repo, "src"));
  await expectRejected(linked);
  await expectNoHook(join(admin, "hooks", "pre-commit"));

  git(repo, "config", "core.hooksPath", ".custom hooks");
  await expectRejected(linked);
  await expectNoHook(join(linked, ".custom hooks", "pre-commit"));
});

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
    const empty = join(temp.path, "empty-config");
    await writeFile(empty, "");
    await expectRejectedHook(linked, repo, admin, {
      ...process.env,
      GIT_CONFIG: empty,
    });
  },
);

test("hooks reject a CLI in a linked checkout redirected by core.worktree", async () => {
  await using temp = await scopedTemporaryDirectory("hook-redirect-");
  const repo = join(temp.path, "primary");
  const linked = join(temp.path, "linked");
  const other = join(temp.path, "other");
  initGitFixture(repo, cliFiles);
  git(repo, "config", "extensions.worktreeConfig", "true");
  git(repo, "worktree", "add", "-q", "--detach", linked);
  await mkdir(other);
  const admin = git(linked, "rev-parse", "--absolute-git-dir");
  git(linked, "config", "--worktree", "core.worktree", relative(admin, other));
  git(linked, "checkout", "--", ".");
  await expectRejectedHook(repo, other, join(repo, ".git"));
  // Git can still use the registered admin when the marker is offline.
  await rename(linked, join(temp.path, "offline"));
  await expectRejectedHook(repo, other, join(repo, ".git"));
});

test.skipIf(process.platform !== "linux").each([
  [
    ".git",
    // Leave core.worktree unset so only the original, non-UTF-8 Git
    // directory can tie the moved checkout to the selected repository.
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
    await using temp = await scopedTemporaryDirectory("hook-moved-");
    const repo = join(temp.path, "primary");
    initGitFixture(repo, cliFiles);
    const setup = await runCommand("sh", ["-ec", script], { cwd: repo });
    expect(setup.status, setup.stderr).toBe(0);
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
  await expectRejectedHook(bare, linked, bare);
  const expectRejected = await localRuntime(linked);
  await expectRejected(bare);

  const hook = join(bare, "hooks", "pre-commit");
  await expectNoHook(hook);
  const cli = join(source, "cli.js");
  expect(
    await installPreCommitHook(bare, "medium", cli, temp.path, process.env),
  ).toBe(hook);
  git(linked, "commit", "--allow-empty", "-qm", "run shared hook");
  expect(await readFile(join(linked, "hook-ran"), "utf8")).toBe("medium");
});

test("Git metadata paths can select a shared hook without a toplevel", async () => {
  await using temp = await scopedTemporaryDirectory("hook-metadata-");
  const repo = join(temp.path, "primary");
  const linked = join(temp.path, "linked");
  initGitFixture(repo, { file: "" });
  git(repo, "config", "extensions.worktreeConfig", "true");
  git(repo, "worktree", "add", "-q", "--detach", linked);
  git(linked, "config", "--worktree", "include.path", "local.inc");
  const cli = join(import.meta.dir, "../src/cli.ts");
  for (const checkout of [repo, linked]) {
    const admin = git(checkout, "rev-parse", "--absolute-git-dir");
    expect(
      await installPreCommitHook(admin, "high", cli, temp.path, process.env),
    ).toBe(join(repo, ".git", "hooks", "pre-commit"));
  }
});

test.skipIf(process.platform !== "linux")(
  "hooks reject a launcher whose native path is not UTF-8",
  async () => {
    await using temp = await scopedTemporaryDirectory("hook-bytes-");
    const repo = join(temp.path, "repo");
    git(temp.path, "init", "-q", repo);
    const cli = join(temp.path, "cli.js");
    const target = Buffer.concat([
      Buffer.from(temp.path + "/"),
      Buffer.from([255]),
    ]);
    await writeFile(cli, "");
    await writeFile(target, "");
    // Lossy decoding would pin this other file in the hook.
    await writeFile(target.toString(), "");
    await symlink(target, join(temp.path, "cli-pre-commit.js"));
    await expect(
      installPreCommitHook(repo, "high", cli, temp.path, process.env),
    ).rejects.toThrow("UTF-8");
    await expectNoHook(join(repo, ".git", "hooks", "pre-commit"));
  },
);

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
    // Resolve the directory link before "..", even if the lexical path exists.
    await mkdir(join(repo, "sub"));
    await symlink(join(repo, "sub"), join(temp.path, "alias"));
    await writeFile(join(repo, "resolved.js"), "");
    await symlink("alias/../resolved.js", launcher);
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
