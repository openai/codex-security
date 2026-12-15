import { isUtf8 } from "node:buffer";
import { randomUUID } from "node:crypto";
import { constants, realpathSync } from "node:fs";
import {
  access,
  lstat,
  mkdir,
  open,
  realpath,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import { dirname, extname, join, relative, resolve } from "node:path";
import { sameCheckedFileDevice } from "./contract.js";
import {
  commandGitProtectionRoots,
  localGitProtectionRoots,
} from "./local-git-metadata.js";
import {
  canonicalConfigPath,
  resolveInputPath,
  resolveParentTraversal,
} from "./runtime.js";
import {
  REPORTABLE_SEVERITIES,
  type FailureSeverity,
} from "./scan-settings.js";
import {
  nullIfMissingPath,
  readGitPointer,
  readTrustedGit,
  resolveTargetPath,
  trustedGitCommand,
  UNSUPPORTED_GIT_ENVIRONMENT,
} from "./targets.js";
import { isWithin, type TrustedExecutable } from "./trusted-executable.js";

async function sharesGitDirectory(
  git: TrustedExecutable,
  common: string,
  dir: string,
  environment: NodeJS.ProcessEnv,
) {
  const enclosing = await localGitProtectionRoots(dir, environment);
  if (enclosing.some((path) => relative(common, path) === "")) return true;

  // Moving a checkout leaves its original name in .git/worktrees. If the
  // pointer cannot be decoded as UTF-8, let Git follow it using native bytes.
  for (const root of enclosing) {
    if (!isWithin(root, dir)) continue;
    const marker = join(root, ".git");
    if (!(await lstat(marker).catch(nullIfMissingPath))?.isFile()) continue;
    const pointer = await readGitPointer(marker, undefined, "latin1");
    if (
      !pointer.startsWith("gitdir: ") ||
      isUtf8(Buffer.from(pointer, "latin1"))
    )
      continue;
    const storage = await readTrustedGit(git, root, [
      "--git-dir=.git",
      "rev-parse",
      "--path-format=absolute",
      "--git-common-dir",
    ]);
    if (relative(common, await canonicalConfigPath(storage)) === "")
      return true;
  }
  return false;
}

async function configuredPrimary(git: TrustedExecutable, common: string) {
  // A primary checkout can have no .git marker. Read its own config.worktree
  // from the common directory without requiring that checkout to be mounted.
  const primary = await readTrustedGit(git, common, [
    "--git-dir=.",
    "--work-tree=.",
    "config",
    "--default",
    "",
    "--get",
    "core.worktree",
  ]);
  if (!primary) return null;
  return realpath(resolveTargetPath(primary, common)).catch(nullIfMissingPath);
}

export async function installPreCommitHook(
  target: string,
  threshold: FailureSeverity,
  cli: string,
  cwd: string,
  environment: NodeJS.ProcessEnv,
) {
  const requested = resolveInputPath(target, cwd, environment);
  const repository = await resolveParentTraversal(requested);
  const selection = { cwd, requestedPaths: [resolve(requested)] };
  const roots = await commandGitProtectionRoots(
    repository,
    environment,
    undefined,
    selection,
  );
  const git = await trustedGitCommand(repository, true, environment, roots);
  const runtime = realpathSync(process.execPath);
  const sibling = join(dirname(cli), `cli-pre-commit${extname(cli)}`);
  const launcher = realpathSync(sibling);
  const gitPath = async (...args: string[]) => {
    const command = ["rev-parse", "--path-format=absolute", ...args];
    return canonicalConfigPath(await readTrustedGit(git, repository, command));
  };
  const common = await gitPath("--git-common-dir");
  const primary = await configuredPrimary(git, common);

  // A bare repository can supply the shared hook without having a toplevel.
  const bare = await readTrustedGit(git, repository, [
    "rev-parse",
    "--is-bare-repository",
  ]);
  const selected = bare === "true" ? null : await gitPath("--show-toplevel");

  for (const dir of new Set([runtime, cli, launcher].map(dirname))) {
    if (
      (selected && isWithin(selected, dir)) ||
      (primary && isWithin(primary, dir)) ||
      (await sharesGitDirectory(git, common, dir, environment))
    )
      throw new Error(
        "Install the CLI and runtime outside all worktrees of this repository.",
      );
  }
  const hook = join(await gitPath("--git-path", "hooks"), "pre-commit");
  // Git uses a POSIX shell for hooks on every platform.
  const quote = (path: string) => `'${path.replaceAll("'", `'"'"'`)}'`;
  const command = (path: string) => `${quote(runtime)} ${quote(path)}`;
  await installManagedHook(
    hook,
    command(launcher),
    command(sibling),
    command(cli),
    threshold,
  );
  return hook;
}

async function installManagedHook(
  hook: string,
  command: string,
  previousLauncher: string,
  previousCommand: string,
  threshold: FailureSeverity,
): Promise<void> {
  const header = "#!/bin/sh\nset -eu\n";
  const variables = [...UNSUPPORTED_GIT_ENVIRONMENT];
  const previousUnset = `unset ${variables.join(" ")}\n`;
  const unset = `unset ${variables.filter((name) => name !== "GIT_INDEX_FILE").join(" ")}\n`;
  const scan = (launcher: string, level: FailureSeverity) =>
    `exec ${launcher} scan . --working-tree --fail-on-severity ${level}\n`;
  const contents = header + unset + scan(command, threshold);
  await mkdir(dirname(hook), { recursive: true });
  try {
    await writeFile(hook, contents, { flag: "wx", mode: 0o755 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  }

  const refuse = () =>
    new Error(
      `A pre-commit hook already exists at ${hook}. Review it before installing another hook.`,
    );
  // Earlier hooks pinned the sibling path before resolving launcher symlinks.
  // Accept that exact spelling only for migration. New hooks pin the real file.
  const templates = REPORTABLE_SEVERITIES.flatMap((level) => [
    header + unset + scan(command, level),
    header + previousUnset + scan(command, level),
    header + unset + scan(previousLauncher, level),
    header + previousUnset + scan(previousLauncher, level),
    header + previousUnset + scan(previousCommand, level),
    header + unset + scan(previousCommand, level),
    header +
      "unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE\n" +
      scan(previousCommand, level),
    header + scan(previousCommand, level),
    header + scan("npx --no-install codex-security", level),
  ]);
  const selected = await lstat(hook, { bigint: true });
  if (!selected.isFile()) throw refuse();
  const executableMode = (Number(selected.mode) & 0o777) | 0o100;
  const flags =
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
  const file = await open(hook, flags);
  try {
    const opened = await file.stat({ bigint: true });
    const checked = { path: hook, metadata: selected };
    if (
      !opened.isFile() ||
      !(await sameCheckedFileDevice(file, checked, opened)) ||
      opened.nlink !== 1n ||
      opened.size > Math.max(...templates.map((t) => Buffer.byteLength(t)))
    )
      throw refuse();
    const previous = await file.readFile("utf8");
    if (!templates.includes(previous)) throw refuse();
    if (previous === contents) {
      if (process.platform !== "win32") {
        if (!(opened.mode & 0o100n)) await file.chmod(executableMode);
        await access(hook, constants.X_OK);
      }
      return;
    }
  } finally {
    // Windows can deny replacement while the destination is open.
    await file.close();
  }

  const staged = `${hook}.${randomUUID()}.tmp`;
  const replacement = await open(staged, "wx", 0o600);
  try {
    try {
      await replacement.writeFile(contents);
      if (process.platform !== "win32") await replacement.chmod(executableMode);
    } finally {
      await replacement.close();
    }
    const current = await lstat(hook, { bigint: true });
    if (
      !current.isFile() ||
      current.dev !== selected.dev ||
      current.ino !== selected.ino ||
      current.ctimeNs !== selected.ctimeNs ||
      current.nlink !== selected.nlink
    )
      throw refuse();
    await rename(staged, hook);
    if (process.platform !== "win32") await access(hook, constants.X_OK);
  } finally {
    await rm(staged, { force: true });
  }
}
