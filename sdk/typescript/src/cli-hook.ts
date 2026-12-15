import { randomUUID } from "node:crypto";
import { constants, realpathSync } from "node:fs";
import {
  access,
  lstat,
  mkdir,
  open,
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
  readTrustedGit,
  trustedGitCommand,
  UNSUPPORTED_GIT_ENVIRONMENT,
} from "./targets.js";
import { isWithin } from "./trusted-executable.js";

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
  const launcher = realpathSync(
    join(dirname(cli), `cli-pre-commit${extname(cli)}`),
  );
  const gitPath = async (...args: string[]) => {
    const command = ["rev-parse", "--path-format=absolute", ...args];
    return canonicalConfigPath(await readTrustedGit(git, repository, command));
  };
  const root = await gitPath("--show-toplevel");
  const common = await gitPath("--git-common-dir");
  // A branch switch or worktree removal can replace the pinned executable even
  // with separate hooks. Git's worktree list can omit a separate primary checkout.
  for (const dir of new Set([runtime, cli, launcher].map(dirname))) {
    const enclosing = await localGitProtectionRoots(dir, environment);
    if (
      isWithin(root, dir) ||
      enclosing.some((path) => relative(common, path) === "")
    )
      throw new Error(
        "Install the CLI and runtime outside all worktrees of this repository.",
      );
  }
  const hook = join(await gitPath("--git-path", "hooks"), "pre-commit");
  // Git uses a POSIX shell for hooks on every platform.
  const quote = (path: string) => `'${path.replaceAll("'", `'"'"'`)}'`;
  const command = (path: string) => `${quote(runtime)} ${quote(path)}`;
  await installManagedHook(hook, command(launcher), command(cli), threshold);
  return hook;
}

async function installManagedHook(
  hook: string,
  command: string,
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
  const templates = REPORTABLE_SEVERITIES.flatMap((level) => [
    header + unset + scan(command, level),
    header + previousUnset + scan(command, level),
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
