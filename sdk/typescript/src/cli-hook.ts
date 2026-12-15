import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import {
  access,
  lstat,
  mkdir,
  open,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import { dirname, join, relative } from "node:path";
import { canonicalConfigPath } from "./runtime.js";
import {
  REPORTABLE_SEVERITIES,
  type FailureSeverity,
} from "./scan-settings.js";
import { UNSUPPORTED_GIT_ENVIRONMENT } from "./targets.js";
import { isWithin, type TrustedExecutable } from "./trusted-executable.js";

export async function preCommitHookPath(
  repository: string,
  git: TrustedExecutable,
  installation: readonly string[],
): Promise<string> {
  const run = (cwd: string, ...args: string[]) =>
    execFileSync(git.executable, ["-C", cwd, ...args], {
      encoding: "utf8",
      env: git.environment,
    }).replace(/\r?\n$/u, "");
  const hooks = (cwd: string) =>
    run(cwd, "rev-parse", "--path-format=absolute", "--git-path", "hooks");
  const directory = hooks(repository);
  const containsInstallation = (root: string) =>
    installation.some((path) => isWithin(root, path));
  const refuse = () => {
    throw new Error(
      "Install the CLI and runtime outside all worktrees sharing this pre-commit hook.",
    );
  };
  const root = run(repository, "rev-parse", "--show-toplevel");
  if (containsInstallation(await canonicalConfigPath(root))) refuse();

  // Linked worktrees share hooks by default, but core.hooksPath can give
  // each checkout its own directory. Ask Git only about relevant siblings.
  const entries = run(repository, "worktree", "list", "--porcelain", "-z");
  for (const entry of entries.split("\0")) {
    if (!entry.startsWith("worktree ")) continue;
    const sibling = entry.slice("worktree ".length);
    if (
      sibling === root ||
      !containsInstallation(await canonicalConfigPath(sibling))
    )
      continue;
    if (
      relative(
        await canonicalConfigPath(directory),
        await canonicalConfigPath(hooks(sibling)),
      ) === ""
    )
      refuse();
  }
  return join(directory, "pre-commit");
}

export async function installManagedHook(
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
  const file = await open(
    hook,
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  );
  try {
    const opened = await file.stat({ bigint: true });
    if (
      !opened.isFile() ||
      opened.dev !== selected.dev ||
      opened.ino !== selected.ino ||
      opened.nlink !== 1n ||
      opened.size > Math.max(...templates.map((t) => Buffer.byteLength(t)))
    )
      throw refuse();
    const previous = await file.readFile("utf8");
    if (!templates.includes(previous)) throw refuse();
    if (previous === contents) {
      if (process.platform !== "win32") {
        try {
          await access(hook, constants.X_OK);
        } catch {
          await file.chmod((Number(opened.mode) & 0o777) | 0o100);
          await access(hook, constants.X_OK);
        }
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
      if (process.platform !== "win32")
        await replacement.chmod((Number(selected.mode) & 0o777) | 0o100);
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
