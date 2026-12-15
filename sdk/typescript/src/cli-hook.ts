import { isUtf8 } from "node:buffer";
import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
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
  configuredWorktrees,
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
  readTrustedGit,
  trustedGitCommand,
  UNSUPPORTED_GIT_ENVIRONMENT,
} from "./targets.js";
import { isWithin } from "./trusted-executable.js";

async function executablePath(path: string) {
  const resolved = await realpath(path, { encoding: "buffer" });
  if (!isUtf8(resolved))
    throw new Error("Hook executable paths must use UTF-8.");
  return resolved.toString();
}

export async function installPreCommitHook(
  target: string,
  threshold: FailureSeverity,
  entrypoint: string,
  cwd: string,
  environment: NodeJS.ProcessEnv,
) {
  const requested = resolveInputPath(target, cwd, environment);
  const repository = await resolveParentTraversal(requested);
  const roots = await commandGitProtectionRoots(
    repository,
    environment,
    undefined,
    { cwd, requestedPaths: [resolve(requested)], checkConfig: true },
  );
  const git = await trustedGitCommand(repository, true, environment, roots);
  // On Linux Node can already have replaced undecodable bytes in execPath.
  const runtime = await executablePath(
    process.platform === "linux" && process.execPath.includes("\uFFFD")
      ? "/proc/self/exe"
      : process.execPath,
  );
  const cli = await executablePath(entrypoint);
  const sibling = join(dirname(cli), `cli-pre-commit${extname(cli)}`);
  const launcher = await executablePath(sibling);
  const gitPath = async (...args: string[]) => {
    const command = ["rev-parse", "--path-format=absolute", ...args];
    return canonicalConfigPath(await readTrustedGit(git, repository, command));
  };
  const common = await gitPath("--git-common-dir");
  const worktrees = await configuredWorktrees(git, repository, common);
  const inside = await readTrustedGit(git, repository, [
    "rev-parse",
    "--is-inside-work-tree",
  ]);
  if (inside === "true") worktrees.push(await gitPath("--show-toplevel"));

  for (const dir of new Set([runtime, cli, launcher].map(dirname))) {
    if (
      worktrees.some((root) => isWithin(root, dir)) ||
      (await localGitProtectionRoots(dir, environment)).some(
        (path) => relative(common, path) === "",
      )
    )
      throw new Error(
        "Install the CLI and runtime outside all worktrees of this repository.",
      );
  }
  // The launcher imports ./cli.js from its resolved directory. Bun also
  // tries cli.ts for a source checkout if the JavaScript file is absent.
  const directory = dirname(launcher);
  let imported = await executablePath(join(directory, "cli.js")).catch(
    nullIfMissingPath,
  );
  if (!imported && extname(cli) === ".ts")
    imported = await executablePath(join(directory, "cli.ts")).catch(
      nullIfMissingPath,
    );
  if (imported !== cli)
    throw new Error(
      "The pre-commit launcher must load the same CLI that installs the hook.",
    );

  const hook = join(await gitPath("--git-path", "hooks"), "pre-commit");
  const paths = { runtime, cli, sibling, launcher };
  await installManagedHook(hook, hookTemplates(paths, threshold));
  return hook;
}

interface HookPaths {
  runtime: string;
  cli: string;
  sibling: string;
  launcher: string;
}

function hookTemplates(
  { runtime, cli, sibling, launcher }: HookPaths,
  threshold: FailureSeverity,
) {
  // Git uses a POSIX shell for hooks on every platform.
  const quote = (path: string) => `'${path.replaceAll("'", `'"'"'`)}'`;
  const command = (path: string) => `${quote(runtime)} ${quote(path)}`;
  const variables = [...UNSUPPORTED_GIT_ENVIRONMENT];
  const previousUnset = `unset ${variables.join(" ")}\n`;
  const unset = `unset ${variables.filter((name) => name !== "GIT_INDEX_FILE").join(" ")}\n`;
  const render = (cmd: string, level: FailureSeverity, env = unset) =>
    Buffer.from(
      `#!/bin/sh\nset -eu\n${env}exec ${cmd} scan . --working-tree --fail-on-severity ${level}\n`,
    );

  // Older versions invoked the CLI directly or pinned the sibling symlink.
  const known = [...new Set([launcher, sibling, cli])].map(command);
  const templates = REPORTABLE_SEVERITIES.flatMap((level) => [
    ...known.flatMap((cmd) => [
      render(cmd, level),
      render(cmd, level, previousUnset),
    ]),
    render(command(cli), level, "unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE\n"),
    render(command(cli), level, ""),
    render("npx --no-install codex-security", level, ""),
  ]);
  return { contents: render(command(launcher), threshold), templates };
}

async function installManagedHook(
  hook: string,
  { contents, templates }: ReturnType<typeof hookTemplates>,
): Promise<void> {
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
      opened.size > Math.max(...templates.map((t) => t.length))
    )
      throw refuse();
    const previous = await file.readFile();
    if (!templates.some((template) => template.equals(previous)))
      throw refuse();
    if (previous.equals(contents)) {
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
