import { isUtf8 } from "node:buffer";
import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import {
  access,
  lstat,
  mkdir,
  open,
  readdir,
  readFile,
  realpath,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import {
  dirname,
  extname,
  isAbsolute,
  join,
  relative,
  resolve,
} from "node:path";
import { sameCheckedFileDevice } from "./contract.js";
import {
  commandGitProtectionRoots,
  localGitProtectionRoots,
  metadataChild,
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
import { isWithin, type TrustedExecutable } from "./trusted-executable.js";

async function executablePath(path: string) {
  const resolved = await realpath(path, { encoding: "buffer" });
  if (!isUtf8(resolved))
    throw new Error("Hook executable paths must use UTF-8.");
  return resolved.toString();
}

async function configuredWorktrees(
  git: TrustedExecutable,
  repository: string,
  common: string,
) {
  // Git takes worktree locations from these files, even if a checkout is
  // offline. Explicit --file also keeps GIT_CONFIG from redirecting the read.
  const file = join(common, "config");
  const worktree = async (path: string | Buffer, fallback = "") => {
    // Only a non-UTF-8 admin name needs stdin. Match Git's repository
    // setup, which reads core.worktree without following config includes.
    const input =
      Buffer.isBuffer(path) && !isUtf8(path) ? await readFile(path) : undefined;
    const source = [
      "config",
      "--no-includes",
      "--file",
      input ? "-" : path.toString(),
    ];
    return readTrustedGit(
      git,
      repository,
      [...source, "--default", fallback, "--get", "core.worktree"],
      { input },
    );
  };
  const shared = await worktree(file);
  const perWorktree = await readTrustedGit(git, repository, [
    "config",
    "--file",
    file,
    "--bool",
    "--default=false",
    "--get",
    "extensions.worktreeConfig",
  ]);
  const admins: (string | Buffer)[] = [common];
  if (perWorktree === "true") {
    const linked = join(common, "worktrees");
    const names = await readdir(linked, { encoding: "buffer" }).catch(
      nullIfMissingPath,
    );
    for (const name of names ?? []) admins.push(metadataChild(linked, name));
  }

  const paths: string[] = [];
  for (const admin of admins) {
    let value = shared;
    if (perWorktree === "true") {
      const path = metadataChild(admin, "config.worktree");
      if (await lstat(path).catch(nullIfMissingPath))
        value = await worktree(path, shared);
    }
    if (!value) continue;
    const path = isAbsolute(value) ? value : metadataChild(admin, value);
    const root = await realpath(path).catch(nullIfMissingPath);
    if (root) paths.push(root);
  }
  return paths;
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
  const selection = { cwd, requestedPaths: [resolve(requested)] };
  const roots = await commandGitProtectionRoots(
    repository,
    environment,
    undefined,
    selection,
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
  const hook = join(await gitPath("--git-path", "hooks"), "pre-commit");
  // Git uses a POSIX shell for hooks on every platform.
  const quote = (path: string) => `'${path.replaceAll("'", `'"'"'`)}'`;
  const command = (path: string) => `${quote(runtime)} ${quote(path)}`;
  await installManagedHook(hook, threshold, {
    launcher: command(launcher),
    sibling: command(sibling),
    cli: command(cli),
  });
  return hook;
}

async function installManagedHook(
  hook: string,
  threshold: FailureSeverity,
  commands: { launcher: string; sibling: string; cli: string },
): Promise<void> {
  const header = "#!/bin/sh\nset -eu\n";
  const variables = [...UNSUPPORTED_GIT_ENVIRONMENT];
  const previousUnset = `unset ${variables.join(" ")}\n`;
  const unset = `unset ${variables.filter((name) => name !== "GIT_INDEX_FILE").join(" ")}\n`;
  const scan = (launcher: string, level: FailureSeverity) =>
    `exec ${launcher} scan . --working-tree --fail-on-severity ${level}\n`;
  const contents = header + unset + scan(commands.launcher, threshold);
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
  // Match exact generated commands only. Older versions invoked the CLI
  // directly or pinned the sibling path before resolving launcher symlinks.
  const known = [...new Set(Object.values(commands))];
  const templates = REPORTABLE_SEVERITIES.flatMap((level) => [
    ...known.flatMap((command) => [
      header + unset + scan(command, level),
      header + previousUnset + scan(command, level),
    ]),
    header +
      "unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE\n" +
      scan(commands.cli, level),
    header + scan(commands.cli, level),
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
