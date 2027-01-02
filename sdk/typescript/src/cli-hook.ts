import { nodeErrorCode } from "./record.js";
import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import {
  access,
  lstat,
  mkdir,
  open,
  rename,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { dirname, extname, isAbsolute, join, resolve } from "node:path";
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
  gitOutput,
  nullIfMissingPath,
  resolveTargetPath,
  verifyTrackedFiles,
  UNSUPPORTED_GIT_ENVIRONMENT,
} from "./targets.js";
import { isWithin, relativeWithin } from "./trusted-executable.js";
import { decodeUtf8Input, readPathUtf8 } from "./utf8.js";

async function hookDirectory(
  requested: string,
  cwd: string,
  environment: NodeJS.ProcessEnv,
  executables: string[],
) {
  const repository = await resolveParentTraversal(requested);
  const protectedRoots = await commandGitProtectionRoots(
    repository,
    environment,
    undefined,
    { cwd, requestedPaths: [resolve(requested)], checkConfig: true },
  );
  async function git(args: string[], input?: Buffer) {
    const bytes = await gitOutput(repository, args, undefined, {
      protectedRoots,
      sourceEnvironment: environment,
      encoding: "buffer",
      input,
    });
    return decodeUtf8Input(bytes, "Git output").replace(
      process.platform === "win32" ? /\r?\n$/u : /\n$/u,
      "",
    );
  }
  async function gitPath(...args: string[]) {
    // --path-format=absolute can hide a missing directory before "..".
    const path = resolveTargetPath(
      await git(["rev-parse", ...args]),
      repository,
    );
    return canonicalConfigPath(await resolveParentTraversal(path));
  }
  const common = await gitPath("--git-common-dir");
  const worktrees = await configuredWorktrees(common, environment, git);
  // Git reports "./" for an empty hooks directory but looks for "/pre-commit".
  const hooksPath = await git([
    "config",
    "--path",
    "--default",
    common,
    "core.hooksPath",
  ]);
  if (!hooksPath) throw new Error("core.hooksPath cannot be empty.");
  if ((await git(["rev-parse", "--is-inside-work-tree"])) === "true") {
    worktrees.push(await gitPath("--show-toplevel"));
  } else if (!isAbsolute(hooksPath)) {
    throw new Error(
      "Pass the checkout to install-hook when core.hooksPath is relative.",
    );
  }

  for (const dir of new Set(executables.map(dirname))) {
    if (
      worktrees.some((root) => isWithin(root, dir)) ||
      (await localGitProtectionRoots(dir, environment)).some(
        (path) => relativeWithin(common, path) === "",
      )
    )
      throw new Error(
        "Install the CLI and runtime outside all worktrees of this repository.",
      );
  }
  return gitPath("--git-path", "hooks");
}

const executablePath = (path: string) =>
  readPathUtf8(path, () => new Error("Hook executable paths must use UTF-8."));

export async function installPreCommitHook(
  target: string,
  threshold: FailureSeverity,
  entrypoint: string,
  cwd: string,
  environment: NodeJS.ProcessEnv,
) {
  // On Linux Node can already have replaced undecodable bytes in execPath.
  const runtime = await executablePath(
    process.platform === "linux" && process.execPath.includes("\uFFFD")
      ? "/proc/self/exe"
      : process.execPath,
  );
  const cli = await executablePath(entrypoint);
  const directory = dirname(cli);
  const sibling = join(directory, `cli-pre-commit${extname(cli)}`);
  const launcher = await executablePath(sibling);
  // The launcher imports ./cli.js. A symlink to another directory can
  // redirect that import through the checkout even if it resolves correctly today.
  const js = join(directory, "cli.js");
  const imported = (await lstat(js).catch(nullIfMissingPath))
    ? js
    : join(directory, "cli.ts");
  if (
    dirname(launcher) !== directory ||
    launcher === cli ||
    !(await stat(launcher)).isFile() ||
    cli !== imported
  )
    throw new Error(
      "The pre-commit launcher must load the installing CLI from the same directory.",
    );

  const requested = resolveInputPath(target, cwd, environment);
  const hooks = await hookDirectory(requested, cwd, environment, [
    runtime,
    cli,
  ]);
  const hook = join(hooks, "pre-commit");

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

  const contents = render(command(launcher), threshold);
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
  await writeManagedHook(hook, contents, templates);
  return hook;
}

async function writeManagedHook(
  hook: string,
  contents: Buffer,
  templates: Buffer[],
) {
  await mkdir(dirname(hook), { recursive: true });
  try {
    await writeFile(hook, contents, { flag: "wx", mode: 0o755 });
  } catch (error) {
    if (nodeErrorCode(error) !== "EEXIST") throw error;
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

// Working-tree inventories read files from disk. A scan of the checkout
// cannot vouch for a different version staged at the same path.
export async function checkStagedChanges(
  repository: string,
  index?: string,
): Promise<void> {
  const environment = index === undefined ? {} : { GIT_INDEX_FILE: index };
  // Preserve the original path bytes, including unrelated non-UTF-8 names.
  const rows = async (args: string[], overrides: NodeJS.ProcessEnv) =>
    (
      await gitOutput(repository, args, undefined, {
        overrides,
        encoding: "buffer",
      })
    )
      .toString("latin1")
      .split("\0");
  const status = [
    "--no-optional-locks",
    "status",
    "--porcelain=v1",
    "--no-renames",
    "--untracked-files=all",
    "-z",
  ];
  const entries = new Set(await rows(status, environment));
  const staged = new Set<string>();
  for (const entry of entries) {
    const path = entry.slice(3);
    // Git reports a recreated staged deletion as separate deleted and untracked rows.
    if (
      /^[AMT][MDT] /u.test(entry) ||
      (entry.startsWith("D  ") && entries.has(`?? ${path}`))
    )
      throw new Error(
        `The working-tree scan cannot verify the staged version of ${Buffer.from(path, "latin1").toString()}. Stage or stash the remaining changes to this path before committing.`,
      );
    if (/^[AMT]/u.test(entry)) staged.add(path);
  }
  if (!staged.size) return;
  if (index !== undefined) {
    // A force-added ignored path in a temporary index can disappear from the scan.
    const visible = new Set(
      (await rows(status, {}))
        .filter((row) => !row.startsWith("D"))
        .map((row) => row.slice(3)),
    );
    for (const path of staged)
      if (!visible.has(path))
        throw new Error(
          "The working-tree scan cannot verify the staged version of a path missing from the default inventory. Stage it in the default index before committing.",
        );
  }
  // Git accepts ls-files records verbatim. Rebuild only the staged entries in
  // a private index without skip-worktree, assume-unchanged or stale stat data.
  const files = await rows(["ls-files", "--stage", "-z"], environment);
  const selected = files.filter((entry) =>
    staged.has(entry.slice(entry.indexOf("\t") + 1)),
  );
  await verifyTrackedFiles(
    repository,
    Buffer.from(selected.join("\0") + "\0", "latin1"),
    "The working-tree scan cannot verify the staged version of a file. Stage or stash the remaining changes before committing.",
  );
}
