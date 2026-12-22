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
  writeFile,
} from "node:fs/promises";
import { dirname } from "node:path";
import {
  REPORTABLE_SEVERITIES,
  type FailureSeverity,
} from "./scan-settings.js";
import {
  gitOutput,
  verifyTrackedFiles,
  UNSUPPORTED_GIT_ENVIRONMENT,
} from "./targets.js";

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
    if (nodeErrorCode(error) !== "EEXIST") throw error;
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
