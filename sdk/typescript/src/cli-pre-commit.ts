import { copyFile, mkdtemp, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runCli } from "./cli.js";
import { errorMessage } from "./errors.js";
import { formatSecurityPolicyText as escapeTerminalText } from "./security-policy.js";
import { gitOutput } from "./targets.js";

// Working-tree inventories read files from disk. A scan of the checkout
// cannot vouch for a different version staged at the same path.
async function checkStagedChanges(): Promise<void> {
  // Git may be committing from a temporary or explicitly selected index.
  // Limit that override to this status check, never the scan or its workers.
  const index = process.env["GIT_INDEX_FILE"];
  delete process.env["GIT_INDEX_FILE"];
  const repository = process.cwd();
  const git = (args: string[]) =>
    gitOutput(
      repository,
      args,
      undefined,
      index === undefined ? {} : { GIT_INDEX_FILE: index },
    );
  const status = [
    "--no-optional-locks",
    "status",
    "--porcelain=v1",
    "--no-renames",
    "--untracked-files=all",
    "-z",
  ];
  const staged = verifyStatus(await git(status));
  if (staged.size === 0) return;

  const hidden = (await git(["ls-files", "-v", "--stage", "-z"]))
    .split("\0")
    .flatMap((entry) => {
      const match = /^[hSs] (\d+) ([0-9a-f]+) 0\t(.+)$/su.exec(entry);
      return match && staged.has(match[3]!) ? [match.slice(1).join(",")] : [];
    });
  if (!hidden.length) return;

  // Restore the staged entries in a private copy to clear skip-worktree,
  // assume-unchanged and the cached stat data. Leave the real index intact.
  const source = await git([
    "rev-parse",
    "--path-format=absolute",
    "--git-path",
    "index",
  ]);
  const directory = await mkdtemp(
    join(await realpath(tmpdir()), "codex-security-git-index-"),
  );
  const copy = join(directory, "index");
  const check = (args: string[]) =>
    gitOutput(
      repository,
      [
        "-c",
        `core.hooksPath=${directory}`,
        "-c",
        "core.splitIndex=false",
        "-c",
        "core.ignoreStat=false",
        ...args,
      ],
      undefined,
      { GIT_INDEX_FILE: copy },
    );
  try {
    await copyFile(source, copy);
    for (const entry of hidden)
      await check(["update-index", "--cacheinfo", entry]);
    verifyStatus(await check(status));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

function verifyStatus(status: string): Set<string> {
  // Disabling renames gives one XY status and path per entry. Git reports
  // a recreated staged deletion as separate deleted and untracked rows.
  const entries = new Set(status.split("\0"));
  const staged = new Set<string>();
  for (const entry of entries) {
    const path = entry.slice(3);
    if (
      /^[AMT][MDT] /u.test(entry) ||
      (entry.startsWith("D  ") && entries.has(`?? ${path}`))
    )
      throw new Error(
        `The working-tree scan cannot verify the staged version of ${path}. Stage or stash the remaining changes to this path before committing.`,
      );
    if (/^[AMT]/u.test(entry)) staged.add(path);
  }
  return staged;
}

try {
  await checkStagedChanges();
  process.exitCode = await runCli();
} catch (error) {
  process.stderr.write(
    `codex-security: ${escapeTerminalText(errorMessage(error), true)}\n`,
  );
  process.exitCode = 2;
}
