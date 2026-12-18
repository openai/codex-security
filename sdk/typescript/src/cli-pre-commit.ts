import { runCli } from "./cli.js";
import { errorMessage } from "./errors.js";
import { formatSecurityPolicyText as escapeTerminalText } from "./security-policy.js";
import { gitOutput, withPrivateGitIndex } from "./targets.js";

// Working-tree inventories read files from disk. A scan of the checkout
// cannot vouch for a different version staged at the same path.
async function checkStagedChanges(): Promise<void> {
  // Git may be committing from a temporary or explicitly selected index.
  // Limit that override to this status check, never the scan or its workers.
  const index = process.env["GIT_INDEX_FILE"];
  delete process.env["GIT_INDEX_FILE"];
  const repository = process.cwd();
  const environment = index === undefined ? {} : { GIT_INDEX_FILE: index };
  const status = [
    "--no-optional-locks",
    "status",
    "--porcelain=v1",
    "--no-renames",
    "--untracked-files=all",
    "-z",
  ];
  // Use byte-preserving keys so unrelated paths need not be valid UTF-8.
  const readStatus = async (env?: NodeJS.ProcessEnv) =>
    (
      await gitOutput(repository, status, undefined, {
        overrides: env ?? {},
        encoding: "buffer",
      })
    ).toString("latin1");
  const staged = verifyStatus(await readStatus(environment));
  if (staged.size === 0) return;
  if (index !== undefined) {
    // The worker only sees the default index. In particular a force-added
    // ignored path in a temporary index can disappear from the scan.
    const visible = new Set(
      (await readStatus())
        .split("\0")
        .filter((row) => !row.startsWith("D"))
        .map((row) => row.slice(3)),
    );
    for (const path of staged) {
      if (!visible.has(path))
        throw new Error(
          "The working-tree scan cannot verify the staged version of a path missing from the default inventory. Stage it in the default index before committing.",
        );
    }
  }

  const entries = await gitOutput(
    repository,
    ["ls-files", "-v", "--stage", "-z"],
    undefined,
    { overrides: environment, encoding: "buffer" },
  );
  const hidden = entries
    .toString("latin1")
    .split("\0")
    .flatMap((entry) => {
      const match = /^[hSs] (\d+) ([0-9a-f]+) 0\t(.+)$/su.exec(entry);
      return match && staged.has(match[3]!)
        ? [
            new TextDecoder("utf-8", { fatal: true }).decode(
              Buffer.from(match.slice(1).join(","), "latin1"),
            ),
          ]
        : [];
    });
  if (!hidden.length) return;

  // Restore the staged entries in a private copy to clear skip-worktree,
  // assume-unchanged and the cached stat data. Leave the real index intact.
  await withPrivateGitIndex(
    repository,
    async (git) => {
      for (const entry of hidden)
        await git(["update-index", "--cacheinfo", entry]);
      verifyStatus(await git(status), "utf8");
    },
    undefined,
    environment,
  );
}

function verifyStatus(
  status: string,
  encoding: BufferEncoding = "latin1",
): Set<string> {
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
        `The working-tree scan cannot verify the staged version of ${Buffer.from(path, encoding).toString()}. Stage or stash the remaining changes to this path before committing.`,
      );
    if (/^[AMT]/u.test(entry)) staged.add(path);
  }
  return staged;
}

try {
  await checkStagedChanges();
  const args = process.argv.slice(2);
  // The first commit has no base. Explicitly select the root so project
  // configuration cannot narrow the hook's review to a subset of files.
  if (
    args[2] === "--working-tree" &&
    !(await gitOutput(process.cwd(), ["rev-parse", "--revs-only", "HEAD"]))
  ) {
    await gitOutput(process.cwd(), ["symbolic-ref", "--quiet", "HEAD"]);
    args.splice(2, 1, "--path", ".");
  }
  process.exitCode = await runCli(args);
} catch (error) {
  process.stderr.write(
    `codex-security: ${escapeTerminalText(errorMessage(error), true)}\n`,
  );
  process.exitCode = 2;
}
