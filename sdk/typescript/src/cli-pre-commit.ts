import { runCli } from "./cli.js";
import { errorMessage } from "./errors.js";
import { formatSecurityPolicyText as escapeTerminalText } from "./security-policy.js";
import { gitOutput } from "./targets.js";
import { CLI_NAME } from "./version.js";

// Working-tree inventories read files from disk. A scan of the checkout
// cannot vouch for a different version staged at the same path.
async function checkStagedChanges(): Promise<void> {
  // Git may be committing from a temporary or explicitly selected index.
  // Limit that override to this status check, never the scan or its workers.
  const index = process.env["GIT_INDEX_FILE"];
  delete process.env["GIT_INDEX_FILE"];
  const status = await gitOutput(
    process.cwd(),
    [
      "--no-optional-locks",
      "status",
      "--porcelain=v1",
      "--no-renames",
      "--untracked-files=all",
      "-z",
    ],
    undefined,
    { overrides: index === undefined ? {} : { GIT_INDEX_FILE: index } },
  );
  // Disabling renames gives one XY status and path per entry. Git reports
  // a recreated staged deletion as separate deleted and untracked rows.
  const entries = new Set(status.split("\0"));
  for (const entry of entries) {
    const path = entry.slice(3);
    if (
      /^[AMT][MDT] /u.test(entry) ||
      (entry.startsWith("D  ") && entries.has(`?? ${path}`))
    )
      throw new Error(
        `The working-tree scan cannot verify the staged version of ${path}. Stage or stash the remaining changes to this path before committing.`,
      );
  }
}

try {
  await checkStagedChanges();
  process.exitCode = await runCli();
} catch (error) {
  process.stderr.write(
    `${CLI_NAME}: ${escapeTerminalText(errorMessage(error), true)}\n`,
  );
  process.exitCode = 2;
}
