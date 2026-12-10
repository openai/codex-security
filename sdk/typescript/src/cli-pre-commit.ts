import { runCli } from "./cli.js";
import { errorMessage } from "./errors.js";
import { formatSecurityPolicyText as escapeTerminalText } from "./security-policy.js";
import { gitOutput } from "./targets.js";

// Working-tree inventories read files from disk. A scan of the checkout
// cannot vouch for a different version staged at the same path.
async function checkStagedChanges(): Promise<void> {
  const status = await gitOutput(process.cwd(), [
    "--no-optional-locks",
    "status",
    "--porcelain=v1",
    "--no-renames",
    "--untracked-files=all",
    "-z",
  ]);
  const entries = status.split("\0");
  const untracked = new Set(
    entries
      .filter((entry) => entry.startsWith("?? "))
      .map((entry) => entry.slice(3)),
  );
  // Disabling renames makes each entry a single XY status and path. A
  // recreated staged deletion appears as separate deleted and untracked rows.
  const mismatch = entries.find(
    (entry) =>
      /^[AMT][MDT] /u.test(entry) ||
      (entry.startsWith("D  ") && untracked.has(entry.slice(3))),
  );
  if (mismatch) {
    throw new Error(
      `The working-tree scan cannot verify the staged version of ${mismatch.slice(3)}. Stage or stash the remaining changes to this path before committing.`,
    );
  }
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
