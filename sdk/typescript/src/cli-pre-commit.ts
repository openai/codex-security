import { hasGitHead, runCli } from "./cli.js";
import { errorMessage } from "./errors.js";
import { formatSecurityPolicyText as escapeTerminalText } from "./security-policy.js";
import { checkStagedChanges } from "./cli-hook.js";
import { gitOutput } from "./targets.js";
import { CLI_NAME } from "./version.js";

try {
  // Only inspect the alternate index here. Never pass it to the scan or its workers.
  const index = process.env["GIT_INDEX_FILE"];
  delete process.env["GIT_INDEX_FILE"];
  await checkStagedChanges(process.cwd(), index);
  const args = process.argv.slice(2);
  // Scan the entire root before the first commit, even with a configured scope.
  if (
    args[2] === "--working-tree" &&
    !(await hasGitHead((args) => gitOutput(process.cwd(), args)))
  )
    args.splice(2, 1, "--path", ".");
  process.exitCode = await runCli(args);
} catch (error) {
  process.stderr.write(
    `${CLI_NAME}: ${escapeTerminalText(errorMessage(error), true)}\n`,
  );
  process.exitCode = 2;
}
