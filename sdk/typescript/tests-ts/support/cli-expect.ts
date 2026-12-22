import { expect } from "bun:test";
import type { main } from "../../src/cli.js";
import { formatSecurityPolicyText as escapeTerminalText } from "../../src/security-policy.js";
import { createCliTest } from "./cli-run.js";

export async function expectCliExit(
  expectedExitCode: number,
  args: readonly string[],
  dependencies?: Parameters<typeof main>[3],
  tty?: Parameters<typeof createCliTest>[0],
) {
  const { runCli, stdout, stderr } = createCliTest(tty);
  const exitCode = await runCli(args, dependencies);
  const output = { stdout: stdout.text(), stderr: stderr.text() };
  expect(exitCode, escapeTerminalText(output.stderr, true)).toBe(
    expectedExitCode,
  );
  return output;
}
