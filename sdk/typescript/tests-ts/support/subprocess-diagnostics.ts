/**
 * Diagnostic strings for child-process assertions.
 *
 * When a spawned helper fails, Bun's default assertion output only shows the
 * expected and received exit status, which is not enough to tell a genuine
 * helper rejection (exit 2) from a startup failure (for example Node exit 9
 * for invalid arguments, or a truncated Windows status). These helpers put
 * `status`, `signal`, `error`, `stdout` and `stderr` into the assertion
 * message itself so a recurring CI failure is diagnosable from the log alone.
 */

import { inspect } from "node:util";

export interface SpawnDiagnostics {
  status: number | null;
  signal: NodeJS.Signals | null;
  error?: Error | null;
  stdout?: string | Buffer | null;
  stderr?: string | Buffer | null;
}

const MAX_FIELD_LENGTH = 4_000;

function clip(value: string | Buffer | null | undefined): string {
  if (value == null) return "";
  const text = typeof value === "string" ? value : value.toString("utf8");
  const normalized = text.trimEnd();
  if (normalized.length <= MAX_FIELD_LENGTH) return normalized;
  return `${normalized.slice(0, MAX_FIELD_LENGTH)}… (${normalized.length} chars total)`;
}

function field(value: string | Buffer | null | undefined): string {
  if (value == null) return "<none>";
  return inspect(clip(value));
}

/**
 * Build a multi-line assertion message describing a child-process result.
 *
 * @param label Short description of what was spawned.
 * @param result The `spawnSync`-style result to describe.
 */
export function spawnDiagnostics(
  label: string,
  result: SpawnDiagnostics,
): string {
  return [
    `${label} did not produce the expected result.`,
    `status: ${inspect(result.status)}`,
    `signal: ${inspect(result.signal)}`,
    `error: ${result.error == null ? "<none>" : inspect(result.error)}`,
    `stderr: ${field(result.stderr)}`,
    `stdout: ${field(result.stdout)}`,
  ].join("\n");
}
