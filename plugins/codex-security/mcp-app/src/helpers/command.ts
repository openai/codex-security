import { parseArgs } from "node:util";
import { filesystemErrorMessage, normalizePath } from "./helper-files";
import { encodePosixPath } from "./posix-path";
import { expandHome } from "./resolve-security-md";

export class ArgumentError extends Error {}

// Return undefined when the command should show its help text.
export function argumentsFor(
  args: string[],
  required: readonly string[],
  optional: readonly string[] = [],
): Record<string, string | undefined> | undefined {
  const options = Object.fromEntries(
    [...required, ...optional].map((name) => [
      name,
      { type: "string" as const },
    ]),
  );
  try {
    const { values } = parseArgs({
      args,
      options: { ...options, help: { type: "boolean", short: "h" } },
    });
    if (values.help) return;
    const result = values as Record<string, string | undefined>;
    const missing = required.filter((name) => result[name] === undefined);
    if (missing.length)
      throw new Error(
        `Missing required options: ${missing.map((name) => `--${name}`).join(", ")}`,
      );
    return result;
  } catch (error) {
    throw new ArgumentError(
      error instanceof Error ? error.message : String(error),
    );
  }
}

export function print(message: string, stderr = false): void {
  let text = message + "\n";
  if (stderr)
    text = text.replace(
      /[\ud800-\udfff]/gu,
      (character) =>
        `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`,
    );
  (stderr ? process.stderr : process.stdout).write(
    process.platform === "win32"
      ? text.replaceAll("\n", "\r\n")
      : stderr
        ? text
        : encodePosixPath(text),
  );
}

export function worklistPath(
  value: string,
  posixHome: string | undefined,
): string {
  return normalizePath(expandHome(normalizePath(value), posixHome));
}

export function reportCommandError(
  error: unknown,
  command: string,
  usage: string,
): number {
  const message = filesystemErrorMessage(error);
  print(
    error instanceof ArgumentError
      ? `${usage}\n${command}: error: ${message}`
      : message,
    true,
  );
  return error instanceof ArgumentError ? 2 : 1;
}
