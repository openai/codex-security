import { dirname } from "node:path";
import { parseArgs } from "node:util";
import { isNonEmptyString } from "../record";
import {
  filesystemErrorMessage,
  mkdir,
  normalizePath,
  readFile,
  readUtf8Lines,
  writeFile,
} from "./helper-files";
import { encodePosixPath } from "./posix-path";
import {
  compareCodePoints,
  formatDiagnostic,
  object,
  parseJson,
  unicodeEscape,
} from "./json";
import { decodeUtf8 } from "./utf8";
import { expandHome } from "./resolve-security-md";

type ReviewRow = { path: string; area: string };

export function loadScopes(path: string): string[] {
  let scopes: unknown;
  try {
    scopes = JSON.parse(decodeUtf8(readFile(path)));
  } catch {
    throw new Error(`Unable to read scopes file: ${path}`);
  }
  if (
    !Array.isArray(scopes) ||
    !scopes.length ||
    scopes.some((scope: unknown) => typeof scope !== "string" || !scope)
  )
    throw new Error(
      `Scopes file must contain a non-empty JSON string array: ${path}`,
    );
  return scopes as string[];
}

export function loadReviewRows(path: string): ReviewRow[] {
  const fields = ["area", "path", "preview"];
  const seen = new Set<string>();
  const duplicates = new Set<string>();
  const rows = Array.from(readUtf8Lines(path, "Rank input"), (line, index) => {
    const fail = (message: string): never => {
      throw new Error(`${path}:${index + 1}: ${message}`);
    };
    if (!line.trim()) fail("blank JSONL rows are not allowed");
    let row: unknown;
    try {
      row = parseJson(line);
    } catch (error) {
      if (error instanceof SyntaxError) fail(`invalid JSON: ${error.message}`);
      throw error;
    }
    if (!object(row)) return fail("expected a JSON object");
    const missing = fields.filter((key) => !Object.hasOwn(row, key));
    const unexpected = Object.keys(row)
      .filter((key) => !fields.includes(key))
      .sort(compareCodePoints);
    const details: string[] = [];
    if (missing.length)
      details.push(`missing fields ${formatDiagnostic(missing)}`);
    if (unexpected.length)
      details.push(`unexpected fields ${formatDiagnostic(unexpected)}`);
    if (details.length) fail(details.join("; "));
    const { path: name, area, preview } = row;
    if (!isNonEmptyString(name)) return fail("path must be a non-empty string");
    if (typeof area !== "string") return fail("area must be a string");
    if (typeof preview !== "string") return fail("preview must be a string");
    if (seen.has(name)) duplicates.add(name);
    seen.add(name);
    return { path: name, area };
  });
  if (duplicates.size)
    throw new Error(
      `Rank input contains duplicate paths: ${formatDiagnostic([...duplicates].sort(compareCodePoints))}`,
    );
  return rows;
}

export function writeReviewRows(output: string, rows: ReviewRow[]): void {
  mkdir(dirname(output));
  function* contents(): Iterable<Buffer> {
    for (const row of rows) {
      const json = JSON.stringify(row);
      yield Buffer.from(json + (process.platform === "win32" ? "\r\n" : "\n"));
    }
  }
  writeFile(output, contents());
}

export class ArgumentError extends Error {}
export function argumentsFor(
  args: string[],
  required: readonly string[],
  optional: readonly string[] = [],
) {
  try {
    const { values } = parseArgs({
      args,
      options: {
        ...Object.fromEntries(
          [...required, ...optional].map((name) => [
            name,
            { type: "string" as const },
          ]),
        ),
        help: { type: "boolean", short: "h" },
      },
    });
    if (values.help) return;
    const fields = values as Record<string, string | undefined>;
    const missing = required.filter((name) => fields[name] === undefined);
    if (missing.length)
      throw new Error(
        `Missing required options: ${missing.map((name) => `--${name}`).join(", ")}`,
      );
    return fields;
  } catch (error) {
    throw new ArgumentError(
      error instanceof Error ? error.message : String(error),
    );
  }
}

export function print(message: string, stderr = false): void {
  let text = message + "\n";
  if (stderr) text = text.replace(/[\ud800-\udfff]/gu, unicodeEscape);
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
