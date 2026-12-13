import { EOL } from "node:os";
import {
  argumentsFor,
  print,
  reportCommandError,
  worklistPath,
} from "./command";
import { readUtf8Lines, writeFile } from "./helper-files";
import { compareCodePoints, formatDiagnostic, object, parseJson } from "./json";

function loadRankRows(path: string) {
  const fields = ["path", "area", "preview"];
  const seen = new Set<string>(),
    duplicates = new Set<string>();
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
    const actual = Object.keys(row);
    const missing = fields.filter((name) => !Object.hasOwn(row, name)).sort();
    const unexpected = actual
      .filter((name) => !fields.includes(name))
      .sort(compareCodePoints);
    const details: string[] = [];
    if (missing.length)
      details.push(`missing fields ${formatDiagnostic(missing)}`);
    if (unexpected.length)
      details.push(`unexpected fields ${formatDiagnostic(unexpected)}`);
    if (details.length) fail(details.join("; "));
    if (typeof row.path !== "string" || !row.path.trim())
      return fail("path must be a non-empty string");
    if (typeof row.area !== "string") return fail("area must be a string");
    if (typeof row.preview !== "string")
      return fail("preview must be a string");
    if (seen.has(row.path)) duplicates.add(row.path);
    seen.add(row.path);
    return JSON.stringify({ path: row.path, area: row.area }) + EOL;
  });
  if (duplicates.size)
    throw new Error(
      `Rank input contains duplicate paths: ${formatDiagnostic([...duplicates].sort(compareCodePoints))}`,
    );
  return rows;
}

export function deepReviewInputCommand(
  args: string[],
  posixHome = process.env.HOME,
): number {
  const command = "copy-deep-review-input";
  const usage = `usage: launch_codex_security_mcp[.cmd] --helper ${command} [-h] --rank-input PATH --out PATH`;
  try {
    const values = argumentsFor(args, ["rank-input", "out"]);
    if (!values) {
      print(
        `${usage}\n\nCreate deep_review_input.jsonl from rank_input.jsonl.\n\noptions:\n  -h, --help  show this help message and exit\n  --rank-input PATH  Deterministic rank input JSONL.\n  --out PATH  Output deep_review_input.jsonl path.`,
      );
      return 0;
    }
    const rows = loadRankRows(worklistPath(values["rank-input"]!, posixHome));
    const output = worklistPath(values.out!, posixHome);
    writeFile(output, rows);
    print(`Copied ${rows.length} rows into ${output}`);
    return 0;
  } catch (error) {
    return reportCommandError(error, command, usage);
  }
}
