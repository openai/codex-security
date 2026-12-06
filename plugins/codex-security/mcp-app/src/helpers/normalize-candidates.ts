import {
  diffSourceLookup,
  GitTreeLookupError,
  readBlob,
  type DiffSelection,
} from "./inventory-git";
import type { RawDiscoveryCandidate } from "../artifact-discovery.js";
import type { z } from "zod";
import type { candidateSchemaV1 } from "../deep-scan/artifact-contracts.js";
import { artifactSchemaDocuments } from "../artifact-contracts.js";
import { discoveryLocationRoles } from "../discovery-location-roles.js";
import { isRecord as object } from "../record.js";
import { decodeUtf8 } from "./utf8";
import { escapeControls } from "./json";
import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import {
  toNamespacedPath,
  dirname,
  isAbsolute,
  join,
  relative,
  sep,
} from "node:path";
import { parseArgs } from "node:util";
import { fsPath, resolvedPathText as resolvedPath } from "./helper-files";
import { decodePosixBytes } from "./posix-path";
import { expandHome, windowsRelativePath } from "./resolve-security-md";

const roles: readonly string[] = discoveryLocationRoles;
const { discoveryCandidate, rawDiscoveryLocation } =
  artifactSchemaDocuments["definitions/discovery-candidate"].$defs;
const fields = new Set(Object.keys(discoveryCandidate.shape));
const locationFields = new Set(Object.keys(rawDiscoveryLocation.shape));
const jsonFields = [...fields, ...locationFields].sort();
type Row = Record<string, unknown>;
type Candidate = Omit<z.infer<typeof candidateSchemaV1>, "candidate_id">;
type Location = Candidate["locations"][number];

function compare(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

export function stableJson(value: unknown): string {
  return JSON.stringify(value, jsonFields);
}

const windows = process.platform === "win32";
const readFile = (path: string) => readFileSync(fsPath(path));
const stat = (path: string) => statSync(fsPath(path));
export const pathKey = (value: string) =>
  windows ? value.toLowerCase() : value;

function inside(path: string, root: string, allowMissing = false): string {
  const result = windows
    ? windowsRelativePath(
        Buffer.from(path),
        Buffer.from(root),
        allowMissing,
      )?.toString()
    : relative(root, path);
  if (
    result === undefined ||
    isAbsolute(result) ||
    result === ".." ||
    result.startsWith(`..${sep}`)
  )
    throw new Error("path: must resolve inside --repo-root");
  return result.split(sep).join("/");
}

function candidateRelativePath(value: unknown): string {
  if (typeof value !== "string" || value === "" || value.includes("\0"))
    throw new Error("path: expected a non-empty repository-relative path");
  const raw = windows ? value.replaceAll("\\", "/") : value;
  if (
    raw.startsWith("/") ||
    raw.split("/").includes("..") ||
    (windows && /^[A-Za-z]:/u.test(raw))
  )
    throw new Error(
      "path: expected a repository-relative path without traversal",
    );
  return raw;
}

function countSourceLines(bytes: Buffer): number {
  let count = 0;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0x0d) {
      count++;
      if (bytes[i + 1] === 0x0a) i++;
    } else if (bytes[i] === 0x0a || i === bytes.length - 1) {
      count++;
    }
  }
  return count;
}

function liveSource(root: string, raw: string) {
  const file = resolvedPath(join(root, raw));
  const path = inside(file, root);
  if (!stat(file).isFile()) throw new Error("path: expected a regular file");
  return { path, file };
}

async function sourceReader(root: string, diff?: DiffSelection) {
  const lookup = diff && (await diffSourceLookup(root, diff));
  const counts = new Map<string, number>();
  return async (value: unknown) => {
    const raw = candidateRelativePath(value);
    const source = (await lookup?.(raw)) ?? liveSource(root, raw);
    return {
      path: source.path,
      async lineCount() {
        const key = "blob" in source ? source.blob : pathKey(source.file);
        if (!counts.has(key)) {
          const bytes =
            "blob" in source
              ? await readBlob(root, source.blob)
              : readFile(source.file);
          counts.set(key, countSourceLines(bytes));
        }
        return counts.get(key)!;
      },
    };
  };
}
type SourceReader = Awaited<ReturnType<typeof sourceReader>>;

async function readScope(
  path: string,
  root: string,
  allowMissing: boolean,
  source: SourceReader,
) {
  const bytes = readFile(path);
  const contents = windows ? decodeUtf8(bytes) : decodePosixBytes(bytes);
  const lines = contents.split("\n");
  const listedRows = new Set(lines);
  const isScopeFile = async (value: string) => {
    try {
      await source(value);
      return true;
    } catch (error) {
      if (error instanceof GitTreeLookupError) throw error;
      return false;
    }
  };
  const carriageRows = new Map<string, [boolean, boolean]>();
  if (!windows) {
    for (const line of lines) {
      if (line.endsWith("\r") && line !== "\r") {
        carriageRows.set(line, [
          await isScopeFile(line),
          await isScopeFile(line.slice(0, -1)),
        ]);
      }
    }
  }
  const crlfEvidence = lines.slice(0, -1).some((line) => {
    if (line === "\r") return true;
    const paths = carriageRows.get(line);
    return paths !== undefined && paths[1] && !paths[0];
  });
  const literalEvidence = [...carriageRows.values()].some(
    ([literal, stripped]) => literal && !stripped,
  );
  const scope = new Set<string>();
  for (const [index, row] of lines.entries()) {
    let line = row;
    const finalLiteral = index === lines.length - 1;
    if (!finalLiteral && (windows || line === "\r")) {
      if (line.endsWith("\r")) line = line.slice(0, -1);
    } else if (!finalLiteral && line.endsWith("\r")) {
      const [literal, stripped] = carriageRows.get(line)!;
      const trimmed = line.slice(0, -1);
      if (allowMissing && literal && !stripped && !listedRows.has(trimmed)) {
        throw new Error(
          `in-scope file row ${index + 1}: ambiguous carriage-return paths`,
        );
      }
      if (stripped && !literal) {
        line = trimmed;
      } else if (stripped && literal) {
        if (!listedRows.has(trimmed)) {
          if (crlfEvidence && !literalEvidence) {
            line = trimmed;
          } else if (!literalEvidence || crlfEvidence) {
            throw new Error(
              `in-scope file row ${index + 1}: ambiguous carriage-return paths`,
            );
          }
        }
      } else if (!literal && crlfEvidence) {
        line = trimmed;
      }
    }
    if (line === "") continue;
    try {
      scope.add((await source(line)).path);
    } catch (error) {
      if (allowMissing && (error as NodeJS.ErrnoException).code === "ENOENT") {
        try {
          scope.add(inside(resolvedPath(join(root, line), false), root, true));
        } catch (error) {
          throw new Error(
            `in-scope file row ${index + 1}: path escapes repository`,
          );
        }
      } else {
        throw new Error(
          `in-scope file row ${index + 1}: ${(error as Error).message}`,
        );
      }
    }
  }
  return scope;
}

function textField(
  row: Row,
  field: string,
  required = true,
): string | undefined {
  const value = row[field];
  if ((value === undefined || value === null) && !required) return undefined;
  if (typeof value !== "string" || value.trim() === "")
    throw new Error(`${field}: expected a non-empty string`);
  return value.trim();
}

function cweIds(row: Row): string[] {
  const values = row.cwe_ids;
  if (!Array.isArray(values)) throw new Error("cwe_ids: expected an array");
  const found = new Set<bigint>();
  for (const value of values) {
    if (typeof value !== "string")
      throw new Error("cwe_ids: expected CWE strings");
    const match = /^CWE-(\d+)$/iu.exec(value.trim());
    if (match === null)
      throw new Error(`cwe_ids: unsupported value ${JSON.stringify(value)}`);
    const number = BigInt(match[1]!);
    if (number < 1n)
      throw new Error(`cwe_ids: unsupported value ${JSON.stringify(value)}`);
    found.add(number);
  }
  return [...found]
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
    .map((number) => `CWE-${number}`);
}

function positiveLine(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1)
    throw new Error(`${field}: expected a positive integer`);
  return value;
}

async function normalizeLocations(
  row: Row,
  source: SourceReader,
): Promise<Location[]> {
  if (!Array.isArray(row.locations) || row.locations.length === 0)
    throw new Error("locations: expected a non-empty array");
  const normalized = new Map<string, Location>();
  for (const item of row.locations) {
    if (!object(item)) throw new Error("locations: expected location objects");
    const unknown = Object.keys(item)
      .filter((key) => !locationFields.has(key))
      .sort();
    if (unknown.length)
      throw new Error(`locations: unsupported fields ${unknown.join(", ")}`);
    const { path: name, lineCount } = await source(item.path);
    if (name.trim() === "" || name.includes("\\") || name.includes(":"))
      throw new Error("path: expected a safe repository-relative POSIX path");
    const start = positiveLine(item.start_line, "start_line");
    const end = positiveLine(
      item.end_line === undefined ? start : item.end_line,
      "end_line",
    );
    if (end < start)
      throw new Error("end_line: must be greater than or equal to start_line");
    const count = await lineCount();
    if (end > count)
      throw new Error(`line range ${start}-${end} exceeds ${name}:${count}`);
    if (typeof item.role !== "string" || !roles.includes(item.role))
      throw new Error(`role: unsupported value ${String(item.role)}`);
    const location = {
      path: name,
      start_line: start,
      end_line: end,
      role: item.role as Location["role"],
    };
    normalized.set(stableJson(location), location);
  }
  return [...normalized.values()].sort(
    (a, b) =>
      roles.indexOf(a.role) - roles.indexOf(b.role) ||
      compare(a.path, b.path) ||
      a.start_line - b.start_line ||
      a.end_line - b.end_line,
  );
}

async function normalizeCandidate(
  row: Row,
  scope: Set<string>,
  source: SourceReader,
): Promise<Candidate> {
  const unknown = Object.keys(row)
    .filter((key) => !fields.has(key))
    .sort();
  if (unknown.length)
    throw new Error(`unsupported fields ${unknown.join(", ")}`);
  if ("candidate_id" in row) textField(row, "candidate_id");
  const locations = await normalizeLocations(row, source);
  if (!locations.some((item) => scope.has(item.path)))
    throw new Error("locations: expected at least one in-scope file");
  const result: Candidate = {
    cwe_ids: cweIds(row),
    locations,
    summary: textField(row, "summary")!,
    evidence: textField(row, "evidence")!,
  };
  for (const field of ["context", "instance"] as const) {
    const value = textField(row, field, false);
    if (value !== undefined) result[field] = value;
  }
  return result;
}

function combine(groups: Map<string, Candidate[]>) {
  return [...groups]
    .sort(([a], [b]) => compare(a, b))
    .map(([key, group]) => {
      const merged = (field: "summary" | "evidence" | "context") =>
        [
          ...new Set(
            group
              .map((row) => row[field])
              .filter((value): value is string => value !== undefined),
          ),
        ]
          .sort()
          .join("\n");
      const result = {
        ...group[0]!,
        candidate_id: `candidate-${createHash("sha256").update(key).digest("hex").slice(0, 16)}`,
        summary: merged("summary"),
        evidence: merged("evidence"),
      };
      const context = merged("context");
      if (context !== "") result.context = context;
      return result;
    });
}

async function createCandidateNormalizer(
  repoRoot: string,
  scopePath: string,
  allowMissing = false,
  diff?: DiffSelection,
) {
  const root = resolvedPath(repoRoot);
  if (!stat(root).isDirectory())
    throw new Error("--repo-root: expected a directory");
  const source = await sourceReader(root, diff);
  const scope = await readScope(scopePath, root, allowMissing, source);
  const groups = new Map<string, Candidate[]>();
  return {
    async add(row: unknown) {
      if (!object(row)) throw new Error("expected a JSON object");
      const candidate = await normalizeCandidate(row, scope, source);
      const key = stableJson({
        cwe_ids: candidate.cwe_ids,
        locations: candidate.locations,
        instance: candidate.instance ?? null,
      });
      const group = groups.get(key) ?? [];
      group.push(candidate);
      groups.set(key, group);
    },
    finish: () => combine(groups),
  };
}

export interface CandidateNormalizationInput {
  repoRoot: string;
  scopePath: string;
  diff?: DiffSelection;
  candidates: RawDiscoveryCandidate[];
}

export async function normalizeCandidateBatch({
  repoRoot,
  scopePath,
  candidates,
  diff,
}: CandidateNormalizationInput) {
  const normalizer = await createCandidateNormalizer(
    repoRoot,
    scopePath,
    !!diff,
    diff,
  );
  for (const [index, candidate] of candidates.entries()) {
    try {
      await normalizer.add(candidate);
    } catch (error) {
      throw new Error(
        `discovery candidates: candidate input row ${index + 1}: ${(error as Error).message}`,
        { cause: error },
      );
    }
  }
  return normalizer.finish();
}

function argumentsFor(args: string[]) {
  const { values, tokens } = parseArgs({
    args,
    allowPositionals: true,
    tokens: true,
    options: {
      input: { type: "string", multiple: true },
      out: { type: "string" },
      "repo-root": { type: "string" },
      "in-scope-files": { type: "string" },
      "allow-missing-in-scope": { type: "boolean" },
      help: { type: "boolean", short: "h" },
    },
  });
  let collectingInputs = false;
  for (const token of tokens) {
    if (token.kind === "option") collectingInputs = token.name === "input";
    else if (token.kind === "positional") {
      if (!collectingInputs)
        throw new Error(`unrecognized argument: ${token.value}`);
      values.input!.push(token.value);
    }
  }
  if (!values.help) {
    for (const name of ["input", "out", "repo-root", "in-scope-files"] as const)
      if (values[name] === undefined) throw new Error(`--${name} is required`);
  }
  return values;
}

export async function normalizeCandidatesCommand(
  args: string[],
  posixHome = process.env.HOME,
): Promise<number> {
  try {
    const values = argumentsFor(args);
    if (values.help) {
      console.log(
        "Validate and combine security-scan candidates into deterministic JSONL.\n",
      );
      console.log(
        "Usage: launch_codex_security_mcp[.cmd] --helper normalize-candidates --input PATH [PATH ...] --out PATH --repo-root PATH --in-scope-files PATH [--allow-missing-in-scope]",
      );
      return 0;
    }
    const resolve = (value: string, strict = true) =>
      resolvedPath(expandHome(value, posixHome), strict);
    const root = resolve(values["repo-root"]!);
    if (!stat(root).isDirectory())
      throw new Error("--repo-root: expected a directory");
    const output = resolve(values.out!, false);
    const scopePath = resolve(values["in-scope-files"]!);
    const inputs = [
      ...new Map(
        values.input!.map((value) => {
          const path = resolve(value);
          return [pathKey(path), path];
        }),
      ).values(),
    ].sort((a, b) => compare(pathKey(a), pathKey(b)));
    if (inputs.some((path) => pathKey(path) === pathKey(output)))
      throw new Error("--out: must not also be an input");
    if (pathKey(output) === pathKey(scopePath))
      throw new Error("--out: must not replace --in-scope-files");
    const normalizer = await createCandidateNormalizer(
      root,
      scopePath,
      values["allow-missing-in-scope"] ?? false,
    );
    let rowCount = 0;
    for (const source of inputs) {
      const lines = decodeUtf8(readFile(source)).split(/\r?\n/u);
      for (const [index, line] of lines.entries()) {
        if (line.trim() === "") continue;
        try {
          await normalizer.add(JSON.parse(line));
        } catch (error) {
          throw new Error(
            `${source} row ${index + 1}: ${(error as Error).message}`,
          );
        }
        rowCount++;
      }
    }
    const combined = normalizer.finish();
    mkdirSync(fsPath(dirname(output)), { recursive: true });
    const temporary = fsPath(
      join(
        dirname(output),
        `.candidates-${randomBytes(6).toString("base64url")}.tmp`,
      ),
    );
    let created = false;
    try {
      const descriptor = openSync(temporary, "wx", 0o600);
      try {
        created = true;
        for (const row of combined)
          writeFileSync(descriptor, stableJson(row) + "\n");
      } finally {
        closeSync(descriptor);
      }
      renameSync(temporary, fsPath(output));
      created = false;
    } finally {
      try {
        if (created) unlinkSync(temporary);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT")
          console.error(
            `normalize_candidates: Could not remove temporary file: ${escapeControls((error as Error).message)}`,
          );
      }
    }
    console.log(
      `Combined ${rowCount} candidate rows into ${combined.length} rows in ${toNamespacedPath(output)}`,
    );
    return 0;
  } catch (error) {
    console.error(`normalize_candidates: ${(error as Error).message}`);
    return 2;
  }
}
