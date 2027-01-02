import * as z from "zod/v4";
import { isUtf8 } from "node:buffer";
import { spawn } from "node:child_process";
import { webcrypto } from "node:crypto";
import { once } from "node:events";
import { lstatSync, realpathSync, type ReadStream } from "node:fs";
import {
  openScanReadRoot,
  readScanFile,
  type ScanFile,
} from "../scan-read-root.ts";
import {
  lstat,
  mkdtemp,
  readdir,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { setImmediate as yieldToLoop } from "node:timers/promises";
import {
  basename,
  dirname,
  extname,
  isAbsolute,
  join,
  normalize,
  relative,
  resolve,
  sep,
} from "node:path";
import { executablePathForSpawn } from "../executable-path.ts";
import {
  gitLine,
  gitlinkQuery,
  hasMetadata,
} from "../helpers/inventory-git.ts";
import { killProcessTree } from "../helpers/kill-process-tree.ts";
import { bomEncoding } from "../helpers/source-preview.ts";
import { decodeUtf8 } from "../helpers/utf8.ts";
import { localToolEnvironment } from "../multi-pass/environment.ts";
import {
  isWithin,
  resolveTrustedExecutable,
  type TraceTool,
  type TrustedExecutable,
} from "../trusted-executable.ts";
import { catalogEvidence, catalogNames, maxCatalogBytes } from "./catalog.ts";
import { asRecord } from "../record.ts";
import { configIdentity } from "./rule-config.ts";
import type { DiscoveryScope } from "./discovery-scope.ts";
import { dependencyEvidence, isDependencyManifest } from "./dependencies.ts";
import type {
  Discovery,
  TextMatch,
  TraceEvidence,
  TraceScope,
  ScopeResult,
  RuleExecution,
} from "./types.js";

// Native tool output is processed before the separate model response pages.
const MAX_RESPONSE_BYTES = 2560 * 1024;
const MAX_SOURCE_BYTES = 1024 * 1024;
const SOURCE_BATCH_SIZE = 16;
const GREP_FLAGS = ["--no-config", "--threads", "1", "--fixed-strings"];

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : String(error);
}

function checkoutPath(root: string, file: string) {
  return relative(root, file).split(sep).join("/");
}

class OpenGrepOutputLimitError extends Error {}
const CONTAINER_CONFIG_PATTERNS =
  "Dockerfile,Dockerfile.*,*.Dockerfile,Containerfile,Containerfile.*";
const PROJECT_CONFIG_GLOB = `{*.yaml,*.yml,*.json,*.toml,*.tf,*.hcl,BUILD,BUILD.bazel,*.bzl,${CONTAINER_CONFIG_PATTERNS}}`;
const PYTHON_MANIFESTS =
  "pyproject.toml,uv.lock,poetry.lock,pdm.lock,pylock.toml,Pipfile,Pipfile.lock,setup.cfg,setup.py";
const pythonManifests = new Set(PYTHON_MANIFESTS.split(","));
// Discovery yields text leads. isDependencyManifest selects files for structural analysis.
const manifestPatterns = [
  "package.json,package-lock.json,npm-shrinkwrap.json,pnpm-lock.yaml,yarn.lock,bun.lock",
  "Cargo.toml,Cargo.lock,go.mod,go.sum",
  PYTHON_MANIFESTS,
  "*requirements*.txt",
  CONTAINER_CONFIG_PATTERNS,
  "*.Containerfile",
  "BUILD,BUILD.bazel,MODULE.bazel,MODULE.bazel.lock,WORKSPACE,WORKSPACE.bazel,*.bzl",
  "Gemfile,Gemfile.lock,*.gemspec",
  "pom.xml,build.gradle,build.gradle.kts,gradle.lockfile,libs.versions.toml",
  "*.csproj,*.fsproj,*.vbproj,Directory.Packages.props,Directory.Build.props,packages.config,packages.lock.json",
  "composer.json,composer.lock,mix.exs,mix.lock",
  "pubspec.yaml,pubspec.lock,Package.swift,Package.resolved",
].flatMap((group) => group.split(","));
const MANIFEST_GLOB = `{${manifestPatterns.join(",")}}`;
// Git lists tracked, ignored files without applying ripgrep's types.
// Keep Node's matchesGlob case rules for wildcards, including on Windows,
// while allowing '*' to match a leading dot as rg --hidden does.
const manifestNames = new Set(manifestPatterns.filter((p) => !p.includes("*")));
const manifestWildcard = new RegExp(
  "^(?:" +
    manifestPatterns
      .filter((p) => p.includes("*"))
      .map((pattern) => pattern.split("*").map(escapeRegExp).join(".*"))
      .join("|") +
    ")$",
  process.platform === "win32" || process.platform === "darwin" ? "isu" : "su",
);
const identifier = /^[A-Za-z_][A-Za-z0-9_]*$/u;
const languages: Record<string, string> = {
  ".go": "go",
  ".py": "python",
  ".js": "javascript",
  ".jsx": "javascript",
  ".mjs": "javascript",
  ".cjs": "javascript",
  ".ts": "typescript",
  ".tsx": "typescript",
  ".mts": "typescript",
  ".cts": "typescript",
};

const sourceGlob = `{${Object.keys(languages)
  .map((ext) => "*" + ext)
  .join(",")}}`;

function inRequirementsDirectory(path: string): boolean {
  return path.endsWith(".txt") && path.split("/").includes("requirements");
}

// Normalize the carried suffix with the next chunk: even a run of separators
// spanning several reads represents only one PyPI separator.
function pythonSpelling(name: string) {
  return name.toLowerCase().replace(/[-_.]+/gu, "-");
}

// These files are text leads only. Read from the verified descriptor and carry
// a possible partial match across chunks, including UTF-16 requirements files.
async function containsPackage(
  handle: ScanFile,
  needle: string,
  pypi: boolean,
  scratch: Buffer,
  signal: AbortSignal,
) {
  if (pypi) needle = pythonSpelling(needle);
  let decoder: TextDecoder | undefined;
  let tail = "";
  for (const chunk of handle.chunks(scratch)) {
    decoder ??= new TextDecoder(bomEncoding(chunk));
    let text = tail + decoder.decode(chunk, { stream: true });
    if (pypi) text = pythonSpelling(text);
    const nul = text.indexOf("\0");
    if (nul !== -1) return text.slice(0, nul).includes(needle);
    if (text.includes(needle)) return true;
    tail = needle.length > 1 ? text.slice(1 - needle.length) : "";
    if (chunk.length === scratch.length) {
      await yieldToLoop();
      signal.throwIfAborted();
    }
  }
  return false;
}

function isTraceSourceFile(path: string): boolean {
  return Object.hasOwn(languages, extname(path));
}

function complete(evidence: TraceEvidence[]): ScopeResult {
  return { evidence, next: [], complete: true };
}

function empty(reason: string): ScopeResult {
  return { evidence: [], next: [], complete: false, reason };
}

const position = z.object({
  line: z.int().positive(),
  col: z.int().positive(),
  offset: z.int().nonnegative(),
});
const nativeOutput = z.object({
  results: z.array(
    z.object({
      path: z.string(),
      check_id: z.string(),
      start: position,
      end: position,
      extra: z.object({
        metadata: z.record(z.string(), z.unknown()).optional(),
        metavars: z
          .record(z.string(), z.object({ abstract_content: z.string() }))
          .optional(),
      }),
    }),
  ),
  errors: z.array(z.unknown()),
  paths: z.object({ scanned: z.array(z.string()).optional() }).optional(),
});

function nativeDiagnostics(stdout: string): string {
  try {
    const parsed = asRecord(JSON.parse(stdout));
    if (Array.isArray(parsed?.errors) && parsed.errors.length > 0)
      return JSON.stringify(parsed.errors);
  } catch {
    /* Preserve non-JSON native diagnostics verbatim. */
  }
  return stdout;
}

type Listing = { stdout: Buffer; truncated: boolean; stderr?: string };

// Git and rg write raw POSIX bytes in NUL-delimited lists. A replacement
// character from lossy decoding could refer to a different worktree file.
// A failed boundary or ignore check must stop that walk. Searches can keep
// verified entries by reporting a coverage gap instead.
function collectPaths(
  { stdout, truncated, stderr }: Listing,
  destination: (name: string) => Set<string> | undefined,
  report?: (error: Error) => void,
  repository?: string,
) {
  let reason = truncated ? "File discovery did not finish." : stderr?.trim();
  let start = 0;
  while (start < stdout.length) {
    const end = stdout.indexOf(0, start);
    if (end === -1) {
      reason ||= "Incomplete filename list from dependency discovery.";
      break;
    }
    const entry = stdout.subarray(start, end);
    start = end + 1;
    const name = repository
      ? resolve(repository, entry.toString())
      : entry.toString();
    const paths = destination(name);
    if (!paths) continue;
    if (isUtf8(entry)) paths.add(name);
    else reason ||= "A discovered path was not UTF-8.";
  }
  if (!reason) return;
  const error = new Error(reason);
  if (!report) throw error;
  report(error);
}

function listedPaths(
  list: Listing,
  report?: (error: Error) => void,
  include?: (name: string) => boolean,
) {
  const paths = new Set<string>();
  collectPaths(
    list,
    (name) => (!include || include(name) ? paths : undefined),
    report,
  );
  return paths;
}

type GrepMode = "grep" | "files" | "discovery";
type GitMode = "list" | "check-ignore" | "gitlinks" | "untracked";

async function invoke(
  tool: TrustedExecutable,
  args: string[],
  cwd: string,
  signal: AbortSignal,
  mode?: GrepMode | GitMode,
  input?: number | number[] | ScanFile | string,
): Promise<Listing> {
  signal.throwIfAborted();
  const windows = process.platform === "win32";
  const fromStart =
    typeof input === "object" && !Array.isArray(input) ? input : undefined;
  const child = spawn(executablePathForSpawn(tool.executable), args, {
    cwd,
    detached: !windows,
    stdio: Array.isArray(input)
      ? ["ignore", "pipe", "pipe", ...input]
      : [
          fromStart || typeof input === "string"
            ? "pipe"
            : typeof input === "number"
              ? input
              : "ignore",
          "pipe",
          "pipe",
        ],
    env: {
      ...localToolEnvironment(tool.environment),
      SEMGREP_SEND_METRICS: "off",
      SEMGREP_ENABLE_VERSION_CHECK: "0",
      OPENGREP_ENABLE_VERSION_CHECK: "0",
    },
    windowsHide: true,
  });
  let stopping = false;
  function stop() {
    if (stopping) return;
    stopping = true;
    // Some OpenGrep installations launch a separate native engine process.
    killProcessTree(child);
  }
  const output: Buffer[] = [],
    errors: Buffer[] = [];
  let size = 0,
    truncated = false;
  function collect(chunks: Buffer[], chunk: Buffer) {
    if (truncated) return;
    // Filename discovery feeds bounded source batches, not a model response.
    // Applying the diagnostic budget here would lose the rest of the files.
    if (chunks === output && mode && mode !== "grep") {
      chunks.push(chunk);
      return;
    }
    const remaining = MAX_RESPONSE_BYTES - size;
    chunks.push(chunk.subarray(0, remaining));
    size += chunk.length;
    if (size > MAX_RESPONSE_BYTES) {
      truncated = true;
      stop();
    }
  }
  // Keep only checkout boundaries from large Git listings. A NUL-delimited
  // record may span stdout chunks.
  let partial = Buffer.alloc(0);
  child.stdout!.on("data", (chunk: Buffer) => {
    if (mode !== "gitlinks" && mode !== "untracked")
      return collect(output, chunk);
    const data = partial.length ? Buffer.concat([partial, chunk]) : chunk;
    let offset = 0;
    for (let end; (end = data.indexOf(0, offset)) !== -1; offset = end + 1) {
      if (
        mode === "gitlinks"
          ? data.toString("ascii", offset, offset + 7) === "160000 "
          : data[end - 1] === "/".charCodeAt(0)
      )
        output.push(Buffer.from(data.subarray(offset, end + 1)));
    }
    partial = Buffer.from(data.subarray(offset));
  });
  child.stderr!.on("data", (chunk: Buffer) => collect(errors, chunk));
  signal.addEventListener("abort", stop, { once: true });
  let source: ReadStream | undefined;
  let inputError: Error | undefined;
  try {
    if (typeof input === "string") {
      child.stdin!.on("error", (error) => {
        inputError = error;
      });
      child.stdin!.end(input);
    } else if (fromStart) {
      source = fromStart.takeReadStream(0);
      source.once("error", (error) => {
        inputError = error;
        stop();
      });
      child.stdin!.on("error", (error: NodeJS.ErrnoException) => {
        source?.destroy();
        // rg stops reading as soon as its first requested match is found.
        if (error.code !== "EPIPE") {
          inputError = error;
          stop();
        }
      });
      source.pipe(child.stdin!);
    }
    await once(child, "close");
    const code = child.exitCode;
    signal.throwIfAborted();
    if (inputError) throw inputError;
    if (partial.length) throw new Error("Incomplete Git index listing.");
    if (truncated && !mode)
      throw new OpenGrepOutputLimitError(
        "OpenGrep response exceeded the byte limit.",
      );
    // rg can emit valid matches alongside a read error. Let discovery
    // retain them and report the gap, including for descriptor batches.
    if (mode === "discovery" && code === 2)
      return {
        stdout: Buffer.concat(output),
        truncated,
        stderr:
          Buffer.concat(errors).toString().trim() || "File discovery failed.",
      };
    const index =
      mode === "list" || mode === "gitlinks" || mode === "untracked";
    if (!truncated && code !== 0 && !(mode && !index && code === 1))
      throw new Error(
        [
          Buffer.concat(errors).toString().trim(),
          ...(!mode
            ? [nativeDiagnostics(Buffer.concat(output).toString()).trim()]
            : []),
        ]
          .filter(Boolean)
          .join("\n") || `Tool exited with status ${code}.`,
      );
    return {
      stdout: Buffer.concat(output),
      truncated,
      ...(!mode || index || mode === "check-ignore"
        ? { stderr: Buffer.concat(errors).toString() }
        : {}),
    };
  } finally {
    source?.destroy();
    signal.removeEventListener("abort", stop);
  }
}

function leaf(scope: TraceScope) {
  return scope.symbol?.split(/::|\./u).at(-1) || scope.package;
}

function escapeRegExp(text: string) {
  return text.replace(/[.*+?^$(){}|[\]\\]/gu, "\\$&");
}

function operationPattern(symbol: string) {
  // A word boundary beside punctuation can exclude a literal call like api.$read().
  const start = /^\w/u.test(symbol) ? "\\b" : "";
  const end = /\w$/u.test(symbol) ? "\\b" : "";
  return start + escapeRegExp(symbol) + end;
}

// Match both literals within the same file before scheduling source batches.
function sourceSearchPattern(symbol: string, terms: readonly string[]) {
  const operation = operationPattern(symbol);
  const symbolPattern = new RegExp(operation, "u");
  const alternatives = terms.map((term) => {
    const literal = escapeRegExp(term);
    if (symbol.includes(term)) return operation;
    if (symbolPattern.test(term)) return literal;
    return literal + ".*" + operation + "|" + operation + ".*" + literal;
  });
  return "(?s)(?:" + alternatives.join("|") + ")";
}

// An interpreter's static inline program is text to the outer parser.
function inlinePythonOperationLeads(
  file: string,
  contents: Buffer,
  symbol: string,
  terms: readonly string[],
  structuralLines: ReadonlySet<number>,
): TextMatch[] {
  if (!contents.includes("-c")) return [];
  const source = contents.toString("utf8");
  const literalStarts = new Set<number>();
  const scriptNames = new Set<string>();
  const launch =
    /(?:\bsys\.executable|(["'])python(?:3(?:\.\d+)?)?\1)\s*,\s*(["'])-c\2\s*,\s*/gu;
  const reference = /[A-Za-z_]\w*(?=\s*[,)\]])/uy;
  for (const match of source.matchAll(launch)) {
    const start = match.index + match[0].length;
    reference.lastIndex = start;
    const name = reference.exec(source)?.[0];
    if (name) scriptNames.add(name);
    else literalStarts.add(start);
  }
  if (scriptNames.size > 0) {
    const assignment = /^[ \t]*([A-Za-z_]\w*)[ \t]*=[ \t]*/gmu;
    for (const match of source.matchAll(assignment)) {
      if (scriptNames.has(match[1]))
        literalStarts.add(match.index + match[0].length);
    }
  }

  const literal = /[rRuU]?("""|''')(.*?)\1/suy;
  const operation = new RegExp(operationPattern(symbol) + "[ \\t]*\\(", "u");
  const lines = new Set<number>();
  for (const start of literalStarts) {
    literal.lastIndex = start;
    const match = literal.exec(source);
    const body = match?.[2];
    if (!match || !body || !terms.some((term) => body.includes(term))) continue;
    const bodyStart = start + match[0].length - body.length - match[1].length;
    const firstLine = source.slice(0, bodyStart).split("\n").length;
    for (const [offset, line] of body.split("\n").entries()) {
      const originalLine = firstLine + offset;
      if (
        !structuralLines.has(originalLine) &&
        !line.trimStart().startsWith("#") &&
        operation.test(line)
      ) {
        lines.add(originalLine);
      }
    }
  }
  return [...lines].map((line) => ({ source: file, line, text: symbol }));
}

function fileAnalyzer(scope: TraceScope, path: string) {
  if (isDependencyManifest(path)) return "manifest";
  if (scope.rules !== undefined) return "opengrep";
  if (isTraceSourceFile(path)) return "opengrep";
}

function sourceBatches(
  scope: TraceScope,
  files: readonly string[],
): TraceScope[] {
  const groups = Map.groupBy(
    [...new Set(files)].sort(),
    (file) => languages[extname(file)] ?? extname(file),
  );
  const scopes: TraceScope[] = [];
  for (const group of groups.values()) {
    for (let offset = 0; offset < group.length; offset += SOURCE_BATCH_SIZE) {
      scopes.push({
        ...scope,
        kind: "source_batch",
        files: group.slice(offset, offset + SOURCE_BATCH_SIZE),
      });
    }
  }
  return scopes;
}

export function sourceFileScopes(
  scope: TraceScope,
  files: readonly string[],
): TraceScope[] {
  const direct: TraceScope[] = [];
  const source: string[] = [];
  for (const file of files) {
    if (fileAnalyzer(scope, file) === "opengrep")
      source.push(normalize(file).split(sep).join("/"));
    else direct.push({ ...scope, kind: "file", path: file });
  }
  return [...direct, ...sourceBatches(scope, source)];
}

async function checkoutRealpath(path: string) {
  return decodeUtf8(await realpath(path, { encoding: "buffer" }));
}

function checkoutRealpathSync(path: string) {
  return decodeUtf8(realpathSync.native(path, { encoding: "buffer" }));
}

export function openTraceCheckout(
  checkout: string,
  bundledTools?: () => string | undefined,
) {
  if (!isAbsolute(checkout))
    throw new Error("Dependency trace checkout must be an absolute directory.");
  const requested = resolve(checkout);
  const before = lstatSync(requested, { bigint: true });
  const root = checkoutRealpathSync(requested);
  if (!before.isDirectory())
    throw new Error(
      "Dependency trace checkout is not a safe regular directory.",
    );
  const readRoot = openScanReadRoot(root);
  try {
    const held = readRoot.verify();
    if (before.dev !== held.dev || before.ino !== held.ino)
      throw new Error("Dependency trace checkout changed while opening.");
    return { root, readRoot, bundledTools };
  } catch (error) {
    readRoot.close();
    throw error;
  }
}

type TraceCheckout = ReturnType<typeof openTraceCheckout>;

async function checkoutTarget(checkout: TraceCheckout, requested: string) {
  const { root, readRoot } = checkout;
  readRoot.verify();
  if (isAbsolute(requested))
    throw new Error("A checkout-relative scope is required.");
  const path = resolve(root, requested);
  if (!isWithin(root, path))
    throw new Error("Scope must be a non-symlink path in the checkout.");
  const before = lstatSync(path, { bigint: true });
  if ((await checkoutRealpath(path)) !== path)
    throw new Error("Scope must be a non-symlink path in the checkout.");
  // Native discovery still operates on paths. Reject a substituted scope
  // before launch and before using its output, even if the root is unchanged.
  function verify() {
    readRoot.verify();
    const current = lstatSync(path, { bigint: true });
    if (
      current.dev !== before.dev ||
      current.ino !== before.ino ||
      checkoutRealpathSync(path) !== path
    )
      throw new Error("The dependency trace scope changed during discovery.");
  }
  verify();
  return { path, verify, directory: before.isDirectory() };
}

// These are locations to inspect. A CI check and a service declaration can
// both reference the same project without identifying the same application.
async function findProjectReferences(
  checkout: TraceCheckout,
  project: string,
  signal?: AbortSignal,
): Promise<{
  references: { path: string; line: number }[];
  complete: boolean;
  reason?: string;
}> {
  const timeout = AbortSignal.timeout(3000);
  const budget = signal ? AbortSignal.any([signal, timeout]) : timeout;
  const references: { path: string; line: number }[] = [];
  try {
    budget.throwIfAborted();
    const { root } = checkout;
    const { path, verify } = await checkoutTarget(checkout, project);
    if (path === root)
      throw new Error("Expected a project below the checkout root.");
    const needle = checkoutPath(root, path);
    // ripgrep searches literally. Filter partial path components such as
    // "apps/mail-preview" for "apps/mail" before publishing candidate lines.
    const literal = escapeRegExp(needle);
    const component = new RegExp(
      "(?<![\\p{L}\\p{N}_.-])" + literal + "(?![\\p{L}\\p{N}_.-])",
      "u",
    );
    const rg = await resolveTrustedExecutable(
      "rg",
      process.env,
      root,
      checkout.bundledTools,
    );
    if (!rg) throw new Error("ripgrep is unavailable.");
    verify();
    const { stdout, truncated } = await invoke(
      rg,
      [
        ...GREP_FLAGS,
        "--json",
        "--hidden",
        "--type-add",
        `projectconfig:${PROJECT_CONFIG_GLOB}`,
        "--type",
        "projectconfig",
        "--glob",
        "!.git",
        "-e",
        needle,
        "--",
        root,
      ],
      tmpdir(),
      budget,
      "grep",
    );
    verify();
    let reason = truncated
      ? "Project reference output exceeded the byte limit."
      : undefined;
    for (const row of stdout.toString().split("\n").slice(0, -1)) {
      const result = asRecord(JSON.parse(row));
      if (result?.type !== "match") continue;
      const data = asRecord(result.data);
      const path = asRecord(data?.path)?.text;
      const text = asRecord(data?.lines)?.text;
      if (typeof path !== "string" || typeof text !== "string") {
        reason ??= "A matching path or line was not UTF-8.";
        continue;
      }
      if (!component.test(text)) continue;
      if (typeof data?.line_number !== "number") {
        reason ??= "A matching line had no line number.";
        continue;
      }
      references.push({
        path: checkoutPath(root, path),
        line: data.line_number,
      });
    }
    return reason
      ? { references, complete: false, reason }
      : { references, complete: true };
  } catch (error) {
    signal?.throwIfAborted();
    return {
      references,
      complete: false,
      reason: timeout.aborted
        ? "Project reference search timed out."
        : errorMessage(error).slice(0, 500),
    };
  }
}

const MISSING_RULES =
  "OpenGrep call and flow analysis requires model-authored rules in the trace request.";

function executedConfig(scope: TraceScope) {
  if (!scope.rules?.length) throw new Error(MISSING_RULES);
  return { rules: scope.rules };
}

function taintIntrafile(scope: TraceScope) {
  return Boolean(
    scope.source_symbol || scope.rules?.some((rule) => rule.mode === "taint"),
  );
}

// Keep repository configuration, filenames and ignore rules out of the native
// parser. The temporary input is exactly the bytes whose fingerprint we cache.
export function localProvider(
  source: string | TraceCheckout,
  discoveryScope?: DiscoveryScope,
) {
  const checkout =
    typeof source === "string" ? openTraceCheckout(source) : source;
  const { root, readRoot } = checkout;
  const toRelative = (file: string) => checkoutPath(root, file);
  function snapshot(path: string, maxBytes = MAX_SOURCE_BYTES) {
    const handle = readRoot.openFile(toRelative(path));
    if (!handle) throw new Error("Scan file disappeared while opening.");
    return snapshotFile(handle, maxBytes);
  }

  function pnpmWorkspace(path: string) {
    for (let dir = dirname(path); ; dir = dirname(dir)) {
      const handle = readRoot.openFile(
        toRelative(join(dir, "pnpm-workspace.yaml")),
      );
      if (handle)
        return snapshotFile(handle, MAX_SOURCE_BYTES).toString("utf8");
      if (dir === root) return;
    }
  }

  function snapshotFile(handle: ScanFile, maxBytes: number) {
    try {
      const size = Number(handle.stat().size);
      if (size > maxBytes)
        throw new Error(
          "File exceeds the intrafile scope or is not a regular file.",
        );
      const contents = Buffer.alloc(size + 1);
      if (handle.read(contents).length !== size)
        throw new Error("File changed while reading.");
      return contents.subarray(0, size);
    } finally {
      handle.close();
    }
  }

  const tools = new Map<TraceTool, Promise<TrustedExecutable | null>>();
  let inheritedDescriptors = true;
  function tool(name: TraceTool) {
    const existing = tools.get(name);
    if (existing) return existing;
    const found = resolveTrustedExecutable(
      name,
      process.env,
      root,
      checkout.bundledTools,
    );
    tools.set(name, found);
    return found;
  }

  const target = (scope: TraceScope) =>
    checkoutTarget(checkout, scope.path ?? ".");

  async function grep(
    args: string[],
    signal: AbortSignal,
    mode: GrepMode,
    input?: number | number[] | ScanFile,
  ) {
    const rg = await tool("rg");
    if (!rg) throw new Error("ripgrep is unavailable.");
    return invoke(rg, [...GREP_FLAGS, ...args], tmpdir(), signal, mode, input);
  }

  async function checkoutGit() {
    if (!lstatSync(join(root, ".git"), { throwIfNoEntry: false })) return;
    const git = await tool("git");
    if (!git)
      throw new Error(
        "Git unavailable; tracked ignored files cannot be checked.",
      );
    const environment = Object.fromEntries(
      Object.entries(git.environment).filter(
        ([name]) => !name.toUpperCase().startsWith("GIT_"),
      ),
    );
    return { ...git, environment };
  }

  function checkoutQueries(
    tool: TrustedExecutable,
    repository: string,
    signal: AbortSignal,
  ) {
    async function run(
      args: string[],
      mode: GitMode | "grep" = "list",
      input?: string,
    ) {
      // Discovery only needs index names. Never expand a sparse index
      // through the checkout's object alternates or a lazy fetch.
      const directory = await mkdtemp(join(tmpdir(), "trace-index-"));
      try {
        const environment = {
          ...tool.environment,
          GIT_OBJECT_DIRECTORY: directory,
          GIT_NO_LAZY_FETCH: "1",
          // Only the boundary listing needs an empty index. A parent's
          // tracked files can otherwise hide an embedded checkout.
          ...(mode === "untracked" && {
            GIT_INDEX_FILE: join(directory, "index"),
          }),
        };
        return await invoke(
          { ...tool, environment },
          [
            "--no-pager",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "sparse.expectFilesOutsideOfPatterns=false",
            "-C",
            repository,
            ...args,
          ],
          tmpdir(),
          signal,
          mode,
          input,
        );
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }

    // Git supplies filenames only. Contents come from the worktree.
    function list(
      selection: "--ignored" | "--others" | "untracked",
      paths: string[],
    ) {
      const embedded = selection === "untracked";
      const args = [
        "--literal-pathspecs",
        "ls-files",
        "--sparse",
        ...(embedded ? ["--others"] : ["--cached", selection]),
        "--exclude-standard",
        "-z",
        "--",
        ...paths,
      ];
      return run(args, embedded ? "untracked" : "list");
    }

    // Git and ripgrep can disagree about case and configured ignore files.
    // --no-index keeps wildcard names literal. Git can warn about an
    // unreadable ignore file and still exit 0 or 1.
    async function ignored(paths: string[]) {
      const result = await run(
        ["check-ignore", "--no-index", "--stdin", "-z"],
        "check-ignore",
        paths
          .map((path) => "./" + checkoutPath(repository, path) + "\0")
          .join(""),
      );
      return new Set(
        Array.from(listedPaths(result), (name) => resolve(repository, name)),
      );
    }

    // Keep Git's index records separate from untracked filenames. Only
    // embedded repositories have a trailing slash in the latter listing.
    async function nested(path: string, report: (error: unknown) => void) {
      const scope = checkoutPath(repository, path) || ".";
      // Git reports an unregistered checkout as a directory only if the
      // pathspec stops at its boundary. A deeper scope can hide it entirely.
      let boundary = repository;
      for (const part of scope.split("/")) {
        boundary = join(boundary, part);
        if (boundary !== path && hasMetadata(boundary)) break;
      }
      const query = gitlinkQuery(
        repository,
        scope,
        () => config.stdout,
        true,
        "--sparse",
      );
      const [index, { stderr, ...untracked }, config] = await Promise.all([
        run(query.args, "gitlinks"),
        list("untracked", [checkoutPath(repository, boundary) || "."]),
        run(["config", "--bool", "core.ignorecase"], "grep"),
      ]);
      // An ignore warning affects the untracked listing, not the gitlinks.
      if (stderr?.trim()) report(new Error(stderr.trim()));
      const links = query.entries([...listedPaths(index)]);
      const children = new Set(Array.from(links, ({ child }) => child));
      collectPaths(untracked, () => children, undefined, repository);
      // During a merge, different stages can contain overlapping gitlinks.
      // Only the nearest checkout can tell us which deeper links are active.
      const nearest = [...children].filter((child) => {
        if (child === repository || !isWithin(repository, child))
          throw new Error("Invalid submodule path.");
        return !childCheckout({ repository, children }, child);
      });
      return {
        children: new Set(nearest),
        ignoreCase: config.stdout.toString().trim() === "true",
      };
    }

    async function topLevel() {
      const result = await run(["rev-parse", "--show-toplevel"]);
      const path = gitLine(result.stdout);
      if (result.truncated || result.stderr?.trim() || !isAbsolute(path))
        throw new Error(
          result.stderr?.trim() || "Could not verify Git directory.",
        );
      return resolve(path);
    }
    return { tool, list, ignored, nested, topLevel };
  }

  async function verifiedGit(
    git: TrustedExecutable,
    child: string,
    signal: AbortSignal,
    modules?: string,
  ) {
    const marker = join(child, ".git");
    const info = lstatSync(marker, { throwIfNoEntry: false });
    // An uninitialized submodule has an empty working directory.
    if (modules && !info && !readRoot.readDirectory(toRelative(child)).length)
      return;
    let metadata = marker;
    if (info?.isFile()) {
      // Absorbed submodules can live under a linked worktree's external
      // metadata. Separate Git directories must stay inside the checkout.
      const pointer = decodeUtf8(snapshot(marker)).replace(/[\r\n]+$/u, "");
      if (!pointer.startsWith("gitdir: "))
        throw new Error("Invalid Git metadata.");
      metadata = resolve(child, pointer.slice("gitdir: ".length));
      if (
        modules &&
        !isWithin(modules, metadata) &&
        (!isWithin(root, metadata) ||
          basename(metadata).toLowerCase() === ".git")
      )
        throw new Error("Unexpected submodule Git directory.");
    }
    if (
      !lstatSync(metadata).isDirectory() ||
      checkoutRealpathSync(metadata) !== metadata
    )
      throw new Error("Invalid Git metadata.");
    // Git can read and refresh a split index even during a read-only query.
    // Check its possible backing files before asking Git to open the index.
    const indexName =
      /^(?:index|sharedindex\.(?:[a-f0-9]{40}|[a-f0-9]{64}))$/iu;
    for (const entry of await readdir(metadata, { withFileTypes: true })) {
      if (!entry.isFile() && indexName.test(entry.name))
        throw new Error("Invalid Git index.");
    }
    // With GIT_DIR set, Git defaults to the caller's directory when
    // core.worktree is absent. A gitfile must prove ownership independently.
    let probeFrom = child;
    if (info?.isFile()) {
      const common = join(metadata, "commondir");
      if (lstatSync(common, { throwIfNoEntry: false })) {
        // A linked worktree has a reciprocal pointer to its .git file.
        const pointer = (name: string) =>
          readScanFile(metadata, name, (handle) =>
            resolve(metadata, gitLine(snapshotFile(handle, MAX_SOURCE_BYTES))),
          );
        const directory = await pointer("commondir");
        if (
          (modules && !isWithin(root, directory)) ||
          dirname(metadata) !== join(directory, "worktrees") ||
          (await pointer("gitdir")) !== marker
        )
          throw new Error("Unexpected linked worktree.");
      } else {
        // Ask from outside the child so only an explicit worktree can match.
        probeFrom = dirname(child);
      }
    }
    const nested: TrustedExecutable = {
      ...git,
      environment: { ...git.environment, GIT_DIR: metadata },
    };
    delete nested.environment.GIT_WORK_TREE;
    if (
      (info?.isFile() || modules) &&
      (await checkoutQueries(nested, probeFrom, signal).topLevel()) !== child
    )
      throw new Error("Git metadata does not identify this worktree.");
    nested.environment.GIT_WORK_TREE = child;
    return { ...checkoutQueries(nested, child, signal), metadata };
  }

  type SearchRoot = {
    git?: Awaited<ReturnType<typeof verifiedGit>>;
    repository: string;
    path: string;
    verify: () => void;
    walk: boolean;
    ignoreCase: boolean;
    children: Set<string>;
  };

  // Publish the parent's verified matches before inspecting its children.
  // A failed child never falls back to the outer index or ignore rules.
  async function* discoveryRoots(
    location: Awaited<ReturnType<typeof target>>,
    tool: TrustedExecutable | undefined,
    signal: AbortSignal,
    report: (error: unknown) => undefined,
  ) {
    async function* visit(
      repository: string,
      git: SearchRoot["git"],
      verify: () => void,
      inheritedCase?: boolean,
    ): AsyncGenerator<SearchRoot> {
      verify();
      const path = isWithin(repository, location.path)
        ? location.path
        : repository;
      const { children, ignoreCase } = git
        ? await git.nested(path, report)
        : { children: new Set<string>(), ignoreCase: false };
      verify();
      const enclosing = [...children].some((child) => isWithin(child, path));
      let ignoredChildren: Set<string> | undefined;
      if (!enclosing) {
        const ignored =
          !!git && path !== repository && (await git.ignored([path])).has(path);
        // A parent walk is reusable only with the same ignore case rules.
        yield {
          git,
          repository,
          path,
          verify,
          walk: inheritedCase !== ignoreCase && !ignored,
          children,
          ignoreCase,
        };
        if (git && !ignored && children.size)
          ignoredChildren = await git.ignored([...children]).catch(report);
      }
      if (!git || !children.size) return;
      const modules = join(git.metadata, "modules");
      for (const child of children) {
        signal.throwIfAborted();
        try {
          const nested = await checkoutTarget(checkout, toRelative(child));
          const submodule = await verifiedGit(git.tool, child, signal, modules);
          if (submodule)
            yield* visit(
              child,
              submodule,
              () => {
                verify();
                nested.verify();
              },
              ignoredChildren && !ignoredChildren.has(child)
                ? ignoreCase
                : undefined,
            );
        } catch (error) {
          report(
            new Error(
              `Could not check submodule ${toRelative(child)}: ${errorMessage(error)}`,
            ),
          );
        }
      }
    }
    yield* visit(
      root,
      tool && (await verifiedGit(tool, root, signal)),
      location.verify,
    );
  }

  function childCheckout(
    { repository, children }: Pick<SearchRoot, "repository" | "children">,
    file: string,
  ) {
    if (!children.size) return;
    for (let dir = dirname(file); dir !== repository; dir = dirname(dir)) {
      if (children.has(dir)) return dir;
      if (dir === dirname(dir)) throw new Error("Invalid discovery path.");
    }
  }

  // Only probe siblings of files that matched this query. Most queries do not
  // have a catalog nearby and need no extra child process.
  async function adjacentCatalogs(
    files: string[],
    { git, repository }: SearchRoot,
    signal: AbortSignal,
  ) {
    const dirs = new Set(
      files
        .filter((file) => !catalogNames.includes(basename(file)))
        .map((file) => dirname(file)),
    );
    const paths: string[] = [];
    for (const dir of dirs) {
      signal.throwIfAborted();
      for (const name of catalogNames) {
        const candidate = join(dir, name);
        if ((await lstat(candidate).catch(() => undefined))?.isFile())
          paths.push(candidate);
      }
    }
    if (!paths.length) return [];
    // Keep ignored, untracked catalogs out of results just like source files.
    const names = git
      ? paths.map((path) => checkoutPath(repository, path))
      : paths;
    const list = git
      ? await git.list("--others", names)
      : await grep(
          [
            "--files",
            "--max-depth",
            "1",
            "--hidden",
            "--type-add",
            "catalog:catalog-info.{yaml,yml}",
            "--type",
            "catalog",
            "--null",
            "--",
            ...new Set(paths.map((file) => dirname(file))),
          ],
          signal,
          "files",
        );
    const visible = listedPaths(list);
    const catalogs = names.filter((file) => visible.has(file));
    return catalogs.map((path) => toRelative(resolve(repository, path)));
  }

  async function searchPythonFiles(
    paths: Set<string>,
    { path, verify }: SearchRoot,
    needle: string,
    pypi: boolean,
    signal: AbortSignal,
    onMatch: (source: string) => void,
    tracked = paths,
  ) {
    if (!paths.size) return;
    const scratch = Buffer.allocUnsafe(64 * 1024);
    let gap: string | undefined;
    let count = 0;
    for (const candidate of paths) {
      if (count && count % SOURCE_BATCH_SIZE === 0) await yieldToLoop();
      count++;
      signal.throwIfAborted();
      if (!isWithin(path, candidate)) continue;
      const name = toRelative(candidate);
      const indexed = tracked.has(candidate);
      let handle: ScanFile | null = null;
      try {
        // A tracked file may have been removed or replaced by a symlink.
        if (indexed && checkoutRealpathSync(candidate) !== candidate) continue;
        handle = readRoot.openFile(name);
        if (!handle) {
          if (!indexed) gap ??= `File changed during discovery: ${name}`;
          continue;
        }
        if (!(await containsPackage(handle, needle, pypi, scratch, signal)))
          continue;
      } catch (error) {
        signal.throwIfAborted();
        if (!indexed || (error as NodeJS.ErrnoException).code !== "ENOENT")
          gap ??= `Could not search ${name}: ${errorMessage(error).slice(0, 500)}`;
        continue;
      } finally {
        handle?.close();
      }

      signal.throwIfAborted();
      verify();
      onMatch(candidate);
    }
    verify();
    return gap;
  }

  // Search explicit candidates via verified worktree handles, never by
  // passing repository-controlled filenames back to ripgrep.
  async function searchTrackedFiles(
    paths: string[],
    { path: dir, verify }: SearchRoot,
    searchArgs: string[],
    onMatch: (path: string) => void,
    signal: AbortSignal,
  ) {
    let reason: string | undefined;
    for (let offset = 0; offset < paths.length; offset += SOURCE_BATCH_SIZE) {
      const inputs: { path: string; handle: ScanFile }[] = [];
      try {
        for (const path of paths.slice(offset, offset + SOURCE_BATCH_SIZE)) {
          signal.throwIfAborted();
          if (!isWithin(dir, path)) continue;
          try {
            const handle =
              (await checkoutRealpath(path)) === path &&
              readRoot.openFile(toRelative(path));
            if (handle) inputs.push({ path, handle });
          } catch (error) {
            signal.throwIfAborted();
            // Tracked files can be deleted locally before the index is updated.
            if ((error as NodeJS.ErrnoException).code !== "ENOENT")
              reason ??= `Could not check ${toRelative(path)}: ${errorMessage(error)}`;
          }
        }
        if (!inputs.length) continue;
        const names = inputs.map((_, index) => "/dev/fd/" + (index + 3));
        // Reuse the opened source: a launcher can consume its descriptor first.
        async function searchStdin(fromStart: boolean, found?: Set<string>) {
          for (const [index, { path, handle }] of inputs.entries()) {
            if (found?.has(names[index])) continue;
            try {
              const match = await grep(
                [
                  "--count-matches",
                  "--max-count",
                  "1",
                  ...searchArgs,
                  "--",
                  "-",
                ],
                signal,
                "grep",
                fromStart ? handle : handle.descriptor,
              );
              if (match.truncated) reason ??= "File search did not finish.";
              if (Number(match.stdout.toString()) > 0) {
                verify();
                onMatch(path);
              }
            } catch (error) {
              signal.throwIfAborted();
              reason ??= `Could not search ${toRelative(path)}: ${errorMessage(error).slice(0, 500)}`;
            }
          }
        }
        if (process.platform === "win32" || !inheritedDescriptors) {
          await searchStdin(process.platform !== "win32");
          continue;
        }
        const { stderr, ...match } = await grep(
          ["--files-with-matches", "--null", ...searchArgs, "--", ...names],
          signal,
          "discovery",
          inputs.map(({ handle }) => handle.descriptor),
        );
        // Handle descriptor errors separately so a launcher can retry over stdin.
        const found = listedPaths(match, (error) => {
          reason ??= error.message;
        });
        verify();
        for (const [index, { path }] of inputs.entries())
          if (found.has(names[index])) onMatch(path);
        if (stderr) {
          const errors = stderr
            .split("\n")
            .filter((line) => names.some((name) => line.includes(name + ":")));
          if (
            errors.some(
              (line) =>
                line.includes("Bad file descriptor (os error 9)") ||
                line.includes("No such file or directory (os error 2)"),
            )
          ) {
            // Some trusted launchers close additional inherited descriptors.
            inheritedDescriptors = false;
            await searchStdin(true, found);
          } else {
            reason ??= stderr.slice(0, 500);
            // A tool failure unrelated to any input will affect every batch.
            if (!errors.length && !found.size) break;
          }
        }
      } finally {
        for (const { handle } of inputs) handle.close();
      }
    }
    return reason;
  }

  let nativeVersion: string | undefined;
  const versionProbes = new WeakMap<AbortSignal, Promise<string | undefined>>();
  async function opengrepVersion(signal: AbortSignal) {
    if (nativeVersion) return nativeVersion;
    let probe = versionProbes.get(signal);
    if (!probe) {
      probe = (async () => {
        const executable = await tool("opengrep");
        if (!executable) return undefined;
        const { stdout } = await invoke(
          executable,
          ["--version"],
          tmpdir(),
          signal,
        );
        nativeVersion = JSON.stringify([
          executable.executable,
          stdout.toString().trim(),
        ]);
        return nativeVersion;
      })();
      versionProbes.set(signal, probe);
    }
    return probe;
  }

  async function snapshotFingerprint(
    scope: TraceScope,
    signal: AbortSignal,
    analyzer: "manifest" | "opengrep",
    inputs: Buffer<ArrayBuffer>[],
  ) {
    if (!inputs.length) return "[]";
    if (analyzer === "opengrep" && !scope.rules?.length) return undefined;
    const versionKey =
      analyzer === "manifest"
        ? "manifest-declarations-v5"
        : await opengrepVersion(signal).catch(() => undefined);
    signal.throwIfAborted();
    if (!versionKey) return undefined;
    const digests = await Promise.all(
      inputs.map((contents) => webcrypto.subtle.digest("SHA-256", contents)),
    );
    // The scope key already contains the package, symbol, version and path.
    const prefix = [
      "intrafile-rules-v3",
      versionKey,
      ...(analyzer === "opengrep"
        ? [configIdentity(executedConfig(scope)).sha256, taintIntrafile(scope)]
        : []),
    ];
    const fingerprints = digests.map((digest) =>
      JSON.stringify([...prefix, Buffer.from(digest).toString("hex")]),
    );
    return scope.kind === "source_batch"
      ? JSON.stringify(fingerprints)
      : fingerprints[0];
  }

  async function sourceSnapshot(file: string) {
    const { path } = await checkoutTarget(checkout, file);
    return snapshot(path);
  }

  async function scanCalls(
    scope: TraceScope,
    inputs: readonly { file: string; contents: Buffer<ArrayBuffer> }[],
    signal: AbortSignal,
  ): Promise<ScopeResult[]> {
    if (!scope.rules?.length) return inputs.map(() => empty(MISSING_RULES));
    const opengrep = await tool("opengrep");
    if (!opengrep)
      return inputs.map(() =>
        empty("OpenGrep is required for call and flow matching."),
      );
    const directory = await mkdtemp(join(tmpdir(), "codex-security-trace-"));
    let ruleExecution: RuleExecution | undefined;
    try {
      const language = languages[extname(inputs[0].file)];
      const identity = configIdentity(executedConfig(scope));
      const engine = await opengrepVersion(signal);
      const taint = taintIntrafile(scope);
      ruleExecution = {
        id: configIdentity([identity.sha256, engine, taint]).sha256,
        configSha256: identity.sha256,
        // Snapshot precisely the serialized executedConfig sent to the engine.
        config: JSON.parse(identity.text) as ReturnType<typeof executedConfig>,
        engine: engine!,
        taintIntrafile: taint,
      };
      const filenames = inputs.map(({ file }, index) => {
        const extension = extname(file);
        const suffix =
          extension === ".mts" || extension === ".cts" ? ".ts" : extension;
        return `input-${index}${suffix}`;
      });
      await Promise.all(
        inputs.map(({ contents }, index) =>
          writeFile(join(directory, filenames[index]), contents),
        ),
      );
      await writeFile(join(directory, "rules.json"), identity.text);
      const { stdout, stderr } = await invoke(
        opengrep,
        [
          "scan",
          "--disable-version-check",
          "--jobs",
          "1",
          "--no-git-ignore",
          // Per-rule engine limit. Process RSS also includes the runtime.
          "--max-memory",
          "256",
          ...(taint ? ["--taint-intrafile"] : []),
          "--json",
          "-c",
          "rules.json",
          ...filenames,
        ],
        directory,
        signal,
      );
      const output: unknown = JSON.parse(stdout.toString());
      if (!nativeOutput.validate(output))
        throw new Error("Invalid OpenGrep result.");
      const byFile = new Map<string, typeof output.results>();
      for (const finding of output.results) {
        const path = resolve(directory, finding.path);
        const previous = byFile.get(path);
        if (previous) previous.push(finding);
        else byFile.set(path, [finding]);
      }
      const scanned = new Set(
        output.paths?.scanned?.map((file) => resolve(directory, file)),
      );
      const needle = leaf(scope);
      const ruleExecutionId = ruleExecution.id;
      const batch = scope.kind === "source_batch";
      const needsCallerRules =
        !scope.source_symbol && !(batch && scope.source_terms);
      return inputs.map(({ file, contents }, index) => {
        const path = join(directory, filenames[index]);
        const findings = byFile.get(path) ?? [];
        const fileEntity = { kind: "file", name: file };
        const callers = new Map<number, string>();
        for (const finding of findings) {
          if (
            finding.start.offset > finding.end.offset ||
            finding.end.offset > contents.length
          )
            throw new Error("Invalid OpenGrep result range.");
          const name = finding.extra.metavars?.["$CALLER"]?.abstract_content;
          if (name && identifier.test(name))
            callers.set(finding.start.offset, name);
        }
        const evidence: TraceEvidence[] = [];
        let hasCaller = false;
        const textMatches: TextMatch[] = [];
        for (const { start, end, extra, check_id } of findings) {
          const provenance = {
            ruleExecutionId,
            nativeRuleId: check_id,
          };
          if (extra.metadata?.evidence_kind === "unresolved_lead") {
            textMatches.push({
              source: file,
              line: start.line,
              text: contents.toString("utf8", start.offset, end.offset),
              ...provenance,
            });
            continue;
          }
          const caller = callers.get(start.offset);
          const from = caller
            ? { kind: "symbol", name: caller, scope: file }
            : fileEntity;
          if (needsCallerRules && caller && caller !== needle) hasCaller = true;
          let calleeText = extra.metavars?.["$ALIAS"]?.abstract_content;
          if (calleeText === undefined && !extra.metavars?.["$RECEIVER"]) {
            // OpenGrep can match a bare Python import alias by its original
            // name. Read the identifier at the native match's byte offset.
            const paren = contents.indexOf("(", start.offset);
            if (paren !== -1) {
              const name = contents
                .toString("utf8", start.offset, paren)
                .trim();
              if (identifier.test(name)) calleeText = name;
            }
          }
          evidence.push({
            source: file,
            line: start.line,
            match: { start, end, ...provenance },
            step: {
              ...provenance,
              from,
              relation: scope.source_symbol
                ? "candidate_flow"
                : "candidate_call",
              calleeText: calleeText ?? needle,
              ...(scope.source_symbol && { sourceText: scope.source_symbol }),
            },
          });
        }
        const reasons: string[] = [];
        if (hasCaller)
          reasons.push(
            "Following the caller symbols in this trace requires new model-authored rules.",
          );
        const skipped = !scanned.has(path);
        if (skipped) reasons.push("OpenGrep skipped a file.");
        if (output.errors.length)
          reasons.push(
            "OpenGrep reported incomplete analysis: " +
              JSON.stringify(output.errors),
          );
        if ((skipped || output.errors.length > 0) && stderr?.trim())
          reasons.push(stderr.trim());
        const reason = reasons.join(" ");
        if (
          language === "python" &&
          scope.source_terms &&
          !scope.source_symbol
        ) {
          for (const lead of inlinePythonOperationLeads(
            file,
            contents,
            needle,
            scope.source_terms,
            new Set(findings.map(({ start }) => start.line)),
          ))
            textMatches.push(lead);
        }
        return {
          ruleExecution,
          evidence,
          next: [],
          complete: !reason,
          ...(textMatches.length > 0 && { textMatches }),
          ...(reason && { reason }),
        };
      });
    } catch (error) {
      signal.throwIfAborted();
      const overflow = error instanceof OpenGrepOutputLimitError;
      if (!overflow && !ruleExecution) throw error;
      if (!overflow || inputs.length === 1) {
        const message = errorMessage(error);
        return inputs.map(() => ({
          ...empty(message),
          ...(ruleExecution && { ruleExecution }),
        }));
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
    // A dense file can exhaust the shared process output budget. Retain the
    // other files' results by splitting only the batch that overflowed.
    const midpoint = Math.floor(inputs.length / 2);
    return [
      ...(await scanCalls(scope, inputs.slice(0, midpoint), signal)),
      ...(await scanCalls(scope, inputs.slice(midpoint), signal)),
    ];
  }

  return {
    close: readRoot.close,
    findProjectReferences: (project: string, signal?: AbortSignal) =>
      findProjectReferences(checkout, project, signal),
    async fingerprint(scope: TraceScope, signal: AbortSignal) {
      if (scope.kind === "source_batch") {
        if (!scope.rules?.length) return undefined;
        const inputs = await Promise.all(scope.files.map(sourceSnapshot));
        return snapshotFingerprint(scope, signal, "opengrep", inputs);
      }
      if (scope.kind !== "file") return undefined;
      const { path } = await target(scope);
      const analyzer = fileAnalyzer(scope, path);
      if (!analyzer) return undefined;
      return snapshotFingerprint(scope, signal, analyzer, [snapshot(path)]);
    },
    async run(
      scope: TraceScope,
      signal: AbortSignal,
      discovery?: Discovery,
    ): Promise<ScopeResult> {
      try {
        signal.throwIfAborted();
        if (
          scope.source_symbol &&
          (!identifier.test(scope.source_symbol) || !scope.symbol)
        ) {
          return empty(
            "Same-file flow requires a source identifier and a sink symbol.",
          );
        }
        if (scope.kind === "source_batch") {
          const snapshots = await Promise.allSettled(
            scope.files.map(async (file) => ({
              file,
              contents: await sourceSnapshot(file),
            })),
          );
          signal.throwIfAborted();
          const inputs = [];
          const unreadable = [];
          for (const item of snapshots) {
            if (item.status === "fulfilled") inputs.push(item.value);
            else unreadable.push(errorMessage(item.reason));
          }
          if (!inputs.length)
            return empty(
              unreadable.join(" ") || "No source files could be read.",
            );
          const scanned = await scanCalls(scope, inputs, signal);
          const results = await Promise.all(
            inputs.map(async ({ file, contents }, index) => {
              const current = await sourceSnapshot(file).catch(() => undefined);
              return current?.equals(contents)
                ? scanned[index]
                : empty("Source changed during analysis.");
            }),
          );
          signal.throwIfAborted();
          const complete =
            inputs.length === snapshots.length &&
            results.every((result) => result.complete);
          const reasons = new Set(
            results.flatMap((result) => (result.reason ? [result.reason] : [])),
          );
          for (const reason of unreadable) reasons.add(reason);
          const textMatches = results.flatMap(
            (result) => result.textMatches ?? [],
          );
          const ruleExecution = scanned.find(
            (result) => result.ruleExecution,
          )?.ruleExecution;
          return {
            ...(complete && {
              fingerprint: await snapshotFingerprint(
                scope,
                signal,
                "opengrep",
                inputs.map(({ contents }) => contents),
              ),
            }),
            ...(ruleExecution && { ruleExecution }),
            evidence: results.flatMap((result) => result.evidence),
            ...(textMatches.length > 0 && { textMatches }),
            next: [],
            complete,
            ...(!complete && { reason: [...reasons].join(" ") }),
          };
        }
        const location = await target(scope);
        const { path, verify, directory } = location;
        const file = toRelative(path);
        if (scope.kind === "catalog") {
          if (!catalogNames.includes(basename(path)))
            return empty("Expected a catalog descriptor.");
          const contents = snapshot(path, maxCatalogBytes);
          signal.throwIfAborted();
          return complete(catalogEvidence(contents.toString(), file));
        }
        const needle = scope.kind === "manifests" ? scope.package : leaf(scope);
        if (scope.kind !== "file") {
          if (!directory) return empty("Search scope must be a directory.");
          const gaps = new Set<string>();
          function noteGap(error: unknown) {
            signal.throwIfAborted();
            gaps.add(errorMessage(error));
            return undefined;
          }
          const git = await checkoutGit().catch(noteGap);
          const gitUnavailable = gaps.size > 0;
          // rg traverses an explicit directory even when its parent ignores it.
          // Only the checkout root can be searched if the Git check fails.
          if (path !== root && gitUnavailable)
            return empty([...gaps].join(" "));
          // A symbol search only scans supported source. Dependency discovery
          // reads known manifests and can point to imports in source files.
          const searchSources = scope.kind === "search";
          const symbolSearch = searchSources && !!scope.symbol;
          const pypi =
            !symbolSearch &&
            /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/u.test(needle);
          const supported =
            !symbolSearch ||
            scope.rules !== undefined ||
            identifier.test(needle);
          const terms =
            searchSources && supported ? scope.source_terms : undefined;
          const searchArgs = terms
            ? [
                "--no-fixed-strings",
                "--multiline",
                "-e",
                sourceSearchPattern(needle, terms),
              ]
            : ["-e", needle];
          const globs = [
            ...(symbolSearch ? [] : [MANIFEST_GLOB]),
            ...(searchSources ? [sourceGlob] : []),
          ];
          // Share a ripgrep walk across visible checkouts. Hold child paths
          // until the matching checkout has verified its own Git metadata.
          const pending = new Map<string, string[]>();
          async function discover(
            context: SearchRoot,
            args: string[],
            include?: (name: string) => boolean,
          ) {
            const { path, walk, verify, repository, git, ignoreCase } = context;
            verify();
            let candidates: Iterable<string> = pending.get(repository) ?? [];
            pending.delete(repository);
            if (walk) {
              const listing = await grep(
                [
                  "--null",
                  "--hidden",
                  ...(git ? ["--no-ignore-dot"] : []),
                  ...(ignoreCase ? ["--ignore-file-case-insensitive"] : []),
                  "--glob",
                  "!.git",
                  ...args,
                  "--",
                  path,
                ],
                signal,
                "discovery",
              );
              verify();
              candidates = listedPaths(listing, noteGap, include);
            }
            const groups = Map.groupBy(candidates, (file) =>
              childCheckout(context, file),
            );
            for (const [child, paths] of groups)
              if (child) pending.set(child, paths);
            const local = new Set(groups.get(undefined));
            if (!git || !local.size) return local;
            const excluded = await git.ignored([...local]).catch(noteGap);
            verify();
            return excluded ? local.difference(excluded) : new Set<string>();
          }

          const result = complete([]);
          // Publish verified hits to the live scope before a possible deadline.
          const hits = discovery?.hits ?? result;
          const omissionFor = supported
            ? discoveryScope?.createFilter(symbolSearch)
            : undefined;
          function publishMatch(file: string) {
            const source = toRelative(file);
            const omission = omissionFor?.(source);
            signal.throwIfAborted();
            if (omission) {
              (hits.omissions ??= []).push(omission);
              return false;
            }
            if (!terms)
              (hits.textMatches ??= []).push({ source, text: needle });
            return true;
          }

          const roots: {
            context: SearchRoot;
            structural: string[];
            trackedSplit: Set<string>;
            direct: Set<string>;
          }[] = [];
          for await (const context of discoveryRoots(
            location,
            git,
            signal,
            noteGap,
          )) {
            const structural: string[] = [];
            const trackedSplit = new Set<string>();
            function record(file: string) {
              if (
                publishMatch(file) &&
                supported &&
                (symbolSearch || isDependencyManifest(file))
              )
                structural.push(file);
            }
            const { git, repository, path } = context;
            const [direct, tracked] = await Promise.all([
              discover(context, [
                "--files-with-matches",
                ...globs.map((glob) => `--type-add=included:${glob}`),
                "--type",
                "included",
                ...(terms ? ["--sort", "path"] : []),
                ...searchArgs,
              ]),
              git
                ?.list("--ignored", [checkoutPath(repository, path) || "."])
                .catch(noteGap),
            ]);
            context.verify();
            roots.push({ context, structural, trackedSplit, direct });
            for (const file of direct) record(file);
            if (!tracked) continue;
            const candidates = new Set<string>();
            const namedPython = new Set<string>();
            collectPaths(
              tracked,
              (absolute) => {
                if (
                  !isWithin(path, absolute) ||
                  childCheckout(context, absolute)
                )
                  return;
                const file = basename(absolute);
                if (pypi && pythonManifests.has(file)) return namedPython;
                if (searchSources && isTraceSourceFile(absolute))
                  return candidates;
                if (symbolSearch) return;
                if (manifestNames.has(file)) return candidates;
                if (manifestWildcard.test(file))
                  return extname(file).toLowerCase() === ".txt"
                    ? namedPython
                    : candidates;
                if (inRequirementsDirectory(toRelative(absolute)))
                  return trackedSplit;
              },
              noteGap,
              repository,
            );
            // Ignore rules can change between check-ignore and ls-files.
            // Subtract direct hits only after validating the index names.
            const namedGap = await searchPythonFiles(
              namedPython.difference(direct),
              context,
              needle,
              pypi,
              signal,
              record,
            );
            if (namedGap) gaps.add(namedGap);
            const searchGap = await searchTrackedFiles(
              [...candidates.difference(direct)],
              context,
              searchArgs,
              record,
              signal,
            ).catch(noteGap);
            if (searchGap) gaps.add(searchGap);
            context.verify();
          }
          pending.clear();
          verify();
          if (!supported)
            gaps.add("OpenGrep call matching requires a supported identifier.");
          function coverage() {
            return {
              complete: !gaps.size,
              reason: [...gaps].join(" ") || undefined,
            };
          }
          const files = roots.flatMap(({ structural }) => structural);
          if (terms) {
            result.next = sourceBatches(scope, files.map(toRelative));
            return { ...result, ...coverage() };
          }
          for (const file of files) {
            result.next.push({
              ...scope,
              kind: "file",
              ...(scope.kind === "manifests"
                ? { symbol: undefined, source_symbol: undefined }
                : {}),
              path: toRelative(file),
            });
          }
          for (const { context, structural } of roots) {
            if (!structural.length || gitUnavailable) continue;
            context.verify();
            const catalogs = await adjacentCatalogs(
              structural,
              context,
              signal,
            ).catch((error: Error) => {
              signal.throwIfAborted();
              gaps.add("Catalog discovery did not finish. " + error.message);
              return [];
            });
            context.verify();
            for (const catalog of catalogs) {
              result.next.push({
                kind: "catalog",
                package: scope.package,
                path: catalog,
              });
            }
          }
          if (
            symbolSearch ||
            !roots.some(
              ({ context, trackedSplit }) => context.walk || trackedSplit.size,
            )
          )
            return { ...result, ...coverage() };

          async function finish() {
            verify();
            // A positive glob would override ignores. List filenames only,
            // then check the checkout-relative directory before opening files.
            for (const { context, trackedSplit, direct } of roots) {
              const paths = await discover(
                context,
                [
                  "--files",
                  "--type-add=textfile:*.txt",
                  ...(pypi
                    ? [`--type-add=textfile:{${PYTHON_MANIFESTS}}`]
                    : []),
                  "--type=textfile",
                ],
                (name) =>
                  inRequirementsDirectory(toRelative(name)) ||
                  (pypi &&
                    (pythonManifests.has(basename(name)) ||
                      manifestWildcard.test(basename(name)))),
              );
              const splitGap = await searchPythonFiles(
                paths.difference(direct).union(trackedSplit),
                context,
                needle,
                pypi,
                signal,
                publishMatch,
                trackedSplit,
              );
              if (splitGap) gaps.add(splitGap);
            }
            return coverage();
          }
          if (discovery) discovery.finish = finish;
          else await finish();
          return { ...result, ...coverage() };
        }
        const analyzer = fileAnalyzer(scope, path);
        if (!analyzer)
          return empty(
            "Call and flow matching requires a supported source file and sink symbol.",
          );
        const contents = snapshot(path);
        let usedWorkspace = false;
        const result =
          analyzer === "manifest"
            ? complete(
                dependencyEvidence(
                  contents.toString("utf8"),
                  file,
                  scope.package,
                  () => {
                    usedWorkspace = true;
                    return pnpmWorkspace(path);
                  },
                ),
              )
            : (await scanCalls(scope, [{ file, contents }], signal))[0];
        if (!result.complete) return result;
        // A package.json fingerprint alone cannot cover edits to the catalog.
        const fingerprint = usedWorkspace
          ? undefined
          : await snapshotFingerprint(scope, signal, analyzer, [contents]);
        readRoot.verify();
        return { ...result, fingerprint };
      } catch (error) {
        signal.throwIfAborted();
        const message = errorMessage(error);
        // A native diagnostic can include an entire rejected source line.
        return empty(
          message.length > 1500 ? message.slice(0, 1500) + "…" : message,
        );
      }
    },
  };
}
