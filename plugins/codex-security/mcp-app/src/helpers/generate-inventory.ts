import {
  environmentValue,
  normalizePath,
  loadScopes,
  replaceFile,
  writeFile,
  resolvedPathText as canonical,
} from "./helper-files";
import { errorMessage } from "../errors";
import { EOL } from "node:os";
import { hash } from "node:crypto";
import { readScanFile } from "../scan-read-root";
import { asRecord, isRecord } from "../record";
import {
  basename,
  dirname,
  isAbsolute,
  resolve,
  parse,
  relative,
  sep,
} from "node:path";
import { expandHome } from "./resolve-security-md";
import { isWithin, ordinaryWindowsPath } from "../windows-path.ts";
import { findingPathMatcher } from "../finding-scope";
import {
  foldExclusion,
  relativeSelection,
  sameExclusionAlias,
  selectedSpelling,
} from "../exclusion-alias";
import { asciiJson, compareCodePoints } from "./json";
import {
  argumentsFor,
  print,
  reportCommandError,
  ArgumentError,
} from "./command";
import {
  ancestors,
  append,
  directory,
  exists,
  fsPath,
  gitPathResolver,
  inside,
  isSourceMetadata,
  lstat,
  regular,
  rejectStreams,
  sameExistingFile,
  sameFile,
  stat,
  walk,
  windows,
} from "./inventory-paths";
import {
  blobPreviews,
  changedPaths,
  directoryPaths,
  decodePaths,
  encodeGitPath,
  ignoredTrackedPaths,
  inventoryEntry,
  runRipgrep,
} from "./inventory-git";
import { PREVIEW_BYTES, renderTextPreview, sampleFile } from "./source-preview";
import {
  writeHostedOutput,
  writeHostedScopeInventory,
} from "./hosted-scope-inventory";

export type InventoryCommand =
  | "generate-in-scope-files"
  | "make-repo-scope-input"
  | "make-hosted-repo-scope-input"
  | "make-diff-rank-input";
export interface InventoryOptions {
  repo: string;
  out: string;
  scope?: string;
  scopesFile?: string;
  stateDir?: string;
  area?: string;
  previewBytes?: number;
  base?: string;
  head?: string;
  mode?: string;
  excludePaths?: readonly string[];
}

function exclusionMatcher(repo: string, exclusions: readonly string[]) {
  if (!exclusions.length) return;
  const matches = new Map(exclusions.map((scope) => [scope, true]));
  // Hosted inventories must use the same literal paths as their sealed scope.
  const variants =
    environmentValue("CODEX_SECURITY_LITERAL_EXCLUSIONS") === "1"
      ? undefined
      : Map.groupBy(exclusions, foldExclusion);
  return (path: string, literalOnly = false) => {
    for (const name of ancestors(path.replace(/^\.\/|\/$/gu, ""))) {
      if (variants && !literalOnly && !matches.has(name)) {
        const scopes = variants.get(foldExclusion(name));
        if (!scopes) continue;
        matches.set(
          name,
          scopes.some((scope) => sameExclusionAlias(repo, name, scope, fsPath)),
        );
      }
      if (matches.get(name)) return true;
    }
    return false;
  };
}

async function scanExclusions(): Promise<string[]> {
  const value = environmentValue("CODEX_SECURITY_EXCLUDE_PATHS");
  if (value === undefined) return [];
  let parsed: unknown = JSON.parse(value);
  if (isRecord(parsed)) {
    const { file, bytes, sha256 } = parsed;
    const invalid = new Error("Invalid host-supplied scan exclusion file.");
    if (
      typeof file !== "string" ||
      !isAbsolute(file) ||
      !/^scope-[a-f0-9-]{36}\.json$/u.test(basename(file)) ||
      !Number.isSafeInteger(bytes) ||
      typeof sha256 !== "string"
    )
      throw invalid;
    parsed = await readScanFile(dirname(file), basename(file), async (held) => {
      const info = held.stat();
      if (Number(info.size) !== bytes || info.nlink > 1n) throw invalid;
      const contents = await held.readBytes();
      if (hash("sha256", contents) !== sha256) throw invalid;
      return asRecord(JSON.parse(contents.toString()))?.excludePaths;
    });
  }
  if (
    !Array.isArray(parsed) ||
    !parsed.every(
      (path): path is string => typeof path === "string" && path.length > 0,
    )
  )
    throw new Error("Invalid host-supplied scan exclusions.");
  return parsed;
}

function scopePath(repo: string, scope: string, fromFile = false): string {
  const requested = normalizePath(scope);
  rejectStreams(requested);
  const root = ordinaryWindowsPath(repo);
  const requestedRoot = parse(requested).root;
  // Resolve the drive against the checkout, preserving link/.. for inspection.
  const path = !requestedRoot
    ? append(repo, requested)
    : windows
      ? append(
          resolve(root, requestedRoot),
          requested.slice(requestedRoot.length),
        )
      : requested;
  if (fromFile) {
    // Verify the prefix before removing it. A sibling link followed by ".."
    // can resolve inside the checkout while hiding the link from this walk.
    const lexical = ordinaryWindowsPath(path);
    const start = root.endsWith(sep) ? root.length : root.length + 1;
    if (relative(root, lexical.slice(0, start)))
      throw new Error(`Scope must be inside repo: ${path}`);
    let ancestor = repo;
    for (const part of lexical.slice(start).split(sep)) {
      if (!part || part === ".") continue;
      if (part === "..") {
        if (ancestor === repo)
          throw new Error(`Scope must be inside repo: ${path}`);
        ancestor = dirname(ancestor);
        continue;
      }
      ancestor = append(ancestor, part);
      if (lstat(ancestor).isSymbolicLink())
        throw new Error(
          `Requested scope must not contain symbolic links: ${ancestor}`,
        );
    }
  }
  const resolved = canonical(path);
  inside(repo, resolved);
  if (!directory(resolved) && !regular(resolved))
    throw new Error(`Scope path not found: ${resolved}`);
  return resolved;
}

function inventoryPrefix(scope: string) {
  return scope === "." || scope.startsWith("./") || scope.startsWith("." + sep)
    ? "./"
    : "";
}

// Without Git or ripgrep, walk only when there are no ignore rules to apply.
function walkUnignored(repo: string, scope: string) {
  const unsafe = new Error(
    "Could not safely enumerate ignored scoped files without Git or ripgrep.",
  );
  const names = [".gitignore", ".ignore", ".rgignore"];
  function check(path: string) {
    // A linked ignore file still controls ripgrep's selection.
    if (regular(path, stat)) throw unsafe;
  }
  for (const dir of ancestors(repo))
    if (exists(append(dir, ".git"))) throw unsafe;
  for (const dir of ancestors(scope)) {
    if (!isWithin(repo, dir)) break;
    for (const name of names) check(append(dir, name));
  }
  const files = [];
  for (const path of walk(scope, false)) {
    if (names.includes(basename(path))) check(path);
    files.push(path);
  }
  return files;
}

async function listFiles(
  repo: string,
  scope: string,
  mode: "scoped" | "inventory",
) {
  const scoped = mode === "scoped";
  const flags = ["--files", "--hidden", "--null"];
  if (scoped) flags.push("--no-require-git");
  flags.push("--path-separator", scoped ? sep : "/");
  const globs = ["--glob", "!**/{.git,.svn}", "--glob", "!**/{.git,.svn}/**"];
  // CreateProcessW cannot use a long working directory. Operator config can
  // contain cwd-relative globs, so keep the checkout as cwd when configured.
  const configured = environmentValue("RIPGREP_CONFIG_PATH");
  const ordinary = ordinaryWindowsPath(repo);
  const cwd = ordinary === repo || sameFile(ordinary, repo) ? ordinary : repo;
  const absolute =
    windows && !configured && (cwd.length >= 260 || cwd.startsWith("\\\\?\\"));
  const selected = scoped ? inside(repo, scope) : scope;
  const operand = absolute ? resolve(repo, selected) : selected;
  let result;
  try {
    result = await runRipgrep(
      [...flags, ...globs, "--", operand],
      repo,
      absolute ? parse(ordinary).root : cwd,
    );
  } catch (error) {
    if (!scoped)
      throw new Error(`could not run ripgrep: ${errorMessage(error)}`);
    if (configured) throw error;
    return walkUnignored(repo, scope);
  }
  const { status, signal, stdout, stderr } = result;
  if (status !== 0 && status !== 1) {
    if (scoped)
      throw new Error(
        `Could not enumerate scoped repository files${signal ? ` (${signal})` : ""}: ${stderr.trim()}`,
      );
    throw new Error(
      `ripgrep ${signal ? `terminated by ${signal}` : `exited with status ${status}`}${stderr.trim() ? `: ${stderr.trim()}` : ""}`,
    );
  }
  const files = decodePaths(stdout);
  if (!absolute)
    return scoped ? files.map((name) => append(repo, name)) : files;
  const prefix = inventoryPrefix(scope);
  return files.map((name) => {
    if (!isAbsolute(name)) throw new Error("Expected an absolute ripgrep path");
    const path = inside(repo, name);
    return scoped ? name : prefix + path;
  });
}

async function scopeCandidates(
  repo: string,
  scope: string,
  excluded: ReturnType<typeof exclusionMatcher>,
): Promise<string[]> {
  if (regular(scope)) return [scope];
  const indexed = await directoryPaths(
    scope,
    excluded &&
      ((path, literalOnly) => excluded(inside(repo, path), literalOnly)),
  );
  return indexed ?? listFiles(repo, scope, "scoped");
}

/** Stop at the first match. A filename filter can skip unrelated metadata reads. */
export async function visitScopedPaths(
  repo: string,
  scopes: readonly string[],
  exclusions: readonly string[],
  visit: (name: string) => boolean | void,
  candidate?: (path: string) => boolean,
) {
  const resolved = scopes.map((value) => scopePath(repo, value, true));
  const excluded = exclusionMatcher(repo, exclusions);
  for (const selected of resolved) {
    for (const path of await scopeCandidates(repo, selected, excluded)) {
      if (candidate && !candidate(path)) continue;
      let name: string;
      try {
        if (!regular(path)) continue;
        name = inside(repo, canonical(path));
      } catch {
        continue;
      }
      if (isSourceMetadata(name)) continue;
      if (excluded?.(name)) continue;
      if (visit(name)) return true;
    }
  }
  return false;
}

function inventoryOutput(value: string): string {
  if (!value || value.includes("\0"))
    throw new Error("--out: expected an inventory file path");
  if (exists(value) && lstat(value).isSymbolicLink())
    throw new Error("--out: refusing to replace a symbolic link");
  const output = canonical(value, false);
  if (exists(output) && !regular(output))
    throw new Error(`--out: expected a regular file path: ${output}`);
  return output;
}

function reportScopedInventoryCount(
  repo: string,
  scopesFile: string,
  output: string,
  count: number,
): void {
  if (basename(output) !== "scoped-source-input.jsonl") return;
  try {
    const scanDir = environmentValue("CODEX_SECURITY_SCAN_DIR");
    const scanId = environmentValue("CODEX_SECURITY_SCAN_ID");
    const repository = environmentValue("CODEX_SECURITY_REPOSITORY");
    const targetPaths = environmentValue("CODEX_SECURITY_TARGET_PATHS_FILE");
    if (
      !scanId ||
      !scanDir ||
      !repository ||
      !targetPaths ||
      !sameFile(repo, repository) ||
      !sameFile(scopesFile, targetPaths) ||
      !sameFile(dirname(output), scanDir)
    )
      return;

    replaceFile(append(scanDir, "scoped-source-input.receipt.json"), [
      Buffer.from(JSON.stringify({ scanId, repository: repo, count }) + "\n"),
    ]);
  } catch {
    // The inventory is ready even if the mount cannot publish its progress count.
  }
}

export async function generateInventory(
  command: InventoryCommand,
  options: InventoryOptions,
  home = environmentValue("HOME"),
): Promise<{ count: number; output: string }> {
  const repoPath = expandHome(options.repo, home);
  const repo = canonical(repoPath);
  if (!directory(repo)) throw new Error(`Repo path not found: ${repo}`);
  const outputPath = expandHome(options.out, home),
    inventory = command === "generate-in-scope-files";
  const output = inventory ? inventoryOutput(outputPath) : outputPath;
  const exclusions = options.excludePaths ?? (await scanExclusions());
  const diff =
    command === "make-diff-rank-input" ||
    (inventory && options.base !== undefined);
  const paths = new Map<string, string>();
  function addPath(path: string, preview = "") {
    if (inventory && /[\r\n]/u.test(path)) {
      const source = diff ? "Git changes contain" : "Repository contains";
      throw new Error(`${source} a path that cannot fit in the file inventory`);
    }
    paths.set(path, preview);
  }
  const scope = options.scope ?? ".";
  if (inventory && !diff && (!scope || scope.includes("\0")))
    throw new Error("--scope: expected a non-empty file or directory");
  const expanded = inventory ? expandHome(scope, home) : scope;
  if (inventory && !diff) {
    let absolute: string;
    try {
      absolute = scopePath(repo, expanded);
    } catch (error) {
      const message = errorMessage(error);
      if (message.startsWith("Scope must be inside repo"))
        throw new Error(`--scope: path must remain inside --repo: ${scope}`);
      if (error instanceof Error && "code" in error)
        throw new Error(`--scope: path does not exist: ${scope}`);
      throw error;
    }
    const excluded = exclusionMatcher(repo, exclusions);
    const resolvedScope = inside(repo, absolute);
    const rooted = isAbsolute(expanded);
    const requested = rooted ? resolvedScope : scope;
    const roots = [absolute];
    if (excluded) {
      const spelling = relativeSelection(
        repo,
        rooted ? selectedSpelling(repoPath, fsPath) : undefined,
        windows
          ? resolve(repo, expanded)
          : rooted
            ? expanded
            : append(repo, expanded),
        fsPath,
      );
      const alias = spelling && resolve(repo, spelling);
      if (
        alias &&
        alias !== absolute &&
        isWithin(repo, alias) &&
        sameExistingFile(alias, absolute)
      )
        roots.push(alias);
    }
    if (isSourceMetadata(resolvedScope)) {
      replaceFile(output, []);
      return { count: 0, output };
    }
    // Ripgrep preserves the requested spelling. Git reports resolved paths.
    const direct = roots.length === 1 && requested === resolvedScope;
    function spellings(path: string, root: string) {
      if (direct) return [path];
      const suffix = relative(root, resolve(repo, path));
      return roots.map((dir) => inside(repo, resolve(dir, suffix)));
    }
    function record(path: string, root: string) {
      if (isSourceMetadata(path)) return;
      if (excluded && spellings(path, root).some((name) => excluded(name)))
        return;
      addPath(path);
    }
    const requestedRoot = resolve(repo, requested);
    for (const path of await listFiles(repo, requested, "inventory"))
      record(path, requestedRoot);
    const inWorktree = [...ancestors(repo)].some((path) => {
      const marker = append(path, ".git");
      // An empty .git directory can be a sandbox placeholder.
      return (
        exists(marker) &&
        (!directory(marker) ||
          exists(append(marker, "HEAD")) ||
          regular(append(marker, "index")))
      );
    });
    if (inWorktree) {
      const prefix = inventoryPrefix(requested);
      // Local exclusions already compare aliases by identity. For a frozen
      // scope, Git's spelling can be stale after a case-only rename.
      const frozen =
        excluded &&
        environmentValue("CODEX_SECURITY_LITERAL_EXCLUSIONS") === "1"
          ? Map.groupBy(exclusions, foldExclusion)
          : undefined;
      const stored = gitPathResolver(
        repo,
        Buffer.from("true"),
        undefined,
        foldExclusion,
      );
      const indexed = gitPathResolver(repo);
      const overlaps = (name: string) =>
        frozen
          ?.get(foldExclusion(name))
          ?.some((scope) => sameExclusionAlias(repo, name, scope, fsPath));
      function checkoutName(path: string) {
        if (!frozen && !isSourceMetadata(path.toLowerCase())) return path;
        // Stop at the deepest relevant prefix. Its descendants can be
        // readable by name even when their directory cannot be listed.
        for (const name of ancestors(path)) {
          if (name === ".") break;
          if (
            isSourceMetadata(basename(name).toLowerCase()) ||
            overlaps(name) ||
            (frozen &&
              roots.length > 1 &&
              isWithin(absolute, resolve(repo, name)) &&
              overlaps(spellings(name, absolute)[1]!))
          )
            return stored(name).join("/") + path.slice(name.length);
        }
        return path;
      }
      for (const raw of await ignoredTrackedPaths(repo, resolvedScope)) {
        const path = indexed(raw).join("/");
        if (
          excluded &&
          spellings(path, absolute).some((name) => excluded(name, true))
        )
          continue;
        if (inventoryEntry(repo, append(repo, path))?.isFile())
          record(prefix + checkoutName(path), absolute);
      }
    }
  } else if (diff) {
    if (
      inventory &&
      ![".", "./", "." + sep].includes(
        isAbsolute(expanded) ? inside(repo, scopePath(repo, expanded)) : scope,
      )
    )
      throw new Error("--scope: diff scans must use the repository root");
    const mode = options.mode ?? "revisions",
      base = options.base!,
      head = options.head ?? "HEAD";
    const changes = await changedPaths(repo, base, head, mode).catch(
      (error: unknown) => {
        if (inventory)
          throw new Error(
            `could not resolve the selected Git changes: ${errorMessage(error)}`,
          );
        throw error;
      },
    );
    // Git names are frozen slash-separated keys, even on Windows.
    const included = findingPathMatcher({
      includePaths: ["."],
      excludePaths: exclusions,
    });
    const previewBytes = inventory
      ? 0
      : (options.previewBytes ?? PREVIEW_BYTES);
    const requests = [];
    for (const [path, status] of changes) {
      if (included && !included(path)) continue;
      const deleted = status === "D";
      if (mode === "revisions" || deleted) {
        requests.push({
          path,
          name: `${deleted ? base : head}:${path}`,
          previewBytes: deleted ? 0 : previewBytes,
          // A partial clone can omit a deleted file, which has no preview anyway.
          allowMissing: deleted,
        });
        continue;
      }
      const absolute = append(repo, path);
      if (!regular(absolute)) continue;
      try {
        inside(repo, canonical(absolute));
      } catch {
        // Ranking retains the path without reading outside the checkout.
        if (!inventory) addPath(path);
        continue;
      }
      const [sample, binary] = sampleFile(absolute, {
        preview: previewBytes > 0,
      });
      if (!binary) addPath(path, renderTextPreview(sample, previewBytes));
    }
    const blobs = await blobPreviews(repo, requests);
    for (const [index, preview] of blobs.entries())
      if (preview !== null) addPath(requests[index]!.path, preview);
  } else {
    const scopes = loadScopes(expandHome(options.scopesFile!, home));
    await visitScopedPaths(repo, scopes, exclusions, addPath);
  }
  if (inventory) {
    const lines = Array.from(paths.keys(), (path) =>
      encodeGitPath(path + "\n"),
    );
    replaceFile(output, lines.sort(Buffer.compare));
    return { count: lines.length, output };
  }
  const rows = [...paths.keys()].sort(compareCodePoints).map((path) => {
    const row = diff
      ? { path, area: options.area ?? "diff", preview: paths.get(path) }
      : { path };
    return Buffer.from(asciiJson(row) + EOL);
  });
  if (command === "make-hosted-repo-scope-input") {
    if (options.stateDir !== undefined) {
      const hosted = writeHostedScopeInventory(
        expandHome(options.stateDir, home),
        expandHome(options.scopesFile!, home),
        repo,
        output,
        rows,
      );
      if (hosted !== undefined) return { count: rows.length, output: hosted };
    }
    if (windows) replaceFile(output, rows);
    else writeHostedOutput(output, rows);
  } else {
    writeFile(output, rows);
    if (command === "make-repo-scope-input")
      reportScopedInventoryCount(
        repo,
        expandHome(options.scopesFile!, home),
        output,
        rows.length,
      );
  }
  return { count: rows.length, output };
}

export async function inventoryCommand(
  command: InventoryCommand,
  args: string[],
  home = environmentValue("HOME"),
): Promise<number> {
  const inventory = command === "generate-in-scope-files",
    diff = command === "make-diff-rank-input",
    scoped = !inventory && !diff;
  const required = [
    "repo",
    "out",
    inventory ? "scope" : diff ? "base" : "scopes-file",
  ];
  const optional = inventory
    ? ["diff-base", "diff-head", "diff-mode"]
    : diff
      ? ["head", "mode", "area", "preview-bytes"]
      : [];
  if (command === "make-hosted-repo-scope-input") optional.push("state-dir");
  const usage = `usage: launch_codex_security_mcp[.cmd] --helper ${command} ${required.map((name) => `--${name} VALUE`).join(" ")}`;
  try {
    // parseArgs would otherwise treat a negative byte count as a flag.
    const normalized: string[] = [];
    for (let i = 0; i < args.length; i++) {
      let arg = args[i];
      if (arg === "--preview-bytes" && /^-\d+$/u.test(args[i + 1] ?? ""))
        arg += "=" + args[++i];
      normalized.push(arg);
    }
    const values = argumentsFor(normalized, required, optional);
    if (!values) {
      print(
        `${usage}\n\nGenerate deterministic repository file inventories and bounded source previews.\n\n${[...required, ...optional].map((name) => `  --${name} VALUE`).join("\n")}

Directory scopes honor tool ignore rules; explicitly requested files are retained.
Defaults: scope=., head=HEAD, mode=revisions, preview-bytes=1024; area uses the scope or diff.`,
      );
      return 0;
    }
    const mode = values["diff-mode"] ?? values.mode;
    if (mode !== undefined && mode !== "revisions" && mode !== "local-patch")
      throw new ArgumentError("mode must be revisions or local-patch");
    const preview = values["preview-bytes"];
    if (preview !== undefined && !/^[+-]?\d+$/u.test(preview.trim()))
      throw new ArgumentError("--preview-bytes must be an integer");
    const { count, output } = await generateInventory(
      command,
      {
        repo: values.repo!,
        out: values.out!,
        scope: values.scope,
        scopesFile: values["scopes-file"],
        stateDir: values["state-dir"],
        area: values.area,
        previewBytes: preview === undefined ? PREVIEW_BYTES : Number(preview),
        base: values["diff-base"] ?? values.base,
        head: values["diff-head"] ?? values.head,
        mode,
      },
      home,
    );
    print(
      inventory
        ? `Recorded ${count} in-scope files.`
        : `Wrote ${count} ${scoped ? "scoped paths" : "rows"} to ${output}`,
    );
    return 0;
  } catch (error) {
    const code = reportCommandError(error, command, usage);
    return inventory ? 2 : code;
  }
}
