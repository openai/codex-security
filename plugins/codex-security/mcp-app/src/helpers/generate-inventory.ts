import {
  environmentValue,
  isMissingPathError,
  normalizePath,
  loadScopes,
  replaceFile,
  writeFile,
  resolvedPathText as canonical,
} from "./helper-files";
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
import { isWithin } from "../trusted-executable";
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
  decodeGitPath,
  encodeGitPath,
  ignoredTrackedPaths,
  inventoryEntry,
  runRipgrep,
  windowsLinkPath,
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

function scopePath(
  repo: string,
  scope: string,
  home: string | undefined,
  fromFile = false,
): string {
  const requested = normalizePath(fromFile ? scope : expandHome(scope, home));
  rejectStreams(requested);
  const requestedRoot = parse(requested).root;
  const path = windows
    ? append(
        resolve(repo, requestedRoot),
        requested.slice(requestedRoot.length),
      )
    : isAbsolute(requested)
      ? requested
      : append(repo, requested);
  if (fromFile) {
    inside(repo, path);
    // Do not normalize away a link before checking link/.. scopes.
    let ancestor = repo;
    const lexical = windows
      ? windowsLinkPath(path).slice(windowsLinkPath(repo).length)
      : path.slice(repo.length + (repo.endsWith(sep) ? 0 : 1));
    for (const part of lexical.split(windows ? /[\\/]/u : /\//u)) {
      if (!part || part === ".") continue;
      if (part === "..") {
        if (ancestor === repo)
          throw new Error(`Scope must be inside repo: ${path}`);
        ancestor = dirname(ancestor);
        continue;
      }
      ancestor = append(ancestor, part);
      const info = lstat(ancestor);
      if (info.isSymbolicLink())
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
  return scope === "." ||
    scope.startsWith("./") ||
    (windows && scope.startsWith(".\\"))
    ? "./"
    : "";
}

async function listFiles(
  repo: string,
  scope: string,
  mode: "scoped" | "inventory",
) {
  const flags =
    mode === "scoped" ? ["--no-require-git"] : ["--path-separator", "/"];
  const globs = ["--glob", "!**/{.git,.svn}", "--glob", "!**/{.git,.svn}/**"];
  // CreateProcessW cannot use a long working directory. Operator config can
  // contain cwd-relative globs, so keep the checkout as cwd when configured.
  const ordinary = windows ? windowsLinkPath(repo) : repo;
  const cwd = ordinary === repo || sameFile(ordinary, repo) ? ordinary : repo;
  const absolute =
    windows &&
    (cwd.length >= 260 || cwd.startsWith("\\\\?\\")) &&
    !environmentValue("RIPGREP_CONFIG_PATH");
  const operand = absolute ? resolve(repo, scope) : scope;
  const result = await runRipgrep(
    ["--files", "--hidden", "--null", ...flags, ...globs, "--", operand],
    repo,
    absolute ? parse(ordinary).root : cwd,
  );
  function* files() {
    const prefix = inventoryPrefix(scope);
    for (const name of decodeGitPath(result.stdout).split("\0")) {
      if (!name) continue;
      if (!absolute) yield name;
      else {
        if (!isAbsolute(name))
          throw new Error("Expected an absolute ripgrep path");
        yield prefix + inside(repo, name);
      }
    }
  }
  return { ...result, files };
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
  if (indexed !== undefined) return indexed;
  let result;
  try {
    result = await listFiles(repo, inside(repo, scope), "scoped");
  } catch (error) {
    if (windows && environmentValue("RIPGREP_CONFIG_PATH")) throw error;
    const ignoreNames = [".gitignore", ".ignore", ".rgignore"];
    const isIgnoreFile = (path: string) => {
      try {
        return stat(path).isFile();
      } catch (error) {
        if (isMissingPathError(error)) return false;
        throw error;
      }
    };
    let ignored =
      [...ancestors(repo)].some((path) => exists(append(path, ".git"))) ||
      [...ancestors(scope)].some((path) => {
        if (!isWithin(repo, path)) return false;
        return ignoreNames.some((name) => isIgnoreFile(append(path, name)));
      });
    const files: string[] = [];
    if (!ignored)
      for (const path of walk(scope, false)) {
        if (
          ignoreNames.some((name) => path.endsWith(sep + name)) &&
          isIgnoreFile(path)
        ) {
          ignored = true;
          break;
        }
        files.push(path);
      }
    if (ignored)
      throw new Error(
        "Could not safely enumerate ignored scoped files without Git or ripgrep.",
      );
    return files;
  }
  if (result.status !== 0 && result.status !== 1)
    throw new Error(
      `Could not enumerate scoped repository files${result.signal ? ` (${result.signal})` : ""}: ${result.stderr.trim()}`,
    );
  return Array.from(result.files(), (path) => append(repo, path));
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
  const rankRows = new Map<
    string,
    { path: string; area?: string; preview?: string }
  >();
  const inventoryRows = new Map<string, Buffer>();
  const diff =
    command === "make-diff-rank-input" ||
    (inventory && options.base !== undefined);
  const scope = options.scope ?? ".";
  const resolveInventoryScope = () => {
    if (!scope || scope.includes("\0"))
      throw new Error("--scope: expected a non-empty file or directory");
    try {
      return scopePath(repo, scope, home);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (message.startsWith("Scope must be inside repo"))
        throw new Error(`--scope: path must remain inside --repo: ${scope}`);
      if (error instanceof Error && "code" in error)
        throw new Error(`--scope: path does not exist: ${scope}`);
      throw error;
    }
  };
  if (inventory && !diff) {
    const excluded = exclusionMatcher(repo, exclusions);
    const absolute = resolveInventoryScope();
    const resolvedScope = inside(repo, absolute);
    const expanded = expandHome(scope, home);
    const requested = isAbsolute(expanded) ? resolvedScope : scope;
    const roots = [absolute];
    if (excluded) {
      const spelling = relativeSelection(
        repo,
        isAbsolute(expanded) ? selectedSpelling(repoPath, fsPath) : undefined,
        windows
          ? resolve(repo, expanded)
          : isAbsolute(expanded)
            ? expanded
            : repo + sep + expanded,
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
    const result = await listFiles(repo, requested, "inventory").catch(
      (error: unknown) => {
        throw new Error(
          `could not run ripgrep: ${error instanceof Error ? error.message : String(error)}`,
        );
      },
    );
    if (result.status !== 0 && result.status !== 1)
      throw new Error(
        `ripgrep ${result.signal ? `terminated by ${result.signal}` : `exited with status ${result.status}`}${result.stderr.trim() ? `: ${result.stderr.trim()}` : ""}`,
      );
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
      if (/[\r\n]/u.test(path))
        throw new Error(
          "Repository contains a path that cannot fit in the file inventory",
        );
      inventoryRows.set(path, encodeGitPath(path + "\n"));
    }
    const requestedRoot = resolve(repo, requested);
    for (const path of result.files()) record(path, requestedRoot);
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
      ![".", "./"].includes(
        isAbsolute(expandHome(scope, home))
          ? inside(repo, scopePath(repo, scope, home))
          : scope,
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
            `could not resolve the selected Git changes: ${error instanceof Error ? error.message : String(error)}`,
          );
        throw error;
      },
    );
    // Git names are frozen slash-separated keys, even on Windows.
    const included = findingPathMatcher({
      includePaths: ["."],
      excludePaths: exclusions,
    });
    const selectedChanges = included
      ? changes.filter(([path]) => included(path))
      : changes;
    const committed = (status: string) =>
      mode === "revisions" || status === "D";
    const previewBytes = inventory
      ? 0
      : (options.previewBytes ?? PREVIEW_BYTES);
    const blobs = await blobPreviews(
      repo,
      selectedChanges
        .filter(([, status]) => committed(status))
        .map(([path, status]) => ({
          name: `${status === "D" ? base : head}:${path}`,
          previewBytes: status === "D" ? 0 : previewBytes,
        })),
    );
    let nextBlob = 0;
    for (const [path, status] of selectedChanges) {
      let preview = "";
      if (committed(status)) {
        const sample = blobs[nextBlob++];
        // A partial clone can omit a deleted file, which has no preview anyway.
        if (!sample && status !== "D")
          throw new Error(
            `Unable to read committed diff blob: ${head}:${path}`,
          );
        if (sample?.binary) continue;
        preview = sample?.preview ?? "";
      } else {
        const absolute = append(repo, path);
        if (!regular(absolute)) continue;
        let contained = true;
        try {
          inside(repo, canonical(absolute));
        } catch {
          if (inventory) continue;
          contained = false;
        }
        if (contained) {
          const [sample, binary] = sampleFile(absolute, {
            preview: previewBytes > 0,
          });
          if (binary) continue;
          preview = renderTextPreview(sample, previewBytes);
        }
      }
      if (inventory) {
        const encoded = encodeGitPath(path + "\n");
        if (/[\r\n]/u.test(path))
          throw new Error(
            "Git changes contain a path that cannot fit in the file inventory",
          );
        inventoryRows.set(path, encoded);
      } else
        rankRows.set(path, { path, area: options.area ?? "diff", preview });
    }
  } else {
    const scopes = loadScopes(expandHome(options.scopesFile!, home));
    const resolved = scopes.map((value) => scopePath(repo, value, home, true));
    const excluded = exclusionMatcher(repo, exclusions);
    for (const selected of resolved) {
      for (const path of await scopeCandidates(repo, selected, excluded)) {
        let name: string;
        try {
          if (!regular(path)) continue;
          name = inside(repo, canonical(path));
        } catch {
          continue;
        }
        if (isSourceMetadata(name)) continue;
        if (excluded?.(name)) continue;
        rankRows.set(name, { path: name });
      }
    }
  }
  if (inventory) {
    const unique = [...inventoryRows.values()].sort(Buffer.compare);
    replaceFile(output, unique);
    return { count: unique.length, output };
  }
  const rows = [...rankRows.values()]
    .sort((left, right) => compareCodePoints(left.path, right.path))
    .map((row) => Buffer.from(asciiJson(row) + EOL));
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
