import {
  environmentValue,
  isMissingPathError,
  normalizePath,
  resolvedPathText as canonical,
} from "./helper-files";
import { randomBytes } from "node:crypto";
import { renameSync, unlinkSync } from "node:fs";
import {
  basename,
  dirname,
  isAbsolute,
  resolve,
  parse,
  relative,
  sep,
} from "node:path";
import { parseArgs } from "node:util";
import { mkdir, readFile, writeFile } from "./helper-files";
import { expandHome } from "./resolve-security-md";
import { isWithin } from "../trusted-executable";
import { decodePosixBytes, encodePosixPath } from "./posix-path";
import { compareCodePoints, stringifyJson } from "./json";
import { print, reportCommandError, ArgumentError } from "./rank-worklists";
import { decodeUtf8 } from "./utf8";
import {
  ancestors,
  append,
  directory,
  exists,
  fsPath,
  inside,
  lstat,
  regular,
  rejectStreams,
  sameFile,
  stat,
  sourceMetadata,
  walk,
  windows,
} from "./inventory-paths";
import {
  blobPreviews,
  changedPaths,
  directoryPaths,
  encodeGitPath,
  ignoredTrackedPaths,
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

function isSourceMetadata(path: string): boolean {
  return path.split("/").some((part) => sourceMetadata.has(part));
}

function excluded(path: string, exclusions: readonly string[]): boolean {
  const name = path.replace(/^\.\//u, "").replace(/\/$/u, "");
  return exclusions.some(
    (scope) => scope === "." || name === scope || name.startsWith(`${scope}/`),
  );
}

function scanExclusions(): string[] {
  const value = environmentValue("CODEX_SECURITY_EXCLUDE_PATHS");
  if (value === undefined) return [];
  const parsed: unknown = JSON.parse(value);
  if (
    !Array.isArray(parsed) ||
    !parsed.every((path) => typeof path === "string" && path.length > 0)
  )
    throw new Error("Invalid host-supplied scan exclusions.");
  return parsed;
}

function scopePath(
  repo: string,
  scope: string,
  home: string | undefined,
  explicit: boolean,
  rejectLinks: boolean,
): string {
  const requested = normalizePath(explicit ? scope : expandHome(scope, home));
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
  if (rejectLinks) {
    inside(repo, path);
    // Do not normalize away a link before checking link/.. scopes.
    let ancestor = repo;
    const lexical = path.slice(repo.length + (repo.endsWith(sep) ? 0 : 1));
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

async function scopeCandidates(repo: string, scope: string): Promise<string[]> {
  if (regular(scope)) return [scope];
  const indexed = await directoryPaths(scope);
  if (indexed !== undefined) return indexed;
  let result;
  try {
    result = await runRipgrep(
      [
        "--files",
        "--hidden",
        "--no-require-git",
        "--null",
        "--glob",
        "!**/{.git,.svn}",
        "--glob",
        "!**/{.git,.svn}/**",
        "--",
        relative(repo, scope) || ".",
      ],
      repo,
    );
  } catch {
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
        try {
          inside(repo, path);
        } catch {
          return false;
        }
        return ignoreNames.some((name) => isIgnoreFile(append(path, name)));
      });
    const files: string[] = [];
    if (!ignored)
      for (const path of walk(scope, false, true)) {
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
  return decodePosixBytes(result.stdout)
    .split("\0")
    .filter(Boolean)
    .map((path) => append(repo, path));
}

function loadScopes(path: string): string[] {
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

function replaceInventory(output: string, rows: Buffer[]): void {
  mkdir(dirname(output));
  const temporary = append(
    dirname(output),
    `.${randomBytes(12).toString("hex")}.tmp`,
  );
  try {
    writeFile(temporary, rows, true);
    renameSync(fsPath(temporary), fsPath(output));
  } finally {
    if (exists(temporary)) {
      unlinkSync(fsPath(temporary));
    }
  }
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

    replaceInventory(append(scanDir, "scoped-source-input.receipt.json"), [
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
  const exclusions = options.excludePaths ?? scanExclusions();
  const rankRows = new Map<
    string,
    { path: string; area?: string; preview?: string }
  >();
  const inventoryRows: Buffer[] = [];
  const diff =
    command === "make-diff-rank-input" ||
    (inventory && options.base !== undefined);
  const scope = options.scope ?? ".";
  const resolveInventoryScope = () => {
    if (!scope || scope.includes("\0"))
      throw new Error("--scope: expected a non-empty file or directory");
    try {
      return scopePath(repo, scope, home, false, false);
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
    const absolute = resolveInventoryScope();
    const resolvedScope = inside(repo, absolute);
    const expanded = expandHome(scope, home);
    const requested = isAbsolute(expanded) ? resolvedScope : scope;
    // Only use an alias if normalizing link/.. still selects the same scope.
    const alias =
      isAbsolute(expanded) && isWithin(repoPath, expanded)
        ? resolve(repo, relative(repoPath, expanded))
        : resolve(repo, expanded);
    const roots = [absolute];
    if (
      exclusions.length &&
      alias !== absolute &&
      isWithin(repo, alias) &&
      sameFile(alias, absolute)
    )
      roots.push(alias);
    if (isSourceMetadata(resolvedScope)) {
      replaceInventory(output, []);
      return { count: 0, output };
    }
    const result = await runRipgrep(
      [
        "--files",
        "--null",
        "--hidden",
        "--path-separator",
        "/",
        "--glob",
        "!**/{.git,.svn}",
        "--glob",
        "!**/{.git,.svn}/**",
        "--",
        requested,
      ],
      repo,
    ).catch((error: unknown) => {
      throw new Error(
        `could not run ripgrep: ${error instanceof Error ? error.message : String(error)}`,
      );
    });
    if (result.status !== 0 && result.status !== 1)
      throw new Error(
        `ripgrep ${result.signal ? `terminated by ${result.signal}` : `exited with status ${result.status}`}${result.stderr.trim() ? `: ${result.stderr.trim()}` : ""}`,
      );
    // Ripgrep preserves the requested spelling. Git reports resolved paths.
    const direct = roots.length === 1 && requested === resolvedScope;
    function record(path: string, root: string) {
      if (isSourceMetadata(path)) return;
      if (exclusions.length && !direct) {
        const suffix = relative(root, resolve(repo, path));
        if (
          roots.some((dir) =>
            excluded(inside(repo, resolve(dir, suffix)), exclusions),
          )
        )
          return;
      } else if (excluded(path, exclusions)) return;
      if (/[\r\n]/u.test(path))
        throw new Error(
          "Repository contains a path that cannot fit in the file inventory",
        );
      inventoryRows.push(encodePosixPath(path + "\n"));
    }
    const requestedRoot = resolve(repo, requested);
    for (const path of decodePosixBytes(result.stdout).split("\0"))
      if (path) record(path, requestedRoot);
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
      const prefix =
        requested === "." || requested.startsWith("./") ? "./" : "";
      for (const path of await ignoredTrackedPaths(repo, resolvedScope))
        if (regular(append(repo, path))) record(prefix + path, absolute);
    }
  } else if (diff) {
    if (
      inventory &&
      ![".", "./"].includes(
        isAbsolute(expandHome(scope, home))
          ? inside(repo, scopePath(repo, scope, home, false, false))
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
    const selectedChanges = changes.filter(
      ({ path }) => !excluded(path, exclusions),
    );
    const refs = selectedChanges.filter(
      ({ status }) => mode === "revisions" || status === "D",
    );
    const samples = new Map(refs.map((change, index) => [change.path, index]));
    const previewBytes = inventory
      ? 0
      : (options.previewBytes ?? PREVIEW_BYTES);
    const blobs = await blobPreviews(
      repo,
      refs.map(({ path, status }) => ({
        name: `${status === "D" ? base : head}:${path}`,
        previewBytes: status === "D" ? 0 : previewBytes,
      })),
    );
    for (const { path, status } of selectedChanges) {
      let preview = "";
      if (samples.has(path)) {
        const sample = blobs[samples.get(path)!];
        if (!sample)
          throw new Error(
            `Unable to read committed diff blob: ${status === "D" ? base : head}:${path}`,
          );
        if (sample.binary) continue;
        preview = sample.preview;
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
        const encoded = encodeGitPath(path);
        if (/[\r\n]/u.test(path))
          throw new Error(
            "Git changes contain a path that cannot fit in the file inventory",
          );
        inventoryRows.push(Buffer.concat([encoded, Buffer.from("\n")]));
      } else
        rankRows.set(path, { path, area: options.area ?? "diff", preview });
    }
  } else {
    const scopes = loadScopes(expandHome(options.scopesFile!, home));
    const resolved = scopes.map((value) =>
      scopePath(repo, value, home, true, true),
    );
    for (const selected of resolved) {
      for (const path of await scopeCandidates(repo, selected)) {
        let name: string;
        try {
          if (!regular(path)) continue;
          name = inside(repo, canonical(path));
        } catch {
          continue;
        }
        if (isSourceMetadata(name)) continue;
        if (excluded(name, exclusions)) continue;
        rankRows.set(name, { path: name });
      }
    }
  }
  if (inventory) {
    const unique = [
      ...new Map(
        inventoryRows.map((row) => [row.toString("hex"), row]),
      ).values(),
    ].sort(Buffer.compare);
    replaceInventory(output, unique);
    return { count: unique.length, output };
  }
  const rows = [...rankRows.values()]
    .sort((left, right) => compareCodePoints(left.path, right.path))
    .map((row) =>
      Buffer.from(
        stringifyJson(row, 0).replace(
          /[\u007f-\uffff]/g,
          (unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, "0")}`,
        ) + (windows ? "\r\n" : "\n"),
      ),
    );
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
    if (windows) replaceInventory(output, rows);
    else writeHostedOutput(output, rows);
  } else {
    mkdir(dirname(output));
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
    let values: Record<string, string | boolean | undefined>;
    try {
      const normalizedArgs = args.flatMap((value, index) =>
        value === "--preview-bytes" && /^-\d+$/u.test(args[index + 1] ?? "")
          ? [`${value}=${args[index + 1]}`]
          : index > 0 &&
              args[index - 1] === "--preview-bytes" &&
              /^-\d+$/u.test(value)
            ? []
            : [value],
      );
      values = parseArgs({
        args: normalizedArgs,
        options: {
          ...Object.fromEntries(
            [...required, ...optional].map((name) => [
              name,
              { type: "string" as const },
            ]),
          ),
          help: { type: "boolean", short: "h" },
        },
      }).values;
      if (values.help) {
        print(
          `${usage}\n\nGenerate deterministic repository file inventories and bounded source previews.\n\n${[...required, ...optional].map((name) => `  --${name} VALUE`).join("\n")}

Directory scopes honor tool ignore rules; explicitly requested files are retained.
Defaults: scope=., head=HEAD, mode=revisions, preview-bytes=1024; area uses the scope or diff.`,
        );
        return 0;
      }
      if (required.some((name) => values[name] === undefined))
        throw new Error(
          `Missing required options: ${required
            .filter((name) => values[name] === undefined)
            .map((name) => `--${name}`)
            .join(", ")}`,
        );
      const mode = values["diff-mode"] ?? values.mode;
      if (mode !== undefined && mode !== "revisions" && mode !== "local-patch")
        throw new Error("mode must be revisions or local-patch");
      if (
        values["preview-bytes"] !== undefined &&
        !/^[+-]?\d+$/u.test(String(values["preview-bytes"]).trim())
      )
        throw new Error("--preview-bytes must be an integer");
    } catch (error) {
      throw new ArgumentError(
        error instanceof Error ? error.message : String(error),
      );
    }
    const { count, output } = await generateInventory(
      command,
      {
        repo: values.repo as string,
        out: values.out as string,
        scope: values.scope as string | undefined,
        scopesFile: values["scopes-file"] as string | undefined,
        stateDir: values["state-dir"] as string | undefined,
        area: values.area as string | undefined,
        previewBytes:
          values["preview-bytes"] === undefined
            ? PREVIEW_BYTES
            : Number(values["preview-bytes"]),
        base: (values["diff-base"] ?? values.base) as string | undefined,
        head: (values["diff-head"] ?? values.head) as string | undefined,
        mode: (values["diff-mode"] ?? values.mode) as string | undefined,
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
