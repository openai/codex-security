import { parse as parseToml } from "smol-toml";
import { DEEP_SCAN_SETTINGS } from "../deep-scan-settings";
import { isRecord } from "../record";
import {
  checkoutGit,
  checkoutGitFlags,
  worktreeContentDigest,
} from "./checkout-digest";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFileSync, statSync } from "node:fs";
import { basename, isAbsolute, join, relative, resolve } from "node:path";
import { createInterface } from "node:readline";
import type { DatabaseSync } from "node:sqlite";
import defaults from "../../../scripts/deep_scan_defaults.json" with { type: "json" };
import type { DeepScanProjectConfig } from "../deep-scan/project-config";
import { expandHome } from "../helpers/resolve-security-md";
import { homedir } from "node:os";
import { resolvedPathText } from "../helpers/helper-files";
import { offlineGitEnvironment } from "../helpers/inventory-git";
import { sameFile } from "../helpers/inventory-paths";
import { setupTools } from "./repository-scope";
import { stripScanText } from "./scan-text";

export type Setup = {
  targetPath: string;
  scope?: string;
  mode?: "standard" | "diff" | "deep";
  diffTargetKind?: "range" | "commit" | "working_tree";
  diffBaseRevision?: string;
  diffHeadRevision?: string;
  diffContentDigest?: string;
  validationProjectJson?: string;
  deepScanProjectJson?: string;
};

export function optionalText(value: string | undefined, maximum?: number) {
  const result = stripScanText(value ?? "");
  if (maximum !== undefined && [...result].length > maximum)
    throw new Error(`Text value must be no longer than ${maximum} characters.`);
  return result || null;
}

function gitReader(path: string, git: string) {
  return (...args: string[]) => {
    const output = checkoutGit(git, path, args);
    if (output.error) throw output.error;
    if (output.status !== 0) return null;
    // Subjects may contain arbitrary bytes. Paths and refs must round trip.
    const value = new TextDecoder("utf-8", {
      fatal: args[0] !== "log",
      ignoreBOM: true,
    }).decode(output.stdout);
    return (
      value.replace(process.platform === "win32" ? /\r?\n$/u : /\n$/u, "") ||
      null
    );
  };
}

function metadata(path: string, git: ReturnType<typeof gitReader>) {
  const isGit = git("rev-parse", "--git-dir") !== null;
  if (!isGit)
    return {
      isGit,
      isWorktree: false,
      hasHead: false,
      reviewChangesSupported: false,
    };
  const isWorktree = git("rev-parse", "--is-inside-work-tree") === "true";
  const revision = git("rev-parse", "--verify", "HEAD");
  const root = isWorktree && git("rev-parse", "--show-toplevel");
  const branch = git("symbolic-ref", "--quiet", "--short", "HEAD");
  return {
    isGit,
    isWorktree,
    hasHead: !!revision,
    reviewChangesSupported: !!revision && !!root && sameFile(root, path),
    branch,
    detachedHead: !!revision && branch === null,
    ...(revision
      ? {
          revision,
          shortRevision: revision.slice(0, 7),
          commitSubject: optionalText(
            git(
              "log",
              "-1",
              "--no-patch",
              "--no-show-signature",
              "--format=%s",
              "HEAD",
            ) ?? "",
          ),
        }
      : {}),
  };
}

function scopeFor(path: string, requested: string, deep: boolean) {
  const value = stripScanText(requested) ? requested : ".";
  if (
    value.includes("\\") &&
    (process.platform !== "win32" || !isAbsolute(value))
  )
    throw new Error("Scan scope must use repository-relative POSIX paths.");
  const outside = "Scan scope must stay inside the scanned target.";
  if (value.split("/").includes("..")) throw new Error(outside);
  const selected = resolvedPathText(
    isAbsolute(value) ? value : join(path, value),
    false,
  );
  if (!selected.isWellFormed()) throw new Error(outside);
  const scope = (relative(path, selected) || ".")
    .split(process.platform === "win32" ? "\\" : "/")
    .join("/");
  if (isAbsolute(scope) || scope === ".." || scope.startsWith("../"))
    throw new Error(outside);
  if (deep && scope !== ".")
    throw new Error(
      "Deep Scan is repository-wide and cannot use a scoped path.",
    );
  if (!statSync(selected, { throwIfNoEntry: false })?.isDirectory())
    throw new Error(
      "Scan scope must reference an existing directory inside the target.",
    );
  return stripScanText(scope) ? scope : "./" + scope;
}

export function commitResolver(git: ReturnType<typeof gitReader>) {
  return (revision: string | undefined, label: string) => {
    const value = optionalText(revision, 512);
    if (!value) throw new Error(`${label} is required.`);
    const commit = git(
      "rev-parse",
      "--verify",
      "--end-of-options",
      value + "^{commit}",
    );
    if (!commit)
      throw new Error(
        `${label} does not resolve to a local Git commit: ${value}`,
      );
    return commit;
  };
}

// Read the raw parent even in shallow clones. Drain the message without
// retaining it, and check Git's exit status before trusting the header.
async function firstParent(path: string, git: string, head: string) {
  const child = spawn(
    git,
    [...checkoutGitFlags(path), "cat-file", "-p", head],
    {
      env: offlineGitEnvironment(),
      stdio: ["ignore", "pipe", "ignore"],
    },
  );
  const closed = once(child, "close");
  const lines = createInterface({ input: child.stdout, crlfDelay: Infinity });
  let parent: string | undefined;
  function readHeader(line: string) {
    if (line && !line.startsWith("parent ")) return;
    if (line) parent = line.slice(7);
    lines.off("line", readHeader);
    lines.close();
    child.stdout.resume();
  }
  lines.on("line", readHeader);
  const [status] = await closed;
  if (status !== 0)
    throw new Error(`Commit is not available in the local checkout: ${head}`);
  return parent;
}

async function diffTarget(
  args: Setup,
  { git, target, tools }: NonNullable<ReturnType<typeof inspectTarget>>,
) {
  const resolve = commitResolver(git);
  const kind = args.diffTargetKind;
  if (kind === "range") {
    const baseRevision = resolve(args.diffBaseRevision, "Base revision");
    const headRevision = resolve(args.diffHeadRevision, "Head revision");
    if (baseRevision === headRevision)
      throw new Error(
        "Base and head revisions must identify different commits.",
      );
    return { kind, baseRevision, headRevision };
  }
  if (kind !== "commit")
    throw new Error(
      "Choose which Git changes to review before starting a diff scan.",
    );
  const headRevision = resolve(args.diffHeadRevision, "Commit");
  const parent = await firstParent(target.targetPath, tools.git, headRevision);
  const baseRevision = parent
    ? resolve(parent, "Commit parent")
    : git("hash-object", "-t", "tree", "--stdin");
  if (!baseRevision) throw new Error("Cannot identify the empty Git tree.");
  const expected = args.diffBaseRevision;
  if (
    expected &&
    expected !== baseRevision &&
    (expected === "4b825dc642cb6eb9a060e54bf8d69288fbee4904" ||
      resolve(expected, "Commit base") !== baseRevision)
  )
    throw new Error(
      "Commit base revision must match the selected commit's parent.",
    );
  return { kind, baseRevision, headRevision };
}

export function inspectTarget(targetPath: string, database?: DatabaseSync) {
  targetPath = expandHome(targetPath, process.env.HOME);
  if (!isAbsolute(targetPath))
    throw new Error("Scan target must be an absolute local directory path.");
  const path = resolvedPathText(targetPath, false);
  if (!path.isWellFormed())
    throw new Error("Scan target must be a Unicode directory path.");
  if (!statSync(path, { throwIfNoEntry: false })?.isDirectory())
    throw new Error(`Scan target is not a readable local directory: ${path}`);
  const tools = setupTools(path, database);
  if (!tools && process.env.CODEX_SECURITY_GIT) {
    if (!isAbsolute(process.env.CODEX_SECURITY_GIT))
      throw new Error(
        "CODEX_SECURITY_GIT must name an absolute trusted executable.",
      );
    throw new Error(
      "CODEX_SECURITY_GIT must stay outside the protected repository.",
    );
  }
  const git: ReturnType<typeof gitReader> = tools
    ? gitReader(path, tools.git)
    : () => null;
  const target = {
    displayName: basename(path),
    targetPath: path,
    targetMetadata: metadata(path, git),
  };
  // A missing trusted Git is an unversioned target. Never run a checkout
  // binary when the host cannot establish a trusted search path.
  if (!tools) {
    const row = database
      ?.prepare(
        "SELECT id, current_path AS path, repository_identity AS identity, git_checkout_root AS root FROM security_targets WHERE current_path=?",
      )
      .get(path);
    return {
      target,
      tools: {
        git: "",
        stat: "",
        target: row as
          | {
              id: string;
              path: string;
              identity: string | null;
              root: string | null;
            }
          | undefined,
      },
      git,
    };
  }
  return { target, tools, git };
}

export async function inspectSetup(args: Setup, database?: DatabaseSync) {
  const inspected = inspectTarget(args.targetPath, database);
  const { target, git, tools } = inspected;
  const { targetMetadata } = target;
  if (targetMetadata.isGit && !targetMetadata.isWorktree)
    throw new Error(
      "Codex Security requires a checked-out worktree, not a bare Git repository.",
    );
  const scope = scopeFor(
    target.targetPath,
    args.scope ?? ".",
    args.mode === "deep",
  );
  if (args.mode !== "diff") {
    if (
      [
        args.diffTargetKind,
        args.diffBaseRevision,
        args.diffHeadRevision,
        args.diffContentDigest,
      ].some((value) => value !== undefined)
    )
      throw new Error("A Git diff target requires Review changes mode.");
    return { tools, git, setup: { target, scope, diffTarget: null } };
  }
  if (scope !== ".")
    throw new Error("Review changes requires the whole target; use scope '.'.");
  if (!targetMetadata.hasHead)
    throw new Error(
      "Review changes requires a non-bare Git worktree with a resolvable HEAD.",
    );
  if (!targetMetadata.reviewChangesSupported)
    throw new Error(
      "Review changes requires the checked-out Git repository root as the target.",
    );
  if (args.diffTargetKind === "working_tree") {
    if (!targetMetadata.isGit || !targetMetadata.revision)
      throw new Error(
        "Review changes requires a non-bare Git worktree with a resolvable HEAD.",
      );
    const current = targetMetadata.revision;
    const commit = commitResolver(git);
    const base = commit(args.diffBaseRevision || "HEAD", "Working-tree base");
    const head = commit(args.diffHeadRevision || current, "Working-tree HEAD");
    const digest = await worktreeContentDigest(
      tools.git,
      target.targetPath,
      ".",
      args.diffContentDigest,
    );
    if (!digest)
      throw new Error("Cannot read the selected working-tree contents.");
    if (
      base !== current ||
      head !== current ||
      git("rev-parse", "HEAD") !== current
    )
      throw new Error(
        "Repository HEAD changed after these working-tree changes were selected. Select Uncommitted changes again.",
      );
    if (args.diffContentDigest && args.diffContentDigest !== digest)
      throw new Error(
        "Working-tree contents changed after they were selected. Select Uncommitted changes again.",
      );
    return {
      tools,
      git,
      setup: {
        target,
        scope,
        diffTarget: {
          kind: "working_tree" as const,
          baseRevision: current,
          headRevision: current,
          contentDigest: digest,
        },
      },
    };
  }
  return {
    tools,
    git,
    setup: { target, scope, diffTarget: await diffTarget(args, inspected) },
  };
}

export function diffSummary(diff: {
  kind: string;
  baseRevision: string;
  headRevision: string;
}) {
  if (diff.kind === "working_tree") return "Uncommitted changes";
  if (diff.kind === "commit") return "Commit " + diff.headRevision.slice(0, 7);
  return diff.baseRevision.slice(0, 7) + "…" + diff.headRevision.slice(0, 7);
}

// Project settings take precedence over the user's TOML and bundled defaults.
export function deepSetup(projectJson?: string) {
  const configured = optionalText(
    process.env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH,
  );
  const home = process.env.CODEX_HOME?.trim()
    ? process.env.CODEX_HOME
    : join(homedir(), ".codex");
  const path = expandHome(
    configured ?? join(home, "codex-security", "config.toml"),
    process.env.HOME,
  );
  const project: DeepScanProjectConfig | undefined =
    projectJson === undefined ? undefined : JSON.parse(projectJson);
  if (
    project != null &&
    (typeof project.path !== "string" || !isRecord(project.settings))
  )
    throw new Error(
      "Deep Scan project configuration requires a path and settings object.",
    );
  const overrides = project?.settings ?? {};
  const unknown = Object.keys(overrides)
    .filter((key) => !Object.hasOwn(defaults, key))
    .sort();
  if (unknown.length)
    throw new Error(
      "Unknown Deep Scan project settings: " + unknown.join(", ") + ".",
    );
  const file = statSync(path, { throwIfNoEntry: false });
  let legacy: Record<string, unknown> = {};
  if (
    file &&
    DEEP_SCAN_SETTINGS.some(([name]) => !Object.hasOwn(overrides, name))
  ) {
    let data: unknown;
    try {
      if (!file.isFile()) throw new Error("Expected a regular file.");
      data = parseToml(
        new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
          readFileSync(path),
        ),
      ).deep_scan;
    } catch (cause) {
      throw new Error(
        "Cannot read Codex Security configuration at " +
          path +
          ": " +
          (cause instanceof Error ? cause.message : cause),
        { cause },
      );
    }
    if (data !== undefined) {
      if (!isRecord(data) || data instanceof Date)
        throw new Error(
          "Codex Security configuration [deep_scan] at " +
            path +
            " must be a TOML table.",
        );
      const unknown = Object.keys(data)
        .filter((key) => !DEEP_SCAN_SETTINGS.some(([, field]) => field === key))
        .sort();
      if (unknown.length)
        throw new Error(
          "Unknown Codex Security Deep Scan configuration " +
            unknown.join(", ") +
            " in " +
            path +
            ".",
        );
      legacy = data;
    }
  }
  const settings = { ...defaults };
  const sources: Record<string, string> = {};
  for (const [name, key] of DEEP_SCAN_SETTINGS) {
    const source = Object.hasOwn(overrides, name)
      ? "project"
      : Object.hasOwn(legacy, key)
        ? "legacy"
        : "default";
    let value =
      source === "project"
        ? overrides[name]
        : source === "legacy"
          ? legacy[key]
          : defaults[name];
    if (name === "workers" && value === "auto") value = defaults.workers;
    if (
      typeof value !== "number" ||
      (name === "maxTimeHours"
        ? !(value > 0 && value <= 96)
        : !Number.isSafeInteger(value) ||
          value < (name === "subagents" ? 0 : 1))
    )
      throw new Error(
        "deep_scan." +
          key +
          " must be " +
          (name === "maxTimeHours"
            ? "a positive finite number no greater than 96."
            : name === "subagents"
              ? "a non-negative integer."
              : "a positive integer."),
      );
    settings[name] = value;
    sources[name] = source;
  }
  return {
    settings,
    sources,
    ...(file ? { legacyConfigPath: path } : {}),
    ...(project ? { projectConfigPath: project.path } : {}),
    ...(project?.validation ? { validation: project.validation } : {}),
  };
}
