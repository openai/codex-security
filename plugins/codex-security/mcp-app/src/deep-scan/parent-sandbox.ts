import { asRecord as record, isNonEmptyString } from "../record.js";
import { lstat, readFile, realpath, stat } from "node:fs/promises";
import {
  dirname,
  isAbsolute,
  join,
  parse,
  relative,
  resolve,
  toNamespacedPath,
} from "node:path";
import { fileURLToPath } from "node:url";
import { isWithin } from "../windows-path.js";
import { isDeepStrictEqual } from "node:util";
import { DeepScanNonRetryableError } from "./errors.js";

export const CODEX_SANDBOX_STATE_META_CAPABILITY = "codex/sandbox-state-meta";

export type DeepWorkerParentSandbox = {
  /** Denials apply to every worker, including those with private scratch. */
  readonly filesystemDenies: readonly string[];
  /** Preserve literal paths separately from glob patterns. */
  readonly literalFilesystemDenies?: readonly string[];
  /** Windows needs the parent's named read root for the selected plugin. */
  readonly pluginReadRoot?: string;
  /** Preserve the selected source's named read root for Windows ACL setup. */
  readonly sourceReadRoot?: string;
  readonly globScanMaxDepth?: number;
  /** Concrete parent rules used only to authorize a narrow scratch grant. */
  readonly filesystemWriteRules?: readonly ScratchPathRule[];
  /** Unrestricted filesystems permit writes across volumes. */
  readonly filesystemRootWritable?: boolean;
  /** A :root grant is bound to the originating sandbox cwd's volume. */
  readonly filesystemRootWritePath?: string;
};

type ScratchPathRule = {
  readonly path: string;
  readonly access: "read" | "write";
};

export type DeepWorkerScratchAccess = {
  readonly writePath: string;
  readonly readOnlyPaths: readonly string[];
};

/** Resolve the effective host policy, never a model-supplied scan argument. */
export function resolveDeepWorkerParentSandbox(
  extra: unknown,
  pluginRoot = process.platform === "win32"
    ? process.env.CODEX_SECURITY_PLUGIN_ROOT
    : undefined,
  sourceRoot = process.platform === "win32"
    ? process.env.CODEX_SECURITY_REPOSITORY
    : undefined,
): DeepWorkerParentSandbox {
  const state = trustedSandboxState(extra);
  const profile = record(state.permissionProfile);
  if (!profile || profile.type !== "managed")
    rejectSandbox(
      "the parent must provide a managed filesystem permission profile",
    );

  const filesystem = record(profile.file_system);
  if (!filesystem)
    rejectSandbox("the parent filesystem permission is missing or invalid");

  if (filesystem.type === "unrestricted") {
    return { filesystemDenies: [], filesystemRootWritable: true };
  }

  if (filesystem.type !== "restricted" || !Array.isArray(filesystem.entries))
    rejectSandbox("the parent filesystem permission cannot be verified");

  const globScanMaxDepth = resolveGlobScanMaxDepth(filesystem);

  let hasRootRead = false;
  let filesystemRootWritePath: string | undefined;
  let unresolvedReadRule = false;
  const filesystemWriteRules: ScratchPathRule[] = [];
  const filesystemDenies: string[] = [];
  const literalFilesystemDenies: string[] = [];
  let pluginReadRoot: string | undefined;
  let sourceReadRoot: string | undefined;
  for (const value of filesystem.entries) {
    const entry = record(value);
    if (!entry || !filesystemAccess.has(entry.access))
      rejectSandbox(
        "a parent filesystem permission has an invalid access mode",
      );

    const path = record(entry.path);
    if (!path)
      rejectSandbox("a parent filesystem permission has an invalid path");

    const isDeny = entry.access === "deny" || entry.access === "none";
    if (isDeny) validateDenyMissingPathBehavior(entry);

    if (path.type === "special" || path.type === "generated_default_special") {
      const special = record(path.value);
      if (!special || !isValidSpecialPath(special))
        rejectSandbox(
          "an unknown parent filesystem permission cannot be preserved",
        );
      if (isDeny)
        rejectSandbox(
          "parent filesystem denials on special paths cannot be preserved",
        );
      if (special.kind === "root") {
        hasRootRead = true;
        const cwd = localSandboxCwd(state.sandboxCwd);
        if (entry.access === "write" && cwd) {
          filesystemRootWritePath = parse(cwd).root;
          filesystemWriteRules.push({
            path: filesystemRootWritePath,
            access: "write",
          });
        }
      } else if (special.kind === "slash_tmp") {
        if (process.platform !== "win32")
          filesystemWriteRules.push({
            path: "/tmp",
            access: entry.access === "write" ? "write" : "read",
          });
      } else if (special.kind !== "minimal" && entry.access === "read") {
        // Symbolic project roots and TMPDIR are not bound to the worker environment.
        unresolvedReadRule = true;
      }
    } else if (path.type === "path" || path.type === "generated_default_path") {
      if (!isNonEmptyString(path.path))
        rejectSandbox("a parent filesystem permission has an invalid path");
      if (isDeny) {
        if (!isAbsolute(path.path))
          rejectSandbox("a parent filesystem denial path cannot be preserved");
        literalFilesystemDenies.push(path.path);
      } else if (!isAbsolute(path.path)) {
        if (entry.access === "read") unresolvedReadRule = true;
      } else if (entry.access === "write") {
        filesystemWriteRules.push({ path: path.path, access: "write" });
      } else {
        filesystemWriteRules.push({ path: path.path, access: "read" });
        if (pluginRoot !== undefined && sameRoot(path.path, pluginRoot))
          pluginReadRoot = path.path;
        if (sourceRoot !== undefined && sameRoot(path.path, sourceRoot))
          sourceReadRoot = path.path;
      }
    } else if (path.type === "glob_pattern") {
      if (!isNonEmptyString(path.pattern))
        rejectSandbox("a parent filesystem permission has an invalid glob");
      if (!isDeny)
        rejectSandbox("parent filesystem glob grants cannot be preserved");
      if (!isAbsolute(path.pattern)) {
        if (path.pattern.startsWith("codex-project-roots://"))
          rejectSandbox(
            "the host supplied symbolic project-roots denial metadata that cannot be preserved",
          );
        rejectSandbox("a parent filesystem denial glob cannot be preserved");
      }
      filesystemDenies.push(path.pattern);
    } else {
      rejectSandbox(
        "an unknown parent filesystem permission cannot be preserved",
      );
    }
  }

  if (!hasRootRead)
    rejectSandbox(
      "the parent restricts readable paths beyond the supported read-only worker sandbox",
    );

  return {
    filesystemDenies,
    ...(!unresolvedReadRule && filesystemRootWritePath !== undefined
      ? { filesystemRootWritePath }
      : {}),
    ...(!unresolvedReadRule &&
    filesystemWriteRules.some((rule) => rule.access === "write")
      ? { filesystemWriteRules }
      : {}),
    ...(pluginReadRoot === undefined ? {} : { pluginReadRoot }),
    ...(sourceReadRoot === undefined ? {} : { sourceReadRoot }),
    ...(literalFilesystemDenies.length ? { literalFilesystemDenies } : {}),
    ...(globScanMaxDepth !== undefined ? { globScanMaxDepth } : {}),
  };
}

/**
 * Clip known parent write authority to one scratch directory. Deny globs stay
 * in the worker profile for native Codex matching; this is not a glob engine.
 */
export async function resolveDeepWorkerScratchAccess(
  sandbox: DeepWorkerParentSandbox,
  scratchPath: string,
  targetPath: string,
): Promise<DeepWorkerScratchAccess | undefined> {
  if (
    !sandbox.filesystemRootWritable &&
    !sandbox.filesystemWriteRules?.some((rule) => rule.access === "write")
  )
    return;
  if (!isAbsolute(scratchPath) || !isAbsolute(targetPath)) return;
  const [scratch, target] = await Promise.all([
    canonicalPath(scratchPath),
    canonicalPath(targetPath),
  ]);
  if (
    !scratch ||
    !sameRoot(scratchPath, scratch) ||
    !target ||
    isWithin(scratch, target) ||
    isWithin(target, scratch)
  )
    return;

  const rules: Array<ScratchPathRule & { readonly originalPath: string }> = [];
  for (const rule of sandbox.filesystemWriteRules ?? []) {
    const canonical = await canonicalPath(rule.path);
    // An unresolved read restriction cannot be discarded to grant writes.
    if (!canonical) {
      if (rule.access === "read") return;
      continue;
    }
    rules.push({ ...rule, path: canonical, originalPath: resolve(rule.path) });
  }
  if (sandbox.filesystemRootWritable) {
    rules.push({
      path: parse(scratch).root,
      originalPath: parse(scratch).root,
      access: "write",
    });
  }

  const effectiveAccess = (
    path: string,
    spelling: "path" | "originalPath" = "path",
  ): "read" | "write" | undefined => {
    let selected: ScratchPathRule | undefined;
    for (const value of rules) {
      const rule = { path: value[spelling], access: value.access };
      if (!isWithin(rule.path, path)) continue;
      if (
        !selected ||
        (sameRoot(rule.path, selected.path)
          ? rule.access === "write"
          : isWithin(selected.path, rule.path))
      )
        selected = rule;
    }
    return selected?.access;
  };
  if (
    sandbox.filesystemDenies.includes(scratch) ||
    effectiveAccess(scratch) !== "write" ||
    effectiveAccess(resolve(scratchPath), "originalPath") === "read"
  )
    return;

  for (const denied of sandbox.literalFilesystemDenies ?? []) {
    const canonical = await canonicalPath(denied);
    if (
      !canonical ||
      isWithin(canonical, scratch) ||
      isWithin(resolve(denied), resolve(scratchPath))
    )
      return;
  }

  // Canonicalize the writable root, but preserve a carveout's remaining path
  // components so a symlink inode inside scratch remains protected too.
  const carveoutPaths = (original: string, canonical: string): string[] => [
    original,
    canonical,
    ...rules
      .filter(
        (rule) =>
          rule.access === "write" && isWithin(rule.originalPath, original),
      )
      .map((rule) => join(rule.path, relative(rule.originalPath, original))),
  ];
  const readOnlyPaths = new Set<string>();
  for (const rule of rules) {
    if (
      rule.access === "read" &&
      (effectiveAccess(rule.path) === "read" ||
        effectiveAccess(rule.originalPath, "originalPath") === "read")
    ) {
      for (const path of carveoutPaths(rule.originalPath, rule.path)) {
        if (isWithin(scratch, path)) readOnlyPaths.add(path);
      }
    }
  }

  // Native full-disk write profiles do not apply default metadata carveouts.
  const fullDiskWrite =
    (sandbox.filesystemRootWritable ||
      (sandbox.filesystemRootWritePath !== undefined &&
        relative(sandbox.filesystemRootWritePath, parse(scratch).root) ===
          "")) &&
    sandbox.filesystemDenies.length === 0 &&
    !sandbox.literalFilesystemDenies?.length &&
    !rules.some(
      (rule) => rule.access === "read" && effectiveAccess(rule.path) === "read",
    );
  if (!fullDiskWrite) {
    // Keep both spellings: a protected .codex symlink must not become writable
    // by requesting its canonical destination as the scratch directory.
    for (const rule of rules.filter((entry) => entry.access === "write")) {
      const metadataPaths = [".git", ".agents", ".codex"].map((name) =>
        join(rule.originalPath, name),
      );
      const gitdir = await gitDirectoryFromPointer(join(rule.path, ".git"));
      if (gitdir) metadataPaths.push(gitdir);
      for (const original of metadataPaths) {
        const canonical = await canonicalPath(original);
        if (!canonical) continue;
        const explicitlyWritable = rules.some(
          (entry) =>
            entry.access === "write" &&
            isWithin(original, entry.originalPath) &&
            isWithin(entry.path, scratch),
        );
        if (
          !explicitlyWritable &&
          (isWithin(canonical, scratch) ||
            isWithin(original, resolve(scratchPath)))
        )
          return;
        if (
          effectiveAccess(canonical) !== "write" ||
          !rules.some(
            (entry) =>
              entry.access === "write" &&
              sameRoot(entry.originalPath, original),
          )
        ) {
          for (const path of carveoutPaths(original, canonical)) {
            if (isWithin(scratch, path)) readOnlyPaths.add(path);
          }
        }
      }
    }
  }
  return { writePath: scratch, readOnlyPaths: [...readOnlyPaths] };
}

/** Match native Codex's existing Git worktree/submodule metadata carveout. */
async function gitDirectoryFromPointer(
  dotGit: string,
): Promise<string | undefined> {
  try {
    if (!(await stat(dotGit)).isFile()) return;
    const contents = (await readFile(dotGit, "utf8")).trim();
    const separator = contents.indexOf(":");
    if (separator < 0 || contents.slice(0, separator).trim() !== "gitdir")
      return;
    const pointer = contents.slice(separator + 1).trim();
    if (!pointer) return;
    const directory = resolve(dirname(dotGit), pointer);
    await stat(directory);
    return directory;
  } catch {
    return;
  }
}

/** Resolve missing descendants without following a dangling symlink as a directory. */
async function canonicalPath(path: string): Promise<string | undefined> {
  const requested = resolve(path);
  let existing = requested;
  for (;;) {
    try {
      const canonical = await realpath(existing);
      if (existing !== requested && !(await lstat(canonical)).isDirectory())
        return;
      return join(canonical, relative(existing, requested));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") return;
      try {
        await lstat(existing);
        return;
      } catch (missing) {
        if ((missing as NodeJS.ErrnoException).code !== "ENOENT") return;
      }
      const parent = dirname(existing);
      if (parent === existing) return;
      existing = parent;
    }
  }
}

/** Optional host context can bind a root grant; unbound context grants no writes. */
function localSandboxCwd(value: unknown): string | undefined {
  if (typeof value !== "string") return;
  try {
    const path = value.startsWith("file:") ? fileURLToPath(value) : value;
    return isAbsolute(path) ? path : undefined;
  } catch {
    return;
  }
}

function trustedSandboxState(extra: unknown): Record<string, unknown> {
  const request = record(extra);
  const direct = record(request?._meta)?.[CODEX_SANDBOX_STATE_META_CAPABILITY];
  const requestInfo = record(request?.requestInfo);
  const forwarded = record(requestInfo?._meta)?.[
    CODEX_SANDBOX_STATE_META_CAPABILITY
  ];

  if (
    direct !== undefined &&
    forwarded !== undefined &&
    !isDeepStrictEqual(direct, forwarded)
  )
    rejectSandbox("the parent supplied conflicting sandbox metadata");

  const state = record(direct ?? forwarded);
  if (!state)
    rejectSandbox("the host did not provide trusted parent sandbox metadata");
  return state;
}

function sameRoot(grant: string, root: string): boolean {
  return relative(toNamespacedPath(grant), toNamespacedPath(root)) === "";
}

// Filesystem aliases treat null as absent. Direct and forwarded metadata above do not.
function filesystemOption(
  snakeCase: unknown,
  camelCase: unknown,
  conflict: string,
) {
  if (
    snakeCase != null &&
    camelCase != null &&
    !isDeepStrictEqual(snakeCase, camelCase)
  )
    rejectSandbox(conflict);
  return snakeCase ?? camelCase;
}

function resolveGlobScanMaxDepth(
  filesystem: Record<string, unknown>,
): number | undefined {
  const value = filesystemOption(
    filesystem.glob_scan_max_depth,
    filesystem.globScanMaxDepth,
    "the parent filesystem glob depth is conflicting",
  );
  if (value == null) return undefined;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1)
    rejectSandbox("the parent filesystem glob depth is invalid");
  return value;
}

function validateDenyMissingPathBehavior(entry: Record<string, unknown>): void {
  const behavior = filesystemOption(
    entry.missing_path_behavior,
    entry.missingPathBehavior,
    "a parent filesystem denial has conflicting missing_path_behavior",
  );
  if (behavior != null)
    rejectSandbox(
      "a parent filesystem denial with missing_path_behavior cannot be preserved",
    );
}

const filesystemAccess = new Set<unknown>(["read", "write", "deny", "none"]);

function isValidSpecialPath(value: Record<string, unknown>): boolean {
  if (value.kind === "project_roots") {
    return (
      value.subpath === undefined ||
      value.subpath === null ||
      isNonEmptyString(value.subpath)
    );
  }
  if (
    value.kind === "root" ||
    value.kind === "minimal" ||
    value.kind === "tmpdir" ||
    value.kind === "slash_tmp"
  ) {
    return value.subpath === undefined || value.subpath === null;
  }
  return false;
}

function rejectSandbox(reason: string): never {
  throw new DeepScanNonRetryableError(
    `Deep Scan cannot safely start a read-only worker: ${reason}.`,
  );
}
