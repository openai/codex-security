import { asRecord as record, isNonEmptyString } from "../record.js";
import { isAbsolute, relative, toNamespacedPath } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { DeepScanNonRetryableError } from "./errors.js";

export const CODEX_SANDBOX_STATE_META_CAPABILITY = "codex/sandbox-state-meta";

export type DeepWorkerParentSandbox = {
  /**
   * Validated glob keys copied into the worker's stricter root-read
   * profile. Workers never inherit parent write access.
   */
  readonly filesystemDenies: readonly string[];
  /** Preserve literal paths separately from glob patterns. */
  readonly literalFilesystemDenies?: readonly string[];
  /** Windows needs the parent's named read root for the selected plugin. */
  readonly pluginReadRoot?: string;
  /** Preserve the selected source's named read root for Windows ACL setup. */
  readonly sourceReadRoot?: string;
  readonly globScanMaxDepth?: number;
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
  const profile = record(trustedSandboxState(extra).permissionProfile);
  if (!profile || profile.type !== "managed")
    rejectSandbox(
      "the parent must provide a managed filesystem permission profile",
    );

  const filesystem = record(profile.file_system);
  if (!filesystem)
    rejectSandbox("the parent filesystem permission is missing or invalid");

  if (filesystem.type === "unrestricted") {
    return { filesystemDenies: [] };
  }

  if (filesystem.type !== "restricted" || !Array.isArray(filesystem.entries))
    rejectSandbox("the parent filesystem permission cannot be verified");

  const globScanMaxDepth = resolveGlobScanMaxDepth(filesystem);

  let hasRootRead = false;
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
      if (special.kind === "root") hasRootRead = true;
    } else if (path.type === "path" || path.type === "generated_default_path") {
      if (!isNonEmptyString(path.path))
        rejectSandbox("a parent filesystem permission has an invalid path");
      if (isDeny) {
        if (!isAbsolute(path.path))
          rejectSandbox("a parent filesystem denial path cannot be preserved");
        literalFilesystemDenies.push(path.path);
      } else if (entry.access === "read" && isAbsolute(path.path)) {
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
    ...(pluginReadRoot === undefined ? {} : { pluginReadRoot }),
    ...(sourceReadRoot === undefined ? {} : { sourceReadRoot }),
    ...(literalFilesystemDenies.length ? { literalFilesystemDenies } : {}),
    ...(globScanMaxDepth !== undefined ? { globScanMaxDepth } : {}),
  };
}

export function trustedSandboxState(extra: unknown): Record<string, unknown> {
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
