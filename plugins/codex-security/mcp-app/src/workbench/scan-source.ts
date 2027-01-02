import type { DatabaseSync } from "node:sqlite";
import { safeSourcePath, sourceReader } from "./source-scopes";
import { parseJson } from "../helpers/json";
import { truncateUtf8 } from "../helpers/source-preview";
import { isRecord } from "../record";
import { bomEncoding } from "../xml-encoding";
import { databaseDecoder } from "./database";
import { matchesGeneration, repositoryScope } from "./repository-scope";
import { checkoutFailure, savedVolume } from "./scan-target";

// The v1 empty tracked diff.
export const cleanWorktreeDigest =
  "codex-security-snapshot/v1:sha256:1d74df0bc5da366ec7aad16a4841552de3d91d1cb5319d4e849096130ccb54eb";
const maxBytes = 16000;

export type Location = {
  path: string;
  role: string | null;
  startLine: number | bigint;
  endLine: number | bigint;
};

function linesOf(bytes: Buffer) {
  const encoding = bomEncoding(bytes);
  const source =
    encoding === "utf-8"
      ? bytes.toString("utf8")
      : new TextDecoder(encoding).decode(bytes);
  if (!source || source.includes("\0")) return [];
  return source.replace(/\r\n?/gu, "\n").replace(/\n$/u, "").split("\n");
}

function numbered(lines: string[], location: Location) {
  const startLine = Number(location.startLine);
  if (!Number.isInteger(startLine) || startLine < 1 || startLine > lines.length)
    return null;
  const start = Math.max(1, startLine - 3);
  const end = Math.min(
    lines.length,
    Math.max(startLine, Number(location.endLine) || startLine) + 3,
    start + 59,
  );
  const width = String(end).length;
  const selected = lines
    .slice(start - 1, end)
    .map(
      (line, index) =>
        String(start + index).padStart(width) + "  " + line.slice(0, maxBytes),
    );
  let cited = startLine - start;
  while (
    cited &&
    Buffer.byteLength(selected.slice(0, cited + 1).join("\n")) > maxBytes
  ) {
    selected.shift();
    cited--;
  }
  return truncateUtf8(selected.join("\n"), maxBytes);
}

type Scan = {
  path: string;
  revision: string;
  generation: string | null;
  scope: string;
  mode: string;
  diff: string | null;
  snapshot: string | null;
  scopes: string | null;
  recipe: string | null;
};

function requestedPaths(scan: Scan) {
  let legacyFiles: unknown;
  if (scan.recipe !== null) {
    let recipe: unknown;
    try {
      recipe = parseJson(scan.recipe);
    } catch {
      return;
    }
    if (!isRecord(recipe)) return;
    legacyFiles = recipe._codexSecurityFileScopes;
    if (!isRecord(recipe.target) || !("kind" in recipe.target)) {
      if (scan.scopes === null && Array.isArray(legacyFiles))
        return { paths: [scan.scope], legacyFiles };
      return;
    }
    if (recipe.target.kind === "paths") {
      const paths = recipe.target.paths;
      return Array.isArray(paths) && paths.every((p) => typeof p === "string")
        ? { paths, legacyFiles }
        : undefined;
    }
  }
  return { paths: [scan.scope], legacyFiles };
}

function priority(role: string | null) {
  return role === "root_control"
    ? 0
    : role?.toLowerCase().includes("root_control")
      ? 1
      : 2;
}

/** Only sealed Git blobs can supply source bytes. */
export function sourceForScan(database: DatabaseSync, scanId: string) {
  const statement = database.prepare(`
    SELECT target_device, target_inode, target_volume_uuid, CAST(json_object('path',target_path, 'revision',target_revision,
      'generation',repository_generation,'scope',scope,'mode',mode,'diff',diff_target_kind,
      'snapshot',target_snapshot_digest,'scopes',source_scopes_json,'recipe',recipe_json
    ) AS BLOB) AS data FROM scans WHERE id=?`);
  statement.setReadBigInts(true);
  const row = statement.get(scanId);
  if (!row) return;
  const decoder = databaseDecoder(database);
  let scan: Scan;
  try {
    scan = JSON.parse(decoder.decode(row.data as Uint8Array)) as Scan;
  } catch {
    return;
  }
  const unavailable = {
    committedSelection: () => undefined,
    absolutePath: (_path: string) => undefined,
    excerpt: (_locations: Location[]) => null,
  };
  const failure = checkoutFailure(
    scan.path,
    row.target_inode,
    row.target_device,
    savedVolume(database, scan.path, row.target_volume_uuid, scan.revision),
  );
  // A noncanonical legacy path cannot supply source, but the indexed findings remain readable.
  if (failure !== null) return unavailable;
  return scanSource(scan, () => {
    const scope = repositoryScope(database, scan.path, decoder);
    if (
      scope?.checkout &&
      (scan.generation === null || matchesGeneration(scope, scan.generation))
    )
      return scope.checkout;
  });
}

export function scanSource(
  scan: Scan,
  checkout: () => { git: string; root: string } | undefined,
) {
  const requested = requestedPaths(scan);
  function absolutePath(path: string) {
    const resolved = safeSourcePath(scan.path, path);
    if (resolved?.isWellFormed()) return resolved;
  }
  let reader: ReturnType<typeof sourceReader>;
  function open() {
    if (!reader && requested) {
      const selected = checkout();
      if (selected)
        reader = sourceReader(
          selected,
          scan.path,
          scan.revision,
          requested.paths,
          scan.scopes,
          requested.legacyFiles,
        );
    }
    return reader;
  }
  let previous: string | undefined;
  let lines: string[] = [];
  function excerpt(locations: Location[]) {
    if (
      !requested ||
      !locations.length ||
      scan.revision === "unversioned" ||
      (scan.snapshot !== null && scan.snapshot !== cleanWorktreeDigest) ||
      scan.diff === "working_tree" ||
      (scan.mode === "diff" && scan.diff !== "commit" && scan.diff !== "range")
    )
      return null;
    const candidates = locations.filter(
      (location) =>
        typeof location.path === "string" &&
        Number.isSafeInteger(Number(location.startLine)) &&
        (typeof location.startLine === "bigint" ||
          typeof location.startLine === "number") &&
        absolutePath(location.path) !== undefined,
    );
    if (!candidates.length) return null;
    const source = open();
    if (!source) return null;
    candidates.sort((a, b) => priority(a.role) - priority(b.role));
    for (const location of candidates) {
      try {
        const id = source.blob(location.path);
        if (!id) continue;
        if (id !== previous) {
          lines = linesOf(source.read(id));
          previous = id;
        }
        const result = numbered(lines, location);
        if (result !== null) return result;
      } catch {
        // A missing local object need not hide another cited location.
      }
    }
    return null;
  }
  return {
    absolutePath,
    committedSelection: () => open()?.committedSelection(),
    excerpt(locations: Location[]) {
      try {
        return excerpt(locations);
      } catch {
        return null;
      }
    },
  };
}
