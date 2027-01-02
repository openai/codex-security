import { statSync } from "node:fs";
import { resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { resolvedPathText } from "../helpers/helper-files";
import { ancestors, sameFile } from "../helpers/inventory-paths";
import { iterateRows } from "./sqlite-rows";
import { databaseDecoder } from "./database";
import {
  checkoutBoundaries,
  enclosingCheckouts,
  filesystemId,
  gitGeneration,
  repositoryTools,
  sameDevice,
} from "./git-generation";
import { macAliases, macOwner } from "./mac-history";
import { predatesHistory } from "./completion-time";
import { legacyTargetPath, stableTargetId } from "./repository-migrations";
import { canonicalScanRoot } from "./state-path";

type Target = {
  id: string;
  path: string;
  root: string | null;
  identity: string | null;
};

// A previously rejected checkout may remain on PATH even after its .git
// directory has moved. Never infer a missing boundary from today's checkout.
function rejectedCheckoutRoots(database: DatabaseSync) {
  const roots = new Set<string>();
  for (const row of iterateRows(
    database.prepare(
      `SELECT rejected_checkout_roots_json AS rejected FROM workspaces WHERE
       rejected_checkout_roots_json IS NOT NULL OR (target_path IS NOT NULL AND target_path_unvalidated=1 AND target_id IS NULL)`,
    ),
  )) {
    if (typeof row.rejected !== "string") return;
    let excluded: unknown;
    try {
      excluded = JSON.parse(row.rejected);
    } catch {
      return;
    }
    if (!Array.isArray(excluded) || !excluded.length) return;
    for (const path of excluded) {
      if (
        typeof path !== "string" ||
        resolve(path) !== path ||
        !path.isWellFormed() ||
        path.includes("\0")
      )
        return;
      roots.add(path);
    }
  }
  return roots;
}

export function recordedCheckoutRoots(
  database: DatabaseSync,
  targets = recordedTargets(database, databaseDecoder(database)),
) {
  const roots = rejectedCheckoutRoots(database);
  if (!roots) return;
  if (
    database
      .prepare(
        `SELECT 1 FROM workspaces
         WHERE target_path_unvalidated=0 AND target_path IS NOT NULL AND target_path NOT IN (SELECT current_path FROM security_targets)
         UNION ALL SELECT 1 FROM scans WHERE target_path IS NOT NULL AND target_path NOT IN (SELECT current_path FROM security_targets) LIMIT 1`,
      )
      .get()
  )
    return;
  for (const target of targets) {
    if (
      !target.root ||
      resolve(target.root) !== target.root ||
      target.root.includes("\0")
    )
      return;
    roots.add(target.root);
  }
  return roots;
}

// Without a complete set of historical checkout boundaries, do not search
// arbitrary PATH entries. A system installation can still verify Git owners.
function historyTools(
  database: DatabaseSync | undefined,
  targets: Target[],
  requested: string,
) {
  const configured = process.env.CODEX_SECURITY_GIT;
  if (configured === "") return;
  let systemOnly =
    configured === undefined && targets.some((target) => target.root === null);
  const savedRoots = !database
    ? new Set<string>()
    : configured === undefined
      ? recordedCheckoutRoots(
          database,
          targets.filter((target) => target.root !== null),
        )
      : rejectedCheckoutRoots(database);
  if (!savedRoots) return;
  if (systemOnly) {
    for (const target of targets) {
      if (target.root === null) savedRoots.add(target.path);
    }
  }
  // Resolve saved roots before checking missing paths beneath them.
  const paths = new Set(configured === undefined ? savedRoots : []);
  const roots = new Set(savedRoots);
  // Explicit Git may still be used when historical boundaries are missing.
  // Never trust a tool inside a known checkout, even on a cached lookup
  // originally prepared for a different target.
  for (const target of targets) {
    if (configured === undefined) paths.add(target.path);
    else {
      roots.add(target.path);
      if (target.root) roots.add(target.root);
    }
  }
  paths.add(requested);
  for (const path of paths) {
    if (resolve(path) !== path) return;
    try {
      // A file may now block a saved path below a checkout root.
      const canonical = canonicalScanRoot(path, true);
      if (configured === undefined && savedRoots.has(path))
        savedRoots.add(canonical);
      for (const spelling of new Set([path, canonical])) {
        if (!spelling.isWellFormed()) return;
        if (
          !statSync(spelling, { throwIfNoEntry: false })?.isDirectory() &&
          ![...ancestors(spelling)].some((parent) => savedRoots.has(parent))
        )
          return;
        for (const root of checkoutBoundaries(spelling)) {
          if (!root.isWellFormed()) return;
          roots.add(root);
        }
      }
    } catch (error) {
      if (path === requested || !(error instanceof Error && "syscall" in error))
        throw error;
      // The boundaries of a checkout that can no longer be read are unknown.
      systemOnly = true;
    }
  }
  return repositoryTools(roots, true, systemOnly);
}

export type RepositoryScope = {
  path: string;
  generation?: string;
  aliases?: Set<string>;
  volume?: string;
  targetId?: string;
  checkout?: { root: string; git: string; relative: string };
  clause: string;
  values: string[];
};

export function matchesGeneration(
  scope: { generation?: string | null; aliases?: Set<string> },
  generation: unknown,
) {
  return (
    scope.generation === generation ||
    (typeof generation === "string" && !!scope.aliases?.has(generation))
  );
}

// A verified checkout includes older, unversioned scans only for its
// own target. They never authorize reading another worktree's history.
export function scanFilter(
  generation?: string | null,
  targetId?: string,
  aliases?: Set<string>,
) {
  const clauses: string[] = [];
  const values: string[] = [];
  if (generation) {
    values.push(generation, ...(aliases ?? []));
    clauses.push(
      "scans.repository_generation IN (" +
        values.map(() => "?").join(",") +
        ")",
    );
  }
  if (targetId) {
    clauses.push(
      "(scans.repository_generation IS NULL AND scans.target_id = ?)",
    );
    values.push(targetId);
  }
  return {
    ...(generation && aliases?.size ? { generation, aliases } : {}),
    clause: clauses.length ? "(" + clauses.join(" OR ") + ")" : "0",
    values,
  };
}

export function repositoryScope(
  database: DatabaseSync,
  requested: string,
  decoder: TextDecoder,
): RepositoryScope | undefined {
  return repositoryScopeReader(database, decoder)(requested);
}

// Before migration 67, a Git scan could record only its own target and
// revision. Never borrow a sibling's generation for such a scan. Callers
// also verify the saved directory identity and HEAD.
export function scanCheckoutScope(
  database: DatabaseSync,
  path: string,
  targetId: unknown,
  generation: unknown,
  decoder = databaseDecoder(database),
) {
  const scope = repositoryScope(database, path, decoder);
  if (!scope?.checkout) return;
  if (generation === null) {
    if (!scope.targetId || scope.targetId !== targetId || scope.path !== path)
      return;
  } else if (!generation || !matchesGeneration(scope, generation)) return;
  return scope;
}

function recordedTargets(database: DatabaseSync, decoder: TextDecoder) {
  const targets: Target[] = [];
  for (const row of iterateRows(
    database.prepare(
      `SELECT CAST(id AS BLOB) AS id,
      CAST(current_path AS BLOB) AS path, CAST(git_checkout_root AS BLOB) AS root,
      CAST(repository_identity AS BLOB) AS identity FROM security_targets`,
    ),
  )) {
    const decode = (field: string) => decoder.decode(row[field] as Uint8Array);
    targets.push({
      id: decode("id"),
      path: decode("path"),
      root: row.root === null ? null : decode("root"),
      identity: row.identity === null ? null : decode("identity"),
    });
  }

  return targets;
}

// A Python draft could retain the submitted path while hashing its pathlib
// spelling. Only repair that mismatch before the first scan. Never infer a
// binding from an ID alone or collapse a parent across a symlink.
function protectDraftTarget(
  database: DatabaseSync,
  targets: Target[],
  requested: string,
) {
  const id = stableTargetId(requested);
  const index = targets.findIndex((entry) => entry.id === id);
  const target = targets[index];
  if (!target?.identity || legacyTargetPath(target.path) !== requested) return;
  const draft = database
    .prepare(
      `
      SELECT 1 FROM workspaces WHERE target_id=$id AND target_path=$stored
        AND NOT EXISTS (SELECT 1 FROM scans
          WHERE target_id=$id OR target_path IN ($stored,$requested)
            OR workspace_id IN (SELECT id FROM workspaces WHERE target_id=$id))
        AND NOT EXISTS (SELECT 1 FROM workspaces
          WHERE (target_id=$id OR target_path IN ($stored,$requested))
            AND (target_id IS NOT $id OR target_path IS NOT $stored OR submitted
              OR target_path_unvalidated OR active_scan_id IS NOT NULL))
      LIMIT 1
    `,
    )
    .get({ id, stored: target.path, requested });
  if (!draft) return;
  // Protect the canonical directory during Git lookup, but keep the original
  // binding for the writer's comparison under the registration lock.
  targets[index] = { ...target, path: requested };
  return target;
}

// Standalone inspection has no database. Workspace operations must also
// exclude checkout boundaries recorded by every earlier scan.
export function setupTools(requested: string, database?: DatabaseSync) {
  const targets = database
    ? recordedTargets(database, databaseDecoder(database))
    : [];
  const target =
    targets.find(({ path }) => path === requested) ??
    (database && protectDraftTarget(database, targets, requested));
  let tools;
  try {
    tools = historyTools(database, targets, requested);
  } catch (error) {
    if (!(error instanceof Error && "syscall" in error)) throw error;
  }
  // Inspection still needs the original target binding when Git is unavailable.
  return {
    git: tools?.git ?? "",
    stat: tools?.stat,
    target,
  };
}

/** Inspect a checkout with the complete volume serials in its saved history. */
export function liveGeneration(
  database: DatabaseSync,
  path: string,
  { git, stat }: { git: string; stat: string | undefined },
) {
  let serials: (bigint | string)[] = [];
  if (process.platform === "win32") {
    // Serials above SQLite's integer range are text, which sorts after integers.
    const rows = database.prepare(
      "SELECT DISTINCT target_device AS serial FROM scans WHERE target_device>0xffffffff",
    );
    rows.setReadBigInts(true);
    serials = rows.all().map((row) => row.serial as bigint | string);
  }
  return gitGeneration(path, git, stat, true, serials);
}

// A target's current checkout and historical rows must agree. Missing owner
// pairs are possible on early scans. Partial pairs are always invalid.
export function repositoryOwner(
  database: DatabaseSync,
  targetId: string,
  path: string,
  stored: string | null,
  live: ReturnType<typeof gitGeneration>,
  purpose: "history" | "register" | { localOnly: Target } = "history",
) {
  const local = typeof purpose === "object" ? purpose.localOnly : undefined;
  if (live?.volumes && !local)
    return macOwner(
      database,
      targetId,
      path,
      stored,
      live,
      purpose === "register",
    );
  const owner = statSync(path, { bigint: true });
  if (!owner.isDirectory()) return;
  const device = filesystemId(owner.dev);
  const inode = filesystemId(owner.ino);
  const rows =
    database.prepare(`SELECT target_id,target_device,target_inode,target_revision,
    repository_generation,started_at,created_at FROM scans WHERE target_id=? OR target_path=?`);
  rows.setReadBigInts(true);
  let historical = false,
    recorded = false,
    missingOwner = false,
    mismatch = false,
    predates = true;
  let generation: string | null = null;
  for (const row of iterateRows(rows, [targetId, path])) {
    historical = true;
    const current = row.repository_generation;
    if (current !== null) {
      if (
        !live ||
        (current !== live.generation && current !== live.previous) ||
        (generation !== null && generation !== current)
      )
        return;
      generation = current;
    }
    // Without Git, only this directory’s own unversioned scans qualify.
    // A replaced checkout can reuse the inode. Check each saved timestamp.
    if (
      local &&
      (row.target_id !== targetId ||
        row.target_revision !== "unversioned" ||
        !sameDevice(row.target_device, device) ||
        row.target_inode !== inode ||
        (local.root !== null &&
          !predatesHistory(
            (time) => owner.birthtimeNs > 0n && owner.birthtimeNs <= time,
            [row.started_at],
          )))
    )
      return;
    if (
      !stored &&
      live &&
      row.target_revision !== "unversioned" &&
      !predatesHistory(live.predates, [row.started_at, row.created_at])
    )
      predates = false;
    if (row.target_device === null && row.target_inode === null) {
      missingOwner = true;
      continue;
    }
    if (row.target_device === null || row.target_inode === null) return;
    recorded = true;
    // Linux device numbers may change across remounts. A verified Git
    // generation also allows a component directory to be recreated.
    if (
      row.target_inode !== inode ||
      (process.platform !== "linux" && !sameDevice(row.target_device, device))
    )
      mismatch = true;
  }
  if (!historical && local) return;
  if (historical || purpose !== "register") {
    if (stored !== null) {
      if (!live || (historical && !recorded)) return;
      const known = [live.generation, live.legacy, live.previous].includes(
        stored,
      );
      const upgraded =
        process.platform === "linux" &&
        generation === live.generation &&
        /^repository_sha256_[0-9a-f]{64}$/u.test(stored);
      if (!known && !upgraded) return;
    }
    if (
      mismatch &&
      (!live || live.relative === "." || (!stored && !generation))
    )
      return;
    if (!stored && !generation && !predates) return;
  }
  if (!live) return { historical, generation: null };
  // A macOS checkout without a volume UUID may have been offline during migration. Authenticate
  // its old digest only with the same strict owner evidence as migration 84.
  if (
    process.platform === "darwin" &&
    live.previous !== live.generation &&
    (stored === live.previous || generation === live.previous) &&
    (mismatch || missingOwner)
  )
    return;
  // Keep a surviving older bucket visible until the migration has verified
  // the device and inode evidence for upgrading every linked worktree.
  const previous = database
    .prepare(
      `SELECT 1 FROM security_targets WHERE repository_identity=?
    UNION ALL SELECT 1 FROM scans WHERE repository_generation=? LIMIT 1`,
    )
    .get(live.previous, live.previous);
  return { historical, generation: previous ? live.previous : live.generation };
}

function hasComponentHistory(
  database: DatabaseSync,
  live: NonNullable<ReturnType<typeof gitGeneration>>,
) {
  const scope = scanFilter(
    live.generation,
    undefined,
    live.volumes
      ? macAliases(database, live.volumes)
      : new Set([live.previous]),
  );
  return database
    .prepare("SELECT 1 FROM scans WHERE " + scope.clause + " LIMIT 1")
    .get(...scope.values);
}

export function repositoryScopeReader(
  database: DatabaseSync,
  decoder: TextDecoder,
  purpose: "history" | "scan-list" = "history",
) {
  const targets = recordedTargets(database, decoder);
  const byPath = new Map(targets.map((target) => [target.path, target]));
  function targetAt(path: string) {
    const canonical = resolvedPathText(path, false);
    return (
      byPath.get(path) ??
      byPath.get(canonical) ??
      targets.find((t) => sameFile(t.path, path))
    );
  }
  // Discovery already protects every recorded path. Reuse those tools only
  // within this snapshot, and only for exact recorded paths.
  let recordedTools: ReturnType<typeof historyTools>;
  return (requested: string): RepositoryScope | undefined => {
    // A nonexistent path or a stale unversioned alias has no matching scans.
    // Other history operations must still reject these as invalid targets.
    const noMatch = () =>
      purpose === "scan-list"
        ? { path: requested, ...scanFilter() }
        : undefined;
    try {
      if (process.platform !== "win32") {
        const parts = requested.split("/");
        const parent = parts.lastIndexOf("..");
        if (
          parent >= 0 &&
          !statSync(parts.slice(0, parent + 1).join("/"), {
            throwIfNoEntry: false,
          })?.isDirectory()
        )
          return noMatch();
      }
      let path = requested;
      let target = targetAt(path);
      if (!statSync(path, { throwIfNoEntry: false })) {
        // A deleted worktree keeps only its own history, never its siblings'.
        return target
          ? {
              path,
              targetId: target.id,
              clause: "scans.target_id = ?",
              values: [target.id],
            }
          : { path, clause: "0", values: [] };
      }

      // Unversioned targets have no generation. Keep each saved alias separate
      // and only trust a live directory that still has its recorded owner.
      const canonical = resolvedPathText(target?.path ?? path, false);
      const hasGit =
        target?.identity != null || !enclosingCheckouts(canonical).next().done;
      // Old Git scans can predate both identity and checkout-root columns.
      // Distinguish those from plain directories that gained Git later.
      const unbound =
        target?.root === null &&
        target.identity === null &&
        process.env.CODEX_SECURITY_GIT === undefined &&
        !database
          .prepare(
            `SELECT 1 FROM scans WHERE target_id=?
          AND target_device IS NOT NULL AND target_inode IS NOT NULL
          AND length(target_revision) IN (40, 64)
          AND target_revision NOT GLOB '*[^a-f0-9]*' LIMIT 1`,
          )
          .get(target.id);
      const tools =
        !hasGit || unbound
          ? undefined
          : byPath.has(canonical) &&
              process.env.CODEX_SECURITY_GIT === undefined
            ? (recordedTools ??= historyTools(database, targets, canonical))
            : historyTools(database, targets, canonical);
      // Registration accepts a checkout that Git cannot identify if its
      // directory still matches. Read those scans back the same way.
      let live = tools && liveGeneration(database, target?.path ?? path, tools);
      if (!tools || !live) {
        if (hasGit && (!target || target.identity !== null)) return;
        if (!target) return { path, ...scanFilter() };
        if (
          !repositoryOwner(
            database,
            target.id,
            target.path,
            null,
            undefined,
            hasGit ? { localOnly: target } : "history",
          )
        )
          return hasGit ? undefined : noMatch();
        return { path, targetId: target.id, ...scanFilter(null, target.id) };
      }
      // A component with its own history, even in a sibling worktree, wins
      // over the enclosing checkout.
      if (
        !target &&
        live.relative !== "." &&
        !hasComponentHistory(database, live)
      ) {
        path = live.root;
        target = targetAt(path);
        live = liveGeneration(database, target?.path ?? path, tools);
        if (!live) return;
      }

      const owner = repositoryOwner(
        database,
        target?.id ?? "",
        target?.path ?? path,
        target?.identity ?? null,
        live,
      );
      if (!owner?.generation) return;
      const { generation } = owner;
      const aliases = "aliases" in owner ? owner.aliases : undefined;
      return {
        path,
        generation,
        aliases,
        volume: live.volumes?.target.uuid,
        checkout: { root: live.root, git: tools.git, relative: live.relative },
        targetId: target?.id,
        ...scanFilter(generation, target?.id, aliases),
      };
    } catch (error) {
      if (error instanceof Error && "syscall" in error) return;
      throw error;
    }
  };
}
