import { lstatSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { resolvedPathText } from "../helpers/helper-files";
import { ancestors, sameFile } from "../helpers/inventory-paths";
import { iterateRows } from "./sqlite-rows";
import { databaseDecoder } from "./database";
import { filesystemId, gitGeneration, repositoryTools } from "./git-generation";
import { historyPredates } from "./repository-migrations";

type Target = {
  id: string;
  path: string;
  root: string | null;
  identity: string | null;
};

// A previously rejected checkout may remain on PATH even after its .git
// directory has moved. Never infer a missing boundary from today's checkout.
export function recordedCheckoutRoots(
  database: DatabaseSync,
  targets = recordedTargets(database, databaseDecoder(database)),
) {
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

// Only discover Git on PATH when every historical checkout boundary is known.
function historyTools(
  database: DatabaseSync | undefined,
  targets: Target[],
  requested: string,
) {
  const configured = process.env.CODEX_SECURITY_GIT;
  const savedRoots =
    database && configured === undefined
      ? recordedCheckoutRoots(database, targets)
      : new Set<string>();
  if (!savedRoots) return;
  const paths = new Set([process.cwd(), requested, ...savedRoots]);
  if (configured === undefined)
    for (const target of targets) paths.add(target.path);
  const roots = new Set<string>();
  // Explicit Git may still be used when historical boundaries are missing.
  // Never trust a tool inside a known checkout, even on a cached lookup
  // originally prepared for a different target.
  if (configured !== undefined) {
    for (const target of targets) {
      roots.add(target.path);
      if (target.root) roots.add(target.root);
    }
  }
  for (const path of paths) {
    if (resolve(path) !== path) return;
    for (const spelling of new Set([path, resolvedPathText(path, false)])) {
      if (!spelling.isWellFormed()) return;
      const parents = [...ancestors(spelling)];
      if (
        !statSync(spelling, { throwIfNoEntry: false })?.isDirectory() &&
        !parents.some((parent) => savedRoots.has(parent))
      )
        return;
      roots.add(spelling);
      for (const parent of parents) {
        if (lstatSync(join(parent, ".git"), { throwIfNoEntry: false })) {
          roots.add(parent);
          const canonical = resolvedPathText(parent);
          if (!canonical.isWellFormed()) return;
          roots.add(canonical);
        }
      }
    }
  }
  return repositoryTools(roots, true);
}

export type RepositoryScope = {
  path: string;
  generation?: string;
  targetId?: string;
  checkout?: { root: string; git: string; relative: string };
  clause: string;
  values: string[];
};

// A verified checkout includes older, unversioned scans only for its
// own target. They never authorize reading another worktree's history.
export function scanFilter(generation?: string | null, targetId?: string) {
  const clauses: string[] = [];
  const values: string[] = [];
  if (generation) {
    clauses.push("scans.repository_generation = ?");
    values.push(generation);
  }
  if (targetId) {
    clauses.push(
      "(scans.repository_generation IS NULL AND scans.target_id = ?)",
    );
    values.push(targetId);
  }
  return {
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

// Standalone inspection has no database. Workspace operations must also
// exclude checkout boundaries recorded by every earlier scan.
export function setupTools(requested: string, database?: DatabaseSync) {
  const targets = database
    ? recordedTargets(database, databaseDecoder(database))
    : [];
  try {
    const tools = historyTools(database, targets, requested);
    return (
      tools && {
        ...tools,
        target: targets.find(({ path }) => path === requested),
      }
    );
  } catch (error) {
    if (error instanceof Error && "syscall" in error) return;
    throw error;
  }
}

// A target's current checkout and historical rows must agree. Missing owner
// pairs are possible on early scans. Partial pairs are always invalid.
export function repositoryOwner(
  database: DatabaseSync,
  targetId: string,
  path: string,
  stored: string | null,
  live: ReturnType<typeof gitGeneration>,
  registering = false,
) {
  const owner = statSync(path, { bigint: true });
  if (!owner.isDirectory()) return;
  const rows =
    database.prepare(`SELECT target_device,target_inode,target_revision,
    repository_generation,started_at,created_at FROM scans WHERE target_id=? OR target_path=?`);
  rows.setReadBigInts(true);
  let historical = false,
    recorded = false,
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
    if (
      !stored &&
      live &&
      row.target_revision !== "unversioned" &&
      !historyPredates(live, [row.started_at, row.created_at])
    )
      predates = false;
    if (row.target_device === null && row.target_inode === null) continue;
    if (row.target_device === null || row.target_inode === null) return;
    recorded = true;
    // Linux device numbers may change across remounts. A verified Git
    // generation also allows a component directory to be recreated.
    if (
      row.target_inode !== filesystemId(owner.ino) ||
      (process.platform !== "linux" &&
        row.target_device !== filesystemId(owner.dev))
    )
      mismatch = true;
  }
  if (historical || !registering) {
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

export function repositoryScopeReader(
  database: DatabaseSync,
  decoder: TextDecoder,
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
          return;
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
      const selected = target?.path ?? path;
      if (
        !target?.identity &&
        ![...ancestors(resolvedPathText(selected, false))].some((parent) =>
          lstatSync(join(parent, ".git"), { throwIfNoEntry: false }),
        )
      ) {
        if (!target) return { path, clause: "0", values: [] };
        if (!repositoryOwner(database, target.id, target.path, null, undefined))
          return;
        return { path, targetId: target.id, ...scanFilter(null, target.id) };
      }
      const canonical = resolvedPathText(selected, false);
      const tools =
        byPath.has(canonical) && process.env.CODEX_SECURITY_GIT === undefined
          ? (recordedTools ??= historyTools(database, targets, canonical))
          : historyTools(database, targets, canonical);
      if (!tools) {
        // A plain directory may have become a repository after its scans.
        // Legacy records without checkout boundaries cannot authorize Git
        // discovery. Retain only the exact directory's unversioned history.
        if (!target || target.identity !== null || target.root !== null) return;
        const owner = statSync(target.path, { bigint: true });
        if (!owner.isDirectory()) return;
        const rows = database.prepare(`
          SELECT target_id, target_revision, repository_generation, target_device, target_inode
          FROM scans WHERE target_id=? OR target_path=?`);
        rows.setReadBigInts(true);
        let found = false;
        for (const row of iterateRows(rows, [target.id, target.path])) {
          if (
            row.target_id !== target.id ||
            row.target_revision !== "unversioned" ||
            row.repository_generation !== null ||
            row.target_device !== filesystemId(owner.dev) ||
            row.target_inode !== filesystemId(owner.ino)
          )
            return;
          found = true;
        }
        if (!found) return;
        return { path, targetId: target.id, ...scanFilter(null, target.id) };
      }
      const inspect = (selected: string) =>
        gitGeneration(selected, tools.git, tools.stat);
      let live = inspect(target?.path ?? path);
      if (!live) return;
      // A component with its own history, even in a sibling worktree, wins
      // over the enclosing checkout.
      if (
        !target &&
        live.relative !== "." &&
        !database
          .prepare(
            "SELECT 1 FROM scans WHERE repository_generation = ? LIMIT 1",
          )
          .get(live.generation)
      ) {
        path = live.root;
        target = targetAt(path);
        live = inspect(target?.path ?? path);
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
      return {
        path,
        generation,
        checkout: { root: live.root, git: tools.git, relative: live.relative },
        targetId: target?.id,
        ...scanFilter(generation, target?.id),
      };
    } catch (error) {
      if (error instanceof Error && "syscall" in error) return;
      throw error;
    }
  };
}
