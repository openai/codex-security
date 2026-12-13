import { accessSync, constants, lstatSync, statSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { resolvedPathText } from "../helpers/helper-files";
import {
  protectedHostPathResolver,
  toolHeader,
} from "../helpers/inventory-git";
import { ancestors, sameFile } from "../helpers/inventory-paths";
import { databaseEncoding } from "./database";
import { linuxGitGeneration } from "./git-generation";
import { iterateRows } from "./sqlite-rows";

type Target = {
  id: string;
  path: string;
  root: string | null;
  identity: string | null;
};

// Python excludes the current checkout, historical checkout roots and their
// live ancestors from Git discovery. If the recorded boundaries are incomplete,
// leave discovery to Python instead of searching a potentially unsafe PATH.
function historyTools(
  database: DatabaseSync | undefined,
  targets: Target[],
  requested: string,
) {
  if (
    database
      ?.prepare(
        `SELECT 1 FROM workspaces
         WHERE target_path_unvalidated = 1 OR rejected_checkout_roots_json IS NOT NULL
            OR target_path NOT IN (SELECT current_path FROM security_targets)
         UNION ALL SELECT 1 FROM scans
         WHERE target_path NOT IN (SELECT current_path FROM security_targets) LIMIT 1`,
      )
      .get()
  )
    return;
  const paths = new Set([process.cwd(), requested]);
  const savedRoots = new Set<string>();
  for (const target of targets) {
    if (!target.root) return;
    paths.add(target.path);
    paths.add(target.root);
    savedRoots.add(target.root);
  }
  const roots = new Set<string>();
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
  const external = protectedHostPathResolver(process.cwd(), [...roots]);
  const stat = "/usr/bin/stat";
  if (!external(stat) || toolHeader(stat) !== "native") return;
  const configured = process.env.CODEX_SECURITY_GIT;
  const candidates =
    configured === undefined
      ? (process.env.PATH ?? "/bin:/usr/bin")
          .split(":")
          .map((dir) => (dir ? dir + "/git" : "git"))
      : [configured];
  for (const candidate of candidates) {
    if (resolve(candidate) !== candidate) return;
    if (!statSync(candidate, { throwIfNoEntry: false })?.isFile()) continue;
    accessSync(candidate, constants.X_OK);
    if (
      !external(candidate)?.isWellFormed() ||
      toolHeader(candidate) !== "native"
    )
      return;
    // Match Python's invocation spelling even when a PATH directory is a link.
    const git = join(resolvedPathText(dirname(candidate)), basename(candidate));
    if (!git.isWellFormed()) return;
    return { git, stat };
  }
}

export type RepositoryScope = {
  path: string;
  generation?: string;
  checkout?: { root: string; git: string };
  clause: string;
  values: string[];
};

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
    ? recordedTargets(
        database,
        new TextDecoder(databaseEncoding(database), {
          fatal: true,
          ignoreBOM: true,
        }),
      )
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

export function matchesScanOwners(
  database: DatabaseSync,
  targetId: string,
  path: string,
  generation: string | null,
) {
  const owner = statSync(path, { bigint: true });
  if (owner.dev >= 1n << 63n || owner.ino >= 1n << 63n) return false;
  return !database
    .prepare(
      `SELECT 1 FROM scans
     WHERE (target_id = ? OR target_path = ?)
       AND (target_device IS NOT ? OR target_inode IS NOT ? OR repository_generation IS NOT ?)
     LIMIT 1`,
    )
    .get(targetId, path, owner.dev, owner.ino, generation);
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
      let path = requested;
      let target = targetAt(path);
      if (!statSync(path, { throwIfNoEntry: false })) {
        // A deleted worktree keeps only its own history, never its siblings'.
        return target
          ? { path, clause: "scans.target_id = ?", values: [target.id] }
          : { path, clause: "0", values: [] };
      }

      const tools = byPath.has(path)
        ? (recordedTools ??= historyTools(database, targets, path))
        : historyTools(database, targets, path);
      if (!tools) return;
      const inspect = (selected: string) =>
        linuxGitGeneration(selected, tools.git, tools.stat);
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

      if (target && target.identity !== live.generation) return;
      if (
        !matchesScanOwners(
          database,
          target?.id ?? "",
          target?.path ?? path,
          live.generation,
        )
      )
        return;
      return {
        path,
        generation: live.generation,
        checkout: { root: live.root, git: tools.git },
        clause: "scans.repository_generation = ?",
        values: [live.generation],
      };
    } catch (error) {
      if (error instanceof Error && "syscall" in error) return;
      throw error;
    }
  };
}
