import { statSync } from "node:fs";
import type { DatabaseSync } from "node:sqlite";
import { historicalTime } from "./completion-time.ts";
import { filesystemId, type gitGeneration } from "./git-generation.ts";

type Identity = NonNullable<ReturnType<typeof gitGeneration>>;
type Volumes = NonNullable<Identity["volumes"]>;

function existed(created: number, timestamp: unknown) {
  const time = historicalTime(timestamp);
  return time !== null && created <= time.second + Number("0." + time.fraction);
}

// A repository can have several v2 fingerprints, one per mount. Recreate
// them from the live Git directories and the saved devices, never from the
// checkout path alone. A restored volume can preserve directory birth times.
export function macAliases(database: DatabaseSync, volumes: Volumes) {
  const rows = database.prepare(`
    SELECT coalesce(s.repository_generation,t.repository_identity) AS generation,
      s.target_device,s.created_at
    FROM scans s JOIN security_targets t ON t.id=s.target_id
    WHERE coalesce(s.repository_generation,t.repository_identity) GLOB 'repository_sha256_*'`);
  rows.setReadBigInts(true);
  const aliases = new Set(volumes.prior());
  const excluded = new Set<string>();
  const recorded = new Set<string>();
  const devices = new Set<bigint>();
  for (const row of rows.iterate()) {
    recorded.add(String(row.generation));
    if (!existed(volumes.created, row.created_at))
      excluded.add(String(row.generation));
    const device = row.target_device;
    if (typeof device !== "bigint" || devices.has(device)) continue;
    devices.add(device);
    for (const generation of volumes.prior(device)) aliases.add(generation);
  }
  for (const generation of aliases)
    if (!recorded.has(generation) || excluded.has(generation))
      aliases.delete(generation);
  return aliases;
}

// Upgrade one checkout at a time. An offline peer may have a different
// checkout volume, or unbound rows whose owner only it can authenticate.
export function macOwner(
  database: DatabaseSync,
  id: string,
  path: string,
  stored: string | null,
  live: Identity,
  register = false,
) {
  const volumes = live.volumes!;
  const { generation } = live;
  const owner = statSync(path, { bigint: true, throwIfNoEntry: false });
  if (!owner?.isDirectory()) return;
  const aliases = macAliases(database, volumes);
  const rows = database.prepare(`
    SELECT target_id,target_path,target_device,target_inode,target_volume_uuid,
      repository_generation,created_at,started_at,target_revision
    FROM scans WHERE target_id=? OR target_path=?`);
  rows.setReadBigInts(true);
  const history = rows.all(id, path);
  const historical = history.length > 0;
  const known = (digest: unknown) =>
    digest === generation ||
    (typeof digest === "string" && aliases.has(digest));
  if (
    (historical || !register) &&
    stored !== null &&
    !known(stored) &&
    stored !== live.legacy
  )
    return;
  const verified =
    known(stored) || history.some((row) => known(row.repository_generation));
  const device = filesystemId(owner.dev);
  const inode = filesystemId(owner.ino);
  let strict = true,
    recorded = false;
  for (const row of history) {
    const digest = row.repository_generation;
    if (
      row.target_id !== id ||
      row.target_path !== path ||
      (digest !== null && !known(digest))
    )
      return;
    if (!verified && !stored && row.target_revision !== "unversioned") {
      for (const timestamp of [row.started_at, row.created_at]) {
        const time = historicalTime(timestamp);
        if (
          !time ||
          !live.predates(
            BigInt(time.second) * 1_000_000_000n +
              BigInt(time.fraction.slice(0, 9).padEnd(9, "0")),
          )
        )
          return;
      }
    }
    if (
      (row.target_volume_uuid !== null &&
        row.target_volume_uuid !== volumes.target.uuid) ||
      !existed(
        Math.max(volumes.created, volumes.target.created),
        row.created_at,
      )
    )
      return;
    if (row.target_inode === null && row.target_device === null) {
      if (digest !== null && digest !== generation) return;
      strict = false;
      continue;
    }
    if (row.target_inode === null || row.target_device === null) return;
    recorded = true;
    if (row.target_inode !== inode) {
      if (
        live.relative === "." ||
        !verified ||
        (digest !== null && digest !== generation)
      )
        return;
      strict = false;
    }
    if (row.target_volume_uuid === null && row.target_device !== device) {
      // A pre-generation scan can use its original target's verified binding.
      if (
        !verified ||
        !volumes.shared ||
        typeof row.target_device !== "bigint" ||
        (digest !== null &&
          !volumes.prior(row.target_device).includes(String(digest)))
      )
        return;
    }
  }
  if (historical && stored !== null && !recorded) return;
  const upgrade =
    historical &&
    strict &&
    verified &&
    (aliases.has(stored ?? "") ||
      history.some(
        (row) =>
          row.target_volume_uuid === null ||
          aliases.has(String(row.repository_generation)),
      ));
  return {
    historical,
    generation,
    aliases,
    volume: volumes.target.uuid,
    upgrade: !upgrade
      ? undefined
      : () => {
          database
            .prepare(
              `UPDATE scans SET target_volume_uuid=?,
          repository_generation=CASE WHEN repository_generation IS NULL THEN NULL ELSE ? END
        WHERE target_id=? AND target_path=?`,
            )
            .run(volumes.target.uuid, generation, id, path);
          if (stored !== null && aliases.has(stored))
            database
              .prepare(
                "UPDATE security_targets SET repository_identity=? WHERE id=? AND repository_identity=?",
              )
              .run(generation, id, stored);
        },
  };
}
