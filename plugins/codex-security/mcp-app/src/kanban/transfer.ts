import { fork } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import * as sqlite from "node:sqlite";
import { Artifacts } from "./artifacts.ts";
import { writeArchive, withArchive } from "./archive.ts";
import { registerBoardSnapshot, transaction } from "./register.ts";
import { validBoardID } from "./schema.ts";
import { all, get, strings } from "./store-sql.ts";
import { endClaim, selectLease, type LeaseRecord } from "./store-claims.ts";

const checksum = "kanban-board-v1.sha256",
  suffix = "  board.sqlite\n";
export const validDigest = (s: unknown): s is string =>
  typeof s === "string" && s.length === 64 && /^[0-9a-f]+$/.test(s);

export function snapshotDB(path: string, readOnly = true) {
  const db = new sqlite.DatabaseSync(path, { readOnly });
  db.exec("PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF");
  return db;
}

export function snapshotContents(path: string) {
  const db = snapshotDB(path);
  try {
    const id = get<{ id: string }>(
      db,
      "SELECT id FROM boards WHERE (SELECT count(*) FROM boards)=1",
    )?.id;
    if (!id || !validBoardID(id))
      throw new Error("snapshot must contain exactly one valid board ID");
    if (
      get<{ quick_check: string }>(db, "PRAGMA quick_check")?.quick_check !==
      "ok"
    )
      throw new Error("invalid board database");
    const digests = strings(
      db,
      `
      SELECT json_extract(f.value,'$.digest') FROM revisions r, json_each(r.body,'$.files') f UNION
      SELECT json_extract(f.value,'$.digest') FROM revisions r, json_each(r.body,'$.reports') p, json_each(p.value,'$.files') f ORDER BY 1`,
    );
    if (!digests.every(validDigest))
      throw new Error("invalid attachment digest in board " + id);
    return { id, digests };
  } finally {
    db.close();
  }
}

// Run the SQLite copy separately so cancellation can interrupt a stalled
// backup even while SQLite is blocked in a native call.
export async function copySnapshotChild(src: string, dst: string) {
  const db = snapshotDB(src);
  try {
    if (sqlite.backup)
      await sqlite.backup(db, dst, {
        rate: 256,
        progress: ({ totalPages, remainingPages }) => {
          process.send?.(totalPages - remainingPages);
        },
      });
    else db.prepare("VACUUM INTO ?").run(dst); // Node 22.13–22.15
  } finally {
    db.close();
  }
}

async function copyLiveBoard(
  src: string,
  dst: string,
  entrypoint: string,
  signal?: AbortSignal,
) {
  signal?.throwIfAborted();
  await new Promise<void>((ok, fail) => {
    const child = fork(entrypoint, ["--snapshot-child", src, dst], {
      stdio: ["ignore", "ignore", "pipe", "ipc"],
      execArgv: entrypoint.endsWith(".ts")
        ? ["--experimental-strip-types"]
        : [],
    });
    let problem: unknown,
      best = -1,
      diagnostic = "";
    child.stderr!.setEncoding("utf8").on("data", (s) => {
      diagnostic += s;
    });
    const kill = (cause: unknown) => {
      problem ??= cause;
      child.kill("SIGKILL");
    };
    const cancel = () => kill(signal!.reason);
    const stall = setTimeout(
      () =>
        kill(
          new Error(
            "board backup made no progress for a minute; retry when writes are quieter",
          ),
        ),
      60000,
    );
    signal?.addEventListener("abort", cancel, { once: true });
    if (signal?.aborted) cancel();
    child.on("message", (n) => {
      if (typeof n === "number" && n > best) {
        best = n;
        stall.refresh();
      }
    });
    child.once("error", (e) => {
      problem ??= e;
    });
    child.once("close", (code) => {
      clearTimeout(stall);
      signal?.removeEventListener("abort", cancel);
      if (problem) fail(problem);
      else if (code !== 0)
        fail(new Error(diagnostic.trim() || "could not copy board snapshot"));
      else ok();
    });
  });
}

export async function exportBoard(
  dir: string,
  id: string,
  dest: string,
  entrypoint: string,
  signal?: AbortSignal,
) {
  if (!validBoardID(id))
    throw new Error("a 32-digit lowercase hex board ID is required");
  const stage = await mkdtemp(join(dirname(dest), ".kanban-export-"));
  try {
    const path = join(stage, "board.sqlite");
    await copyLiveBoard(
      join(dir, "boards", id + ".sqlite"),
      path,
      entrypoint,
      signal,
    );
    const contents = snapshotContents(path);
    if (contents.id !== id)
      throw new Error("board file contains a different board");
    const files = contents.digests.map((digest) => ({
      name: "files/" + digest,
      path: join(dir, "files", digest.slice(0, 2), digest),
      digest,
    }));
    await writeArchive(
      dest,
      [{ name: "board.sqlite", path }, ...files],
      checksum,
      (sums) => sums["board.sqlite"] + suffix,
      signal,
    );
  } finally {
    await rm(stage, { recursive: true, force: true });
  }
}

export function releaseSnapshotClaims(path: string) {
  const db = snapshotDB(path, false);
  try {
    db.exec("PRAGMA journal_mode=DELETE");
    transaction(db, () => {
      const now = Date.now() * 1000;
      for (const lease of all<LeaseRecord>(
        db,
        selectLease + " WHERE state='active'",
      ))
        endClaim(
          db,
          lease,
          "restored",
          "Worker claim released when this backup was restored.",
          now,
        );
    });
  } finally {
    db.close();
  }
}

export async function importBoard(
  dir: string,
  src: string,
  owner = "",
  signal?: AbortSignal,
) {
  const stage = await mkdtemp(join(dir, ".kanban-import-"));
  try {
    return await withArchive(
      src,
      async (archive) => {
        if (
          archive.files.get(checksum)?.uncompressedSize !==
          64 + suffix.length
        )
          throw new Error("not a version 1 Kanban board archive");
        const check = await archive.text(checksum);
        if (check.slice(64) !== suffix)
          throw new Error("invalid board checksum record");
        const path = join(stage, "board.sqlite");
        await archive.extract("board.sqlite", path, check.slice(0, 64));
        const { id, digests } = snapshotContents(path);
        if (
          archive.files.size !== 2 + digests.length ||
          !digests.every((d) => archive.files.has("files/" + d))
        )
          throw new Error("archive has missing or unexpected entries");
        releaseSnapshotClaims(path);
        await registerBoardSnapshot(dir, id, path, owner, async () => {
          const blobs = new Artifacts(join(dir, "files"));
          for (const d of digests)
            await blobs.put(d, archive.read("files/" + d), { signal });
        });
        return id;
      },
      signal,
    );
  } finally {
    await rm(stage, { recursive: true, force: true });
  }
}
