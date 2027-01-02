import {
  closeSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import { withArchive, writeArchive } from "./archive.ts";
import { transaction } from "./register.ts";
import { syncFolder, validBoardID } from "./schema.ts";
import { Store } from "./store.ts";
import { all, get, run, strings } from "./store-sql.ts";
import {
  releaseSnapshotClaims,
  snapshotContents,
  snapshotDB,
  validDigest,
} from "./transfer.ts";
import type { Member } from "./types.ts";

const fence = ".instance-restore-pending",
  memberships = "recovery-members.json",
  manifest = "kanban-instance-v1.json";
const stat = (path: string) => lstatSync(path, { throwIfNoEntry: false });
function instanceFile(name: string) {
  if (name === "catalog.sqlite") return true;
  if (name.startsWith("boards/"))
    return name.endsWith(".sqlite") && validBoardID(name.slice(7, -7));
  const parts = name.split("/");
  return (
    parts.length === 3 &&
    parts[0] === "files" &&
    validDigest(parts[2]) &&
    parts[1] === parts[2].slice(0, 2)
  );
}
function requireCold(path: string) {
  if (["-journal", "-wal", "-shm"].some((ext) => stat(path + ext)))
    throw new Error(
      "SQLite sidecar for " +
        basename(path) +
        " exists. Recover it through SQLite and shut down cleanly before backup.",
    );
}

function inventory(dir: string, idleOnly: boolean, signal?: AbortSignal) {
  if (stat(join(dir, fence)))
    throw new Error("instance recovery has not finished");
  const catalog = join(dir, "catalog.sqlite");
  requireCold(catalog);
  const db = snapshotDB(catalog);
  let boards: string[];
  try {
    if (
      get<{ quick_check: string }>(db, "PRAGMA quick_check")?.quick_check !==
        "ok" ||
      get(db, "PRAGMA foreign_key_check")
    )
      throw new Error("invalid instance catalog");
    boards = strings(db, "SELECT id FROM registry ORDER BY id");
  } finally {
    db.close();
  }
  const files = ["catalog.sqlite"];
  for (const id of boards) {
    signal?.throwIfAborted();
    if (!validBoardID(id)) throw new Error("invalid board ID in catalog");
    const name = "boards/" + id + ".sqlite",
      path = join(dir, name);
    requireCold(path);
    if (idleOnly) {
      const board = snapshotDB(path);
      try {
        if (
          get(
            board,
            "SELECT 1 FROM claims WHERE state='active' AND deadline>?",
            Date.now() * 1000,
          )
        )
          throw new Error("active claim; retry backup when workers are idle");
      } finally {
        board.close();
      }
    }
    const contents = snapshotContents(path);
    if (contents.id !== id)
      throw new Error("board file does not match catalog");
    if (
      contents.digests.some(
        (d) => !stat(join(dir, "files", d.slice(0, 2), d))?.isFile(),
      )
    )
      throw new Error("board " + id + " has a missing attachment");
    files.push(name);
  }
  const root = join(dir, "files");
  if (stat(root))
    for (const shard of readdirSync(root, { withFileTypes: true })) {
      if (shard.isDirectory() && shard.name === ".tmp") continue;
      if (!shard.isDirectory() || shard.name.length !== 2)
        throw new Error("unexpected file store entry");
      for (const file of readdirSync(join(root, shard.name), {
        withFileTypes: true,
      })) {
        const name = ["files", shard.name, file.name].join("/");
        if (!file.isFile() || !instanceFile(name))
          throw new Error("unexpected file store entry");
        files.push(name);
      }
    }
  return { boards, files };
}

// The caller holds the exclusive instance lock for every maintenance operation.
export async function backupInstance(
  dir: string,
  dest: string,
  idleOnly = false,
  signal?: AbortSignal,
) {
  const { files } = inventory(dir, idleOnly, signal);
  await writeArchive(
    dest,
    files.map((name) => ({
      name,
      path: join(dir, name),
      digest: name.startsWith("files/") ? basename(name) : undefined,
    })),
    manifest,
    (sums) => JSON.stringify(sums) + "\n",
    signal,
  );
}

function durableWrite(path: string, data: string) {
  const fd = openSync(path, "wx", 0o600);
  try {
    writeFileSync(fd, data);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  syncFolder(dirname(path));
}
function isObject(data: unknown): data is Record<string, unknown> {
  return data !== null && typeof data === "object" && !Array.isArray(data);
}

export async function restoreInstance(
  dir: string,
  source: string,
  signal?: AbortSignal,
) {
  if (
    readdirSync(dir).some(
      (n) => n !== "server-lock.sqlite" && n !== "server-lock.sqlite-journal",
    )
  )
    throw new Error(
      "instance restore requires a fresh empty destination directory",
    );
  const stage = mkdtempSync(join(dir, ".instance-restore-"));
  try {
    await withArchive(
      source,
      async (archive) => {
        if (
          !archive.files.has(manifest) ||
          !archive.files.has("catalog.sqlite")
        )
          throw new Error("not a version 1 instance backup");
        const sums: unknown = JSON.parse(await archive.text(manifest));
        if (
          !isObject(sums) ||
          Object.keys(sums).length !== archive.files.size - 1
        )
          throw new Error("incomplete instance backup");
        for (const name of archive.files.keys()) {
          if (name === manifest) continue;
          if (!instanceFile(name))
            throw new Error("unexpected instance backup entry");
          const digest = sums[name];
          if (
            !validDigest(digest) ||
            (name.startsWith("files/") && digest !== basename(name))
          )
            throw new Error("invalid checksum in instance manifest");
          const path = join(stage, name);
          mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
          await archive.extract(name, path, digest);
        }
        const { boards, files } = inventory(stage, false, signal);
        if (files.length !== Object.keys(sums).length)
          throw new Error("backup contains a board not present in the catalog");
        const members: Record<string, Member[]> = {};
        const store = new Store(stage);
        try {
          store.db.exec("UPDATE worker_grants SET revoked=1");
          for (const id of boards) {
            members[id] = all<Member>(
              store.db,
              "SELECT employee AS employee_id,role FROM members WHERE board=? ORDER BY employee",
              id,
            );
            releaseSnapshotClaims(join(stage, "boards", id + ".sqlite"));
          }
        } finally {
          store.close();
        }
        mkdirSync(join(stage, "files"), { recursive: true, mode: 0o700 });
        for (const name of ["boards", "files"]) syncFolder(join(stage, name));
        durableWrite(
          join(stage, memberships),
          JSON.stringify(members, null, 2) + "\n",
        );
        signal?.throwIfAborted();
        // Never expose restored permissions until the operator approves them.
        durableWrite(
          join(dir, fence),
          "Review recovery-members.json and run instance-reopen before serving.\n",
        );
        for (const name of ["boards", "files", memberships, "catalog.sqlite"])
          renameSync(join(stage, name), join(dir, name));
        syncFolder(dir);
      },
      signal,
    );
  } finally {
    rmSync(stage, { recursive: true, force: true });
  }
}

export function reopenInstance(dir: string, reviewed: string) {
  if (!stat(join(dir, fence)) || !stat(join(dir, "catalog.sqlite")))
    throw new Error("no pending restore");
  const members: unknown = JSON.parse(readFileSync(reviewed, "utf8"));
  if (!isObject(members)) throw new Error("expected a reviewed membership map");
  const store = new Store(dir, undefined, true);
  try {
    transaction(store.db, () => {
      const boards = strings(store.db, "SELECT id FROM registry");
      if (boards.length !== Object.keys(members).length)
        throw new Error(
          "reviewed memberships must list every board exactly once",
        );
      store.db.exec("DELETE FROM members");
      for (const id of boards) {
        const list = members[id];
        if (!Array.isArray(list))
          throw new Error("missing membership list for " + id);
        let owners = 0;
        for (const m of list) {
          if (!isObject(m) || Object.keys(m).length !== 2)
            throw new Error("expected employee_id and role");
          const { employee_id: user, role } = m;
          if (
            typeof user !== "string" ||
            !user ||
            user.trim() !== user ||
            Buffer.byteLength(user) > 512
          )
            throw new Error("invalid employee ID");
          if (role === "owner") owners++;
          else if (role !== "editor" && role !== "reader")
            throw new Error("invalid board role");
          run(
            store.db,
            "INSERT INTO members(board,employee,role) VALUES(?,?,?)",
            id,
            user,
            role,
          );
        }
        if (list.length && owners !== 1)
          throw new Error(
            "board " + id + " requires one owner or an empty list",
          );
        if (owners) store.enableHosted();
      }
    });
  } finally {
    store.close();
  }
  unlinkSync(join(dir, fence));
  syncFolder(dir);
}
