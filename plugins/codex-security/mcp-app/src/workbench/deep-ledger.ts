import { relative, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { portableRelativePath } from "../contract-values";
import type { openScanReadRoot } from "../scan-read-root";

type Root = ReturnType<typeof openScanReadRoot>;
type Held = NonNullable<ReturnType<Root["openFile"]>>;
const name = "candidate_ledger.jsonl";
const folder = "artifacts/02_discovery";
const ledger = folder + "/" + name;

function identical(a: Held, b: Held) {
  const x = a.stat(),
    y = b.stat();
  if (x.dev === y.dev && x.ino === y.ino) return true;
  if (x.size !== y.size) return false;
  const left = Buffer.allocUnsafe(64 * 1024),
    right = Buffer.allocUnsafe(left.length);
  for (;;) {
    const part = a.read(left);
    if (!part.equals(b.read(right))) return false;
    if (!part.length) return true;
  }
}

function metadata(root: Root, path: string) {
  const file = root.openFile(path);
  try {
    return file?.stat();
  } finally {
    file?.close();
  }
}

// Reducers save a snapshot before installing the ledger. A matching worker's
// persisted status tells us whether to roll back or discard the backups.
export function ledgerRecovery(
  root: Root,
  db: DatabaseSync,
  id: string,
  dir: string,
) {
  let files;
  try {
    files = root.readDirectory(folder);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
    throw error;
  }
  const installed = metadata(root, ledger);
  const decode = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  const backups = files
    .map((entry) => decode.decode(entry.name))
    .filter(
      (file) =>
        file.startsWith("." + name + ".") &&
        file.slice(name.length + 2).endsWith(".backup"),
    )
    .map((file) => {
      const path = portableRelativePath(
        folder + "/" + file,
        "Candidate ledger backup",
      );
      const info = metadata(root, path);
      if (!info) throw new Error("Candidate ledger backup disappeared.");
      return { path, info };
    })
    .sort((a, b) => Number(b.info.mtimeNs - a.info.mtimeNs));
  if (!installed && !backups.length) return;
  const reducers = db
    .prepare(
      `SELECT status,json_quote(artifact_dir) AS dir FROM deep_scan_workers
    WHERE scan_id=? AND kind='dedup' AND status IN ('queued','running','succeeded')
    ORDER BY updated_at DESC`,
    )
    .all(id);
  for (const reducer of reducers) {
    const artifact = JSON.parse(String(reducer.dir)) as string;
    if (resolve(artifact) !== artifact)
      throw new Error("Expected a canonical reducer directory.");
    const path = portableRelativePath(
      relative(dir, artifact) + "/canonical/" + name,
      "Candidate ledger snapshot",
    );
    const snapshot = root.openFile(path);
    if (!snapshot) continue;
    const interrupted = reducer.status !== "succeeded";
    let observed;
    try {
      observed = snapshot.stat();
      if (installed) {
        const current = root.openFile(ledger);
        if (!current)
          throw new Error("Candidate ledger changed during recovery.");
        try {
          if (!identical(current, snapshot)) continue;
        } finally {
          current.close();
        }
      } else if (!interrupted) continue;
    } finally {
      snapshot.close();
    }
    const source = { path, info: observed };
    // Directory enumeration order breaks ties in Python. Let it choose the
    // backup if the two newest entries cannot be ordered by timestamp.
    if (
      interrupted &&
      backups.length > 1 &&
      backups[0].info.mtimeNs === backups[1].info.mtimeNs
    )
      throw new Error("Candidate ledger backups have ambiguous timestamps.");
    // Validate every input before touching files. The completion lock excludes
    // other publishers until this coordinator adoption commits.
    return (root: Root) => {
      for (const { path, info } of [
        source,
        { path: ledger, info: installed },
        ...backups,
      ]) {
        const now = metadata(root, path);
        if (
          now?.dev !== info?.dev ||
          now?.ino !== info?.ino ||
          now?.ctimeNs !== info?.ctimeNs
        )
          throw new Error("Candidate ledger changed during recovery.");
      }
      if (interrupted) {
        const latest = backups.shift();
        if (latest) root.renameFile(latest.path, ledger);
        else root.publishFile(ledger, null);
      }
      for (const backup of backups) root.publishFile(backup.path, null);
    };
  }
}
