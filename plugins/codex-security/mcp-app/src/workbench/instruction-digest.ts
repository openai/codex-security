import { createHash } from "node:crypto";
import { isUtf8 } from "node:buffer";
import { realpathSync } from "node:fs";
import type { DatabaseSync } from "node:sqlite";
import { defaultPluginRoot } from "../helpers/helper-files";
import { isRecord } from "../record";
import { openScanReadRoot, sameVersion } from "../scan-read-root";

const discovery = "references/deep-scan/discovery.md";

// Measure the selected plugin, never files in the scanned repository.
// An unavailable or incomplete bundle must not prevent a scan.
export function instructionDigest(
  directory = defaultPluginRoot(),
  discoveryDigest?: string,
  expected?: unknown,
) {
  try {
    const root = openScanReadRoot(realpathSync.native(directory), true);
    try {
      const entries = new Map<string, Buffer>();
      const pending = ["references", "skills"];
      const scratch = Buffer.allocUnsafe(64 * 1024);
      while (pending.length) {
        const parent = pending.pop()!;
        for (const item of root.readDirectory(parent)) {
          if (item.isSymbolicLink() || !isUtf8(item.name)) return null;
          const name = parent + "/" + item.name.toString();
          if (item.isDirectory()) {
            pending.push(name);
          } else if (/\.md$/iu.test(name)) {
            if (!item.isFile()) return null;
            if (discoveryDigest && name === discovery) continue;
            const file = root.openFile(name);
            if (!file) return null;
            try {
              const before = file.stat();
              const hash = createHash("sha256");
              for (const chunk of file.chunks(scratch)) hash.update(chunk);
              if (!sameVersion(before, file.stat())) return null;
              entries.set(name, hash.digest());
            } finally {
              file.close();
            }
          }
        }
      }
      // Discovery uses the template baked into the worker runtime.
      if (discoveryDigest)
        entries.set(discovery, Buffer.from(discoveryDigest, "hex"));
      if (!entries.size) return null;
      if (
        expected !== undefined &&
        (!isRecord(expected) ||
          Object.entries(expected).some(
            ([path, digest]) => entries.get(path)?.toString("hex") !== digest,
          ))
      )
        return null;
      const hash = createHash("sha256");
      const paths = [...entries.keys()]
        .map((path) => Buffer.from(path))
        .sort(Buffer.compare);
      for (const path of paths)
        hash.update(path).update("\0").update(entries.get(path.toString())!);
      return "sha256:" + hash.digest("hex");
    } finally {
      root.close();
    }
  } catch {
    return null;
  }
}

// Always start with registration, then each distinct worker bundle once.
export function workerDigests(database: DatabaseSync, scanId: string) {
  return database
    .prepare(
      `
    SELECT json_group_array(instruction_digest) AS digests FROM (
      SELECT instruction_digest FROM deep_scan_workers
      WHERE scan_id=? AND kind IN ('discovery','dedup') AND started_at IS NOT NULL
        AND instruction_digest IS NOT NULL
      GROUP BY instruction_digest ORDER BY min(rtrim(started_at,'Z')), instruction_digest
    )`,
    )
    .get(scanId)!.digests;
}
