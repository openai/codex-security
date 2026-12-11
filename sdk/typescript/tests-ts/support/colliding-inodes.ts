import * as filesystem from "node:fs/promises";
import { spyOn } from "bun:test";

// Simulate adjacent NTFS file IDs that round to the same JavaScript number.
export function setCollidingInode(
  metadata: { ino: number | bigint },
  replaced: boolean,
) {
  const inode = 2n ** 60n + (replaced ? 1n : 0n);
  metadata.ino = typeof metadata.ino === "bigint" ? inode : Number(inode);
}

export function collidingInodes(
  paths: readonly string[],
  replaced: (path: string) => boolean,
  method: "stat" | "lstat" = "lstat",
) {
  const original = filesystem[method] as typeof filesystem.lstat;
  const inspect = async (...args: Parameters<typeof original>) => {
    const metadata = await original(...args);
    const path = String(args[0]);
    if (paths.includes(path)) setCollidingInode(metadata, replaced(path));
    return metadata;
  };
  return spyOn(filesystem, method).mockImplementation(
    inspect as typeof original,
  );
}
