import { statSync } from "node:fs";
import { resolve } from "node:path";
import type { SQLOutputValue } from "node:sqlite";
import { resolvedPathText } from "../helpers/helper-files";

/** Match checked_scan_target. Windows needs the pinned checkout reader. */
export function checkoutFailure(path: string, expected: SQLOutputValue) {
  if (process.platform === "win32" || resolve(path) !== path) return;
  const replaced =
    "Remediation is unavailable because the selected checkout path was replaced. Start a new scan.";
  try {
    const metadata = statSync(path, { bigint: true });
    if (!metadata.isDirectory() || resolvedPathText(path) !== path)
      return replaced;
    if (expected === null)
      return "Remediation is unavailable because this scan does not record checkout identity. Start a new scan.";
    const inode = BigInt.asUintN(64, metadata.ino);
    const id = inode < 1n << 63n ? inode : "stat:" + inode.toString(16);
    const saved = typeof expected === "number" ? BigInt(expected) : expected;
    return saved === id
      ? null
      : "Remediation is unavailable because the selected checkout was replaced. Start a new scan.";
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOTDIR") return replaced;
    if (code === "ENOENT")
      return "Remediation is unavailable because the selected checkout is no longer accessible.";
  }
}
