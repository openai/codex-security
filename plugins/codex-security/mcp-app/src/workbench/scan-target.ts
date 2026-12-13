import { statSync } from "node:fs";
import { resolve } from "node:path";
import type { SQLOutputValue } from "node:sqlite";
import { resolvedPathText } from "../helpers/helper-files";
import { filesystemId } from "./git-generation";

function matches(saved: SQLOutputValue, current: bigint) {
  return (
    (typeof saved === "number" && Number.isSafeInteger(saved)
      ? BigInt(saved)
      : saved) === filesystemId(current)
  );
}

/** Check the recorded directory itself, before and after reading a checkout. */
export function checkoutFailure(
  path: string,
  inode: SQLOutputValue,
  device: SQLOutputValue,
  requireDevice = process.platform !== "linux",
) {
  if (resolve(path) !== path) return;
  const replaced =
    "Remediation is unavailable because the selected checkout path was replaced. Start a new scan.";
  try {
    const metadata = statSync(path, { bigint: true });
    if (!metadata.isDirectory() || resolvedPathText(path) !== path)
      return replaced;
    if (inode === null || device === null)
      return "Remediation is unavailable because this scan does not record checkout identity. Start a new scan.";
    // Linux device numbers can change across remounts. Elsewhere the
    // directory's native file ID is unique only within its volume.
    return matches(inode, metadata.ino) &&
      (!requireDevice || matches(device, metadata.dev))
      ? null
      : replaced;
  } catch (error) {
    const { code, errno } = error as NodeJS.ErrnoException;
    if (code === "ENOTDIR") return replaced;
    if (typeof errno === "number")
      return "Remediation is unavailable because the selected checkout is no longer accessible.";
  }
}
