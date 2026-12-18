import { createHash } from "node:crypto";
import { dirname, posix, resolve } from "node:path";
import { portableRelativePath, safeRelativePath } from "../contract-values";
import { ancestors, lstat } from "../helpers/inventory-paths";
import { decodeUtf8 } from "../helpers/utf8";
import { isRecord } from "../record";
import { openScanReadRoot, scanParentProblem } from "../scan-read-root";

type Root = ReturnType<typeof openScanReadRoot>;
type File = NonNullable<ReturnType<Root["openFile"]>>;

function withRoot<T>(scanDir: string, read: (root: Root) => T): T | undefined {
  if (!scanDir.isWellFormed() || resolve(scanDir) !== scanDir) return;
  try {
    const root = openScanReadRoot(scanDir, true);
    try {
      root.verify();
      const value = read(root);
      root.verify();
      return value;
    } finally {
      root.close();
    }
  } catch {
    // Never expose artifacts through inaccessible or replaced directories.
    return;
  }
}

// Remediation patches and top-level artifact paths require a trusted scan
// directory. The writeup and feedback lists check only local file identity.
export function trustedRoot(
  scanDir: string,
  root: Root,
  expected?: { dev: bigint; ino: bigint },
) {
  const uid = process.geteuid?.();
  const current = root.verify();
  if (
    expected &&
    (current.dev !== expected.dev || current.ino !== expected.ino)
  )
    return false;
  if (uid !== undefined && current.uid !== BigInt(uid)) return false;
  for (const parent of ancestors(dirname(scanDir))) {
    if (scanParentProblem(lstat(parent), uid)) return false;
  }
  return true;
}

export const noPatch = { patch: null, patchStats: null };
const previewBytes = 16000;

function readPatch(file: File, expectedDigest: string) {
  const before = file.stat();
  const digest = createHash("sha256");
  const preview = Buffer.allocUnsafe(previewBytes);
  let size = 0;
  const edits = { additions: 0, deletions: 0, fileCount: 0 };
  const bare = { ...edits };
  let oldHeaders = 0,
    newHeaders = 0,
    remaining = 0;
  let pending = false,
    gitHeader = false,
    indexed = false;
  let prefix = "",
    tail = "";
  function finishLine() {
    const side =
      prefix[0] === "+" ? "additions" : prefix[0] === "-" ? "deletions" : null;
    const hunk = /^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@/.exec(prefix);
    if (prefix.startsWith("diff --git ")) {
      bare.fileCount++;
      pending = gitHeader = true;
      indexed = false;
      remaining = 0;
    } else if (remaining > 0) {
      if (side) edits[side]++;
      if (!prefix.startsWith("\\ ")) remaining -= side ? 1 : 2;
    } else if ((pending || edits.fileCount) && hunk) {
      if (pending) edits.fileCount++;
      pending = gitHeader = false;
      remaining = Number(hunk[1] ?? 1) + Number(hunk[2] ?? 1);
    } else if (prefix.startsWith("--- ")) {
      oldHeaders++;
      if (!gitHeader) pending = true;
    } else if (prefix.startsWith("+++ ")) newHeaders++;
    else if (gitHeader && prefix.startsWith("index ")) indexed = true;
    else if (
      gitHeader &&
      (/^(?:new (?:file )?mode |deleted file mode |rename (?:from|old) |copy from |GIT binary patch\r?$)/.test(
        prefix,
      ) ||
        (indexed &&
          /^(?:Binary files|Files) /.test(prefix) &&
          / differ\r?$/.test(tail)))
    ) {
      if (pending) edits.fileCount++;
      pending = false;
    } else if (
      !gitHeader ||
      !/^(?:old mode |(?:dis)?similarity index |rename (?:to|new) |copy to )/.test(
        prefix,
      )
    ) {
      gitHeader = false;
      if (side) bare[side]++;
    }
    prefix = tail = "";
  }
  for (const bytes of file.chunks(Buffer.allocUnsafe(64 * 1024))) {
    if (size < previewBytes) bytes.copy(preview, size);
    size += bytes.length;
    if (size > before.size) return;
    digest.update(bytes);
    // Keep only the header (including four line numbers) and binary marker.
    let offset = 0;
    while (offset < bytes.length) {
      const end = bytes.indexOf(10, offset);
      const stop = end < 0 ? bytes.length : end;
      prefix += bytes.toString(
        "latin1",
        offset,
        Math.min(stop, offset + 96 - prefix.length),
      );
      if (indexed && gitHeader)
        tail = (
          tail + bytes.toString("latin1", Math.max(offset, stop - 8), stop)
        ).slice(-8);
      if (end < 0) break;
      finishLine();
      offset = end + 1;
    }
  }
  finishLine();
  if (BigInt(size) !== before.size || file.stat().ctimeNs !== before.ctimeNs)
    return;
  if ("sha256:" + digest.digest("hex") !== expectedDigest) return noPatch;
  const previewTruncated = size > previewBytes;
  let head = preview.subarray(0, size);
  // Keep incomplete surrogate encodings out of a truncated preview.
  const surrogate =
    previewTruncated && head.at(-2) === 0xed && (head.at(-1)! & 0xe0) === 0xa0;
  if (surrogate) head = head.subarray(0, -2);
  const text = new TextDecoder("utf-8", { ignoreBOM: true }).decode(head, {
    stream: previewTruncated && !surrogate,
  });
  return {
    patch: previewTruncated ? text + "\n... patch preview truncated ..." : text,
    patchStats: {
      ...(edits.fileCount
        ? edits
        : {
            ...bare,
            fileCount: bare.fileCount || Math.min(oldHeaders, newHeaders),
          }),
      previewTruncated,
    },
  };
}

function openFile(root: Root, path: string) {
  try {
    return root.openFile(portableRelativePath(path, "scan artifact"));
  } catch {
    // Only include portable, scan-local regular files.
    return null;
  }
}

function regular(root: Root, path: string) {
  if (Buffer.byteLength(path) > 2048) return false;
  const file = openFile(root, path);
  if (!file) return false;
  file.close();
  return true;
}

export function scanLocalRegularFile(
  scanDir: string,
  relativePath: string,
  trusted = false,
) {
  return withRoot(
    scanDir,
    (root) =>
      (!trusted || trustedRoot(scanDir, root)) && regular(root, relativePath),
  );
}

export function patchPreview(
  scanDir: string,
  relativePath: string | null,
  expectedDigest: string | null,
) {
  if (relativePath === null || expectedDigest === null) return noPatch;
  let path: string;
  try {
    path = safeRelativePath(relativePath, "patch path");
  } catch {
    return noPatch;
  }
  return withRoot(scanDir, (root) => {
    if (!trustedRoot(scanDir, root)) return noPatch;
    const file = openFile(root, path);
    if (!file) return noPatch;
    try {
      return readPatch(file, expectedDigest);
    } finally {
      file.close();
    }
  });
}

export function artifactPaths(
  scanDir: string,
  details: Record<string, unknown>,
): string[] | undefined {
  const writeup = details.writeup;
  const report = isRecord(writeup) ? writeup.reportPath : undefined;
  if (
    typeof report !== "string" ||
    !/^findings\/([a-z0-9][a-z0-9._-]*)\/\1\.md$/u.test(report)
  )
    return [];
  return withRoot(scanDir, (root) => {
    const paths: string[] = [];
    if (regular(root, report)) paths.push(report);
    const directories = [posix.dirname(report) + "/poc"];
    for (const dir of directories) {
      let entries;
      try {
        entries = root.readDirectory(
          portableRelativePath(dir, "poc directory"),
        );
      } catch (error) {
        if (
          ["ENOENT", "ELOOP", "ENOTDIR"].includes(
            (error as NodeJS.ErrnoException).code ?? "",
          )
        )
          continue;
        throw error;
      }
      // UTF-8 byte order preserves Unicode code-point order.
      entries.sort((a, b) => a.name.compare(b.name));
      for (const entry of entries) {
        let path: string;
        try {
          path = portableRelativePath(
            dir + "/" + decodeUtf8(entry.name),
            "poc entry",
          );
        } catch {
          // An unrepresentable name must not hide the report or its siblings.
          continue;
        }
        if (entry.isDirectory() && directories.length < 80) {
          directories.push(path);
        } else if (entry.isFile()) {
          if (regular(root, path)) paths.push(path);
          if (paths.length === 40) return paths;
        }
      }
    }
    return paths;
  });
}
