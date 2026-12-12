import { hasRequiredFindingText } from "../contract-values";

// Python str.strip() also recognizes NEL and U+001C–U+001F and keeps BOM.
// Scan only the edges so long runs of internal whitespace stay linear.
export function stripScanText(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && !hasRequiredFindingText(value[start])) start++;
  while (end > start && !hasRequiredFindingText(value[end - 1])) end--;
  return value.slice(start, end);
}

// Capitals that gained a common or full mapping in Unicode CaseFolding.txt
// after Unicode 13 (Python 3.10). The user's interpreter determines the match.
const versionDependent =
  /[\u1c89\u2c2f\ua7c0\ua7cb\ua7cc\ua7ce\ua7d0\ua7d2\ua7d4\ua7d6\ua7d8\ua7da\ua7dc\u{10570}-\u{10595}\u{10d50}-\u{10d65}\u{16ea0}-\u{16eb8}]/u;

export function caseFold(value: string): string | undefined {
  if (/^[\x00-\x7f]*$/u.test(value)) return value.toLowerCase();
  if (versionDependent.test(value)) return;
  // Fold each non-ASCII character independently to avoid contextual final
  // sigma. Lowercase first so capital sharp S expands just like sharp S.
  return value.replace(/[A-Z]+|[^\x00-\x7f]/gu, (part) => {
    if (part === "ı") return part;
    if (/\p{Script=Cherokee}/u.test(part)) return part.toUpperCase();
    return part.toLowerCase().toUpperCase().toLowerCase();
  });
}

export function folderName(path: string): string {
  // Python's basename preserves an empty final component after a separator.
  if (process.platform === "win32") {
    path = path.replaceAll("\\", "/");
    if (path.startsWith("//")) {
      // A UNC host and share together form a drive.
      path = path.replace(/^\/\/(?:\?\/UNC\/)?[^/]*(?:\/[^/]*)?/iu, "");
    } else if (path[1] === ":") path = path.slice(2);
  }
  return path.slice(path.lastIndexOf("/") + 1);
}
