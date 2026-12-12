import { hasRequiredFindingText } from "../contract-values";

// Keep the historical whitespace set, including NEL and U+001C–U+001F. Preserve the BOM.
// Scan only the edges so long runs of internal whitespace stay linear.
export function stripScanText(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && !hasRequiredFindingText(value[start])) start++;
  while (end > start && !hasRequiredFindingText(value[end - 1])) end--;
  return value.slice(start, end);
}

export function caseFold(value: string): string {
  if (/^[\x00-\x7f]*$/u.test(value)) return value.toLowerCase();
  // Fold each non-ASCII character independently to avoid contextual final
  // sigma. Lowercase first so capital sharp S expands just like sharp S.
  return value.replace(/[A-Z]+|[^\x00-\x7f]/gu, (part) => {
    if (part === "ı") return part;
    if (/\p{Script=Cherokee}/u.test(part)) return part.toUpperCase();
    return part.toLowerCase().toUpperCase().toLowerCase();
  });
}

export function folderName(path: string): string {
  // Preserve the empty final component after a separator.
  if (process.platform === "win32") {
    path = path.replaceAll("\\", "/");
    if (path.startsWith("//")) {
      // A UNC host and share together form a drive.
      path = path.replace(/^\/\/(?:\?\/UNC\/)?[^/]*(?:\/[^/]*)?/iu, "");
    } else if (path[1] === ":") path = path.slice(2);
  }
  return path.slice(path.lastIndexOf("/") + 1);
}
