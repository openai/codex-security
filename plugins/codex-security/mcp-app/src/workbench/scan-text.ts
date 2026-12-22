import { parse, sep } from "node:path";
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

export function optionalText(value: string | undefined, maximum?: number) {
  const result = stripScanText(value ?? "");
  if (maximum !== undefined && [...result].length > maximum)
    throw new Error(`Text value must be no longer than ${maximum} characters.`);
  return result || null;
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

// Match canonically equivalent spellings too. A file name can store é or 설 as
// separate code points while a typed query uses the composed character.
export function folded(value: string): string {
  return caseFold(value.normalize("NFD")).normalize("NFC");
}

export function folderName(path: string): string {
  // Preserve the empty final component after a separator.
  if (path.endsWith("/") || path.endsWith(sep)) return "";
  // A namespaced UNC path and an ordinary UNC path share the same root.
  if (sep === "\\") path = path.replace(/^[\\/]{2}\?[\\/]UNC[\\/]/iu, "//");
  return parse(path).base;
}
