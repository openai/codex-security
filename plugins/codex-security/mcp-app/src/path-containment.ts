/** Match exact files and directory trees in a slash-separated scan scope. */
export function scanScopeMatcher(
  paths: readonly string[],
  filePaths: readonly string[] = [],
) {
  if (paths.length === 0) return () => false;
  const directories = new Set(paths);
  if (directories.has(".")) return () => true;
  const files = new Set<string>();
  for (const path of filePaths) {
    if (directories.delete(path)) files.add(path);
  }
  // All directories of the same length share one lookup at the next path separator.
  const lengths = [...new Set([...directories].map((path) => path.length))];
  return (path: string) =>
    files.has(path) ||
    directories.has(path) ||
    lengths.some(
      (length) =>
        path[length] === "/" && directories.has(path.slice(0, length)),
    );
}
