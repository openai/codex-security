/** Match exact files and directory trees in a slash-separated scan scope. */
export function scanScopeMatcher(
  paths: readonly string[],
  filePaths: readonly string[] = [],
) {
  if (paths.length === 0) return () => false;
  const scopes = new Set(paths);
  if (scopes.has(".")) return () => true;
  const directories = filePaths.length ? new Set(scopes) : scopes;
  for (const file of filePaths) directories.delete(file);
  if (directories.size === 0) return (path: string) => scopes.has(path);
  const lengths = new Set(Array.from(directories, (path) => path.length));
  return (path: string) => {
    if (scopes.has(path)) return true;
    // Only hash parent paths whose length could match a requested scope.
    for (let i = path.indexOf("/"); i >= 0; i = path.indexOf("/", i + 1)) {
      if (lengths.has(i) && directories.has(path.slice(0, i))) return true;
    }
    return false;
  };
}
