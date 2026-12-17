import { basename, dirname, isAbsolute, join, sep } from "node:path";
import { resolvedPathText } from "../helpers/helper-files";
import { expandHome } from "../helpers/resolve-security-md";

// MCP runs the workbench in the plugin directory. Preserve the original
// components until symlinks have been followed, including before "..".
export function absolutePath(path: string, base = process.cwd()) {
  const expanded = expandHome(path, process.env.HOME);
  return isAbsolute(expanded) ? expanded : base + sep + expanded;
}

export function canonicalScanRoot(
  path: string,
  allowBlocked: boolean,
  base = process.cwd(),
) {
  let current = absolutePath(path, base);
  const suffix: string[] = [];
  while (true) {
    try {
      return join(resolvedPathText(current, false), ...suffix.reverse());
    } catch (error) {
      // Temporary storage keys must survive a file blocking the persistent
      // root. Follow links up to that file without creating any directories.
      if (!allowBlocked || (error as NodeJS.ErrnoException).code !== "ENOTDIR")
        throw error;
      const parent = dirname(current);
      const name = basename(current);
      if (parent === current || name === "..") throw error;
      suffix.push(name);
      current = parent;
    }
  }
}

export function statePath(base = process.cwd()) {
  const { CODEX_SECURITY_STATE_DIR: state, CODEX_HOME: home } = process.env;
  const absolute = absolutePath(
    state || (home?.trim() ? home : "~/.codex"),
    base,
  );
  const configuredState = state
    ? absolute
    : [absolute, "state", "plugins", "codex-security"].join(sep);
  return {
    configuredState,
    stateDirectory: resolvedPathText(configuredState, false),
  };
}
