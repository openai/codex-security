import { basename, dirname, isAbsolute, join, sep } from "node:path";
import {
  environmentValue,
  resolvedPathText,
  storageLinkTarget,
} from "../helpers/helper-files";
import { normalizePosixPath } from "../helpers/posix-path";
import { expandHome } from "../helpers/resolve-security-md";

// MCP runs the workbench in the plugin directory. Preserve the original
// components until symlinks have been followed, including before "..".
export function absolutePath(path: string, base = process.cwd()) {
  const expanded = expandHome(path, environmentValue("HOME"));
  return isAbsolute(expanded) ? expanded : base + sep + expanded;
}

export function canonicalScanRoot(
  path: string,
  allowBlocked: boolean,
  base = process.cwd(),
) {
  return storageDirectory(absolutePath(path, base), allowBlocked);
}

function storageDirectory(current: string, allowBlocked = false) {
  const suffix: string[] = [];
  while (true) {
    if (process.platform !== "win32") current = normalizePosixPath(current);
    try {
      return join(resolvedPathText(current, false), ...suffix.reverse());
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ENOENT" && process.platform !== "win32") {
        // A configured link can precede its storage directory. Follow it
        // without creating anything during inspection or temporary storage.
        const target = storageLinkTarget(current);
        if (target !== undefined) {
          current = target;
          continue;
        }
      } else if (!allowBlocked || code !== "ENOTDIR") {
        // Only temporary storage keys can tolerate a blocked parent.
        throw error;
      }
      const parent = dirname(current);
      const name = basename(current);
      if (parent === current || name === "..") throw error;
      suffix.push(name);
      current = parent;
    }
  }
}

export function statePath(base = process.cwd()) {
  // Keep undecodable POSIX bytes distinct from a literal U+FFFD database path.
  const state = environmentValue("CODEX_SECURITY_STATE_DIR");
  const home = environmentValue("CODEX_HOME");
  const absolute = absolutePath(
    state || (home?.trim() ? home : "~/.codex"),
    base,
  );
  const configuredState = state
    ? absolute
    : [absolute, "state", "plugins", "codex-security"].join(sep);
  return {
    configuredState,
    stateDirectory: storageDirectory(configuredState),
  };
}
