import { isAbsolute, sep } from "node:path";
import { resolvedPathText } from "../helpers/helper-files";
import { expandHome } from "../helpers/resolve-security-md";

// MCP runs the workbench in the plugin directory. Preserve the original
// components until symlinks have been followed, including before "..".
export function statePath(base = process.cwd()) {
  const { CODEX_SECURITY_STATE_DIR: state, CODEX_HOME: home } = process.env;
  const root = expandHome(
    state || (home?.trim() ? home : "~/.codex"),
    process.env.HOME,
  );
  const absolute = isAbsolute(root) ? root : base + sep + root;
  const configuredState = state
    ? absolute
    : [absolute, "state", "plugins", "codex-security"].join(sep);
  return {
    configuredState,
    stateDirectory: resolvedPathText(configuredState, false),
  };
}
