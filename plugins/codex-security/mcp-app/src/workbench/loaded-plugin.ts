import { resolve } from "node:path";
import { sameFile } from "../helpers/inventory-paths.ts";

export const loadedPluginRoot =
  typeof __dirname === "string" ? resolve(__dirname, "..") : undefined;

// An alternate plugin may supply its own workbench path resolvers.
const selected = process.env.CODEX_SECURITY_PLUGIN_ROOT;
export function usesLoadedWorkbench(): boolean {
  if (!selected) return true;
  if (loadedPluginRoot === undefined) return false;
  if (selected === loadedPluginRoot) return true;
  // Joining the script path can collapse ".." before a symlink is followed.
  return resolve(selected) === selected && sameFile(selected, loadedPluginRoot);
}
