import { resolve } from "node:path";
import { sameFile } from "../helpers/inventory-paths.js";

// An alternate plugin may supply its own workbench path resolvers.
const selected = process.env.CODEX_SECURITY_PLUGIN_ROOT;
export function usesLoadedWorkbench(): boolean {
  if (!selected) return true;
  if (typeof __dirname !== "string") return false;
  const loaded = resolve(__dirname, "..");
  return selected === loaded || sameFile(selected, loaded);
}
