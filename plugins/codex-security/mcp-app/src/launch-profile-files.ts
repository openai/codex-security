import { rm, symlink } from "node:fs/promises";
import { userInfo } from "node:os";
import { join } from "node:path";
import { CodexSecurityError, errorMessage } from "./errors.js";

export function privateLaunchRoot(home = userInfo().homedir) {
  return join(home, ".codex-security-launches");
}

// Native Codex looks up named profiles directly in CODEX_HOME. A link into
// the shared denied directory keeps literal credentials private even from a
// shell started earlier with a different managed home.
export async function linkPrivateProfile(path: string, target: string) {
  const removeTarget = () => rm(target, { force: true });
  if (target === path) return removeTarget;
  try {
    await symlink(target, path, "file");
  } catch (cause) {
    await removeTarget();
    throw new CodexSecurityError(
      `Private Codex profiles require file symlinks. On Windows enable Developer Mode or grant the account permission to create symbolic links. ${errorMessage(cause)}`,
      { cause },
    );
  }
  return async () => {
    try {
      await rm(path, { force: true });
    } finally {
      await removeTarget();
    }
  };
}
