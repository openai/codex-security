import { execFileSync } from "node:child_process";
import { rm, symlink } from "node:fs/promises";
import { homedir, userInfo } from "node:os";
import { join, parse } from "node:path";
import { CodexSecurityError, errorMessage } from "./errors.js";
import { asRecord } from "./record.js";

function osAccountHome(): string {
  if (!process.versions["bun"]) return userInfo().homedir;
  // Bun caches HOME at startup, even for userInfo(). Ask the same runtime
  // without home overrides, outside the checkout and without loading .env.
  // On Windows libuv restores USERPROFILE when spawning the child, so
  // remove it inside the child before Bun asks libuv for the home directory.
  return JSON.parse(
    execFileSync(
      process.execPath,
      [
        "--no-env-file",
        "-p",
        'delete process.env.USERPROFILE; JSON.stringify(require("node:os").userInfo().homedir)',
      ],
      {
        cwd: parse(process.execPath).root,
        env: { SystemRoot: process.env["SystemRoot"] },
        encoding: "utf8",
        windowsHide: true,
      },
    ),
  ) as string;
}

let accountHome: string | undefined;
export function privateLaunchRoot() {
  try {
    accountHome ??= osAccountHome();
  } catch (error) {
    // The current UID may have no account entry in a container.
    if (!errorMessage(error).includes("ENOENT")) throw error;
    accountHome = homedir();
  }
  return join(accountHome, ".codex-security-launches");
}

export function providerEnvironmentNames(providers: unknown): string[] {
  const names = new Set<string>();
  for (const value of Object.values(asRecord(providers) ?? {})) {
    const provider = asRecord(value);
    if (!provider) continue;
    const headers = asRecord(provider["env_http_headers"]);
    for (const name of [provider["env_key"], ...Object.values(headers ?? {})])
      if (typeof name === "string" && name) names.add(name);
  }
  return [...names];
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
