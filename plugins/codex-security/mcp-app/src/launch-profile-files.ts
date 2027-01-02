import { execFileSync } from "node:child_process";
import { rm, symlink } from "node:fs/promises";
import { userInfo } from "node:os";
import { isAbsolute, join, parse } from "node:path";
import { CodexSecurityError, errorMessage } from "./errors.js";
import { asRecord } from "./record.js";

function osAccountHome(): string | null {
  if (!process.versions["bun"]) {
    try {
      return userInfo().homedir;
    } catch (error) {
      const info = asRecord(asRecord(error)?.["info"]);
      if (info?.["syscall"] === "uv_os_get_passwd" && info["code"] === "ENOENT")
        return null;
      throw error;
    }
  }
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
        `delete process.env.USERPROFILE;
        let home = null;
        try { home = require("node:os").userInfo().homedir; }
        catch (error) {
          if (error.syscall !== "uv_os_homedir" || error.code !== "ENOENT") throw error;
        }
        JSON.stringify(home)`,
      ],
      {
        cwd: parse(process.execPath).root,
        env: { SystemRoot: process.env["SystemRoot"] },
        encoding: "utf8",
        windowsHide: true,
      },
    ),
  ) as string | null;
}

let accountHome: string | undefined;
export function privateLaunchRoot() {
  // Both Linux scanner images mount /state. All launches must deny the
  // same directory even when a worker inherits a different HOME or none.
  accountHome ??=
    osAccountHome() ?? (process.platform === "linux" ? "/state" : undefined);
  if (!accountHome || !isAbsolute(accountHome))
    throw new CodexSecurityError(
      "Private launches require an absolute home directory.",
    );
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
