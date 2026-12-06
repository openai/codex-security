import { homedir } from "node:os";
import { join, resolve } from "node:path";

export function codexSecurityStateDirectory() {
  const expand = (value: string) => {
    if (value === "~") return homedir();
    if (value.startsWith("~/")) return join(homedir(), value.slice(2));
    if (value.startsWith("~\\"))
      return join(homedir(), ...value.slice(2).split("\\"));
    return value;
  };
  const override = process.env.CODEX_SECURITY_STATE_DIR;
  if (override?.trim())
    return resolve(
      expand(process.platform === "win32" ? override.trim() : override),
    );
  const home = process.env.CODEX_HOME;
  return resolve(
    expand(home?.trim() ? home : "~/.codex"),
    "state",
    "plugins",
    "codex-security",
  );
}
