/* Generated from plugin git-worktree.ts. Run `pnpm generate:models`. */
import { isUtf8 } from "node:buffer";

// Query the effective configuration in the same context as the comparison.
export function worktreeConfig(args: readonly string[]) {
  let i = 0;
  while (args[i]?.startsWith("-"))
    i += ["-c", "-C", "--git-dir", "--work-tree"].includes(args[i]!) ? 2 : 1;
  if (!["apply", "diff", "status", "update-index"].includes(args[i] ?? ""))
    return;
  const prefix = args.slice(0, i);
  return {
    // All callers set core.fsmonitor=false. Include it so --get-regexp
    // succeeds even in a checkout with no filter commands. Match only the
    // prefix here. A locale-aware Git regex can skip undecodable driver names.
    query: [
      ...prefix,
      "config",
      "--null",
      "--get-regexp",
      "^(core\\.fsmonitor$|filter\\.)",
    ],
    command: (config: Buffer) => [
      ...prefix,
      ...worktreeOptions(config, args[i]!),
      ...args.slice(i),
    ],
  };
}

function worktreeOptions(config: Buffer, operation: string) {
  const options = ["-c", "core.hooksPath=/dev/null"];
  const commands = new Map<string, Map<string, string>>();
  for (const record of config.toString("latin1").split("\0")) {
    const split = record.indexOf("\n");
    const key = split < 0 ? record : record.slice(0, split);
    const match = /^(filter\..*)\.(clean|process|smudge)$/s.exec(key);
    if (!match) continue;
    const driver = match[1]!;
    const command = match[2]!;
    const bytes = Buffer.from(driver, "latin1");
    if (driver.includes("=") || !isUtf8(bytes))
      throw new Error("Cannot override the configured Git filter.");
    const name = bytes.toString();
    const active = commands.get(name) ?? new Map<string, string>();
    if (split >= 0 && split + 1 < record.length)
      active.set(command, record.slice(split + 1));
    else active.delete(command);
    commands.set(name, active);
  }
  for (const [name, active] of commands) {
    for (const setting of ["clean=", "process=", "smudge="])
      options.push("-c", name + "." + setting);
    // Diff the checked-out bytes without running Git LFS. A stale index
    // may then report the hydrated file as changed relative to its pointer.
    if (
      operation === "diff" &&
      name === "filter.lfs" &&
      active.get("clean") === "git-lfs clean -- %f" &&
      (!active.has("process") ||
        active.get("process") === "git-lfs filter-process" ||
        active.get("process") === "git-lfs filter-process --skip")
    ) {
      options.push("-c", name + ".required=false");
      continue;
    }
    // Read-only comparisons don't need smudge, but patch application can
    // also write worktree files.
    if (
      active.has("clean") ||
      active.has("process") ||
      (operation === "apply" && active.has("smudge"))
    )
      options.push("-c", name + ".required=true");
  }
  return options;
}
