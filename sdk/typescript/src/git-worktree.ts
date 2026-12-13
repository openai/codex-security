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
    query: [...prefix, "config", "--name-only", "--null", "--list"],
    command: (keys: Buffer) => [
      ...prefix,
      ...worktreeOptions(keys),
      ...args.slice(i),
    ],
  };
}

function worktreeOptions(keys: Buffer) {
  const options = ["-c", "core.hooksPath=/dev/null"];
  const names = new Set<string>();
  for (const key of keys.toString("latin1").split("\0")) {
    const driver = /^(filter\..*)\.(?:clean|process|smudge)$/s.exec(key)?.[1];
    if (driver === undefined) continue;
    const bytes = Buffer.from(driver, "latin1");
    if (driver.includes("=") || !isUtf8(bytes))
      throw new Error("Cannot override the configured Git filter.");
    names.add(bytes.toString());
  }
  // A required driver with no command fails only if Git needs conversion.
  for (const name of names) {
    for (const setting of ["clean=", "process=", "smudge=", "required=true"])
      options.push("-c", name + "." + setting);
  }
  return options;
}
