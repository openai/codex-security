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

type Filter = { clean?: string; process?: string; smudge?: string };

export const lfsSnapshot = {
  query: [
    "-c",
    "core.fsmonitor=false",
    "config",
    "--null",
    "--get-regexp",
    "^(core\\.fsmonitor$|filter\\.lfs\\.(clean|process)$)",
  ],
  options: (config: string) => worktreeOptions(Buffer.from(config), "snapshot"),
};

function worktreeOptions(config: Buffer, operation: string) {
  const writesFiles = operation === "apply";
  const options =
    operation === "snapshot" ? [] : ["-c", "core.hooksPath=/dev/null"];
  const commands = new Map<string, Filter>();
  for (const record of config.toString("latin1").split("\0")) {
    const split = record.indexOf("\n");
    const key = split < 0 ? record : record.slice(0, split);
    const match = /^(filter\..*)\.(clean|process|smudge)$/s.exec(key);
    if (!match) continue;
    const driver = match[1]!;
    const bytes = Buffer.from(driver, "latin1");
    if (driver.includes("=") || !isUtf8(bytes))
      throw new Error("Cannot override the configured Git filter.");
    const name = bytes.toString();
    const filter = commands.get(name) ?? {};
    filter[match[2] as keyof Filter] = split < 0 ? "" : record.slice(split + 1);
    commands.set(name, filter);
  }
  for (const [name, filter] of commands) {
    // Compare stale LFS files without running a checkout's filter commands.
    const lfs =
      !writesFiles &&
      name === "filter.lfs" &&
      filter.clean === "git-lfs clean -- %f" &&
      (!filter.process ||
        filter.process === "git-lfs filter-process" ||
        filter.process === "git-lfs filter-process --skip");
    // Private snapshots have no configured commands to disable.
    if (operation === "snapshot" && !lfs) continue;
    const process = lfs ? lfsComparison() : "";
    for (const setting of ["clean=", "process=" + process, "smudge="])
      options.push("-c", name + "." + setting);
    // Never unset an existing required flag. Read-only comparisons don't
    // need smudge, but a patch application can also write worktree files.
    if (filter.clean || filter.process || (writesFiles && filter.smudge))
      options.push("-c", name + ".required=true");
  }
  return options;
}

// Git ignores clean= whenever process= is present, even if empty. Speak
// its clean-only filter protocol once per Git process. Git sends the bytes
// on stdin, so no checkout paths or commands enter the shell or the runtime.
function lfsComparison() {
  const quote = (value: string) => "'" + value.replaceAll("'", "'\\''") + "'";
  const runtime =
    process.platform === "win32"
      ? process.execPath.replaceAll("\\", "/")
      : process.execPath;
  // Git uses a POSIX shell on Windows too. Start outside the checkout and
  // disable runtime preloads. Only the running executable and fixed code run.
  const script = quote(`(${compareLfs.toString()})()`);
  return `cd / && NODE_OPTIONS= BUN_OPTIONS= ${quote(runtime)} --input-type=commonjs -e ${script}`;
}

// Self-contained so Git needs no executable helper in the installed package.
function compareLfs() {
  const fs = process.getBuiltinModule("node:fs");
  const crypto = process.getBuiltinModule("node:crypto");
  function read(size: number) {
    const buffer = Buffer.allocUnsafe(size);
    for (let offset = 0; offset < size;) {
      const count = fs.readSync(0, buffer, offset, size - offset, null);
      if (!count) process.exit();
      offset += count;
    }
    return buffer;
  }
  function* packets() {
    for (;;) {
      const size = parseInt(read(4).toString(), 16);
      if (size === 0) return;
      yield read(size - 4);
    }
  }
  function send(...lines: string[]) {
    for (const line of lines) {
      const length = (4 + Buffer.byteLength(line))
        .toString(16)
        .padStart(4, "0");
      fs.writeFileSync(1, length + line);
    }
    fs.writeFileSync(1, "0000");
  }
  const expect = (line: string) => {
    if (![...packets()].some((packet) => packet.toString() === line + "\n"))
      throw new Error("Unsupported Git filter request");
  };
  expect("version=2");
  send("git-filter-server\n", "version=2\n");
  expect("capability=clean");
  send("capability=clean\n");
  for (;;) {
    expect("command=clean");
    const hash = crypto.createHash("sha256");
    let size = 0;
    let text = "";
    for (const packet of packets()) {
      size += packet.length;
      hash.update(packet);
      // LFS pointer files are shorter than 1024 bytes.
      if (size < 1024) text += packet.toString("latin1");
    }
    // Git LFS passes readable pointers through with their original line endings.
    const pointer =
      /^version (?:https:\/\/(?:git-lfs|hawser)\.github\.com\/spec\/v1|http:\/\/git-media\.io\/v\/2)\r?\n(?:ext-[ -~]+\r?\n)*oid sha256:[0-9a-f]{64}\r?\nsize [0-9]+(?:\r?\n)?$/;
    send("status=success\n");
    if (!size) send();
    else if (size < 1024 && pointer.test(text)) send(text);
    else
      send(
        `version https://git-lfs.github.com/spec/v1\noid sha256:${hash.digest("hex")}\nsize ${size}\n`,
      );
    send();
  }
}
