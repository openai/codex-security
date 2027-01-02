import { isUtf8 } from "node:buffer";
import { execFile } from "node:child_process";
import { parse, sep } from "node:path";
import { promisify } from "node:util";
import { localToolEnvironment } from "./multi-pass/environment.ts";
import { executablePathForSpawn } from "./executable-path.ts";

// Only Git reads the caller's config. Do not copy unrelated settings such as
// http.extraHeader, filters or hooks into a private checkout or helper.
export async function safeDirectory(
  repository: string,
  git: string,
  environment: NodeJS.ProcessEnv,
  signal?: AbortSignal,
) {
  const checkout = repository.replaceAll(sep, "/");
  // Git interprets a trailing /* as a grant for every checkout below it.
  if (checkout.endsWith("/*")) return "";
  const env = localToolEnvironment(environment);
  for (const key of Object.keys(env))
    if (/^GIT_(?!CONFIG_)/iu.test(key)) delete env[key];
  const { stdout } = await promisify(execFile)(
    executablePathForSpawn(git),
    [
      "config",
      "--show-scope",
      "--null",
      "--path",
      "--get-all",
      "safe.directory",
    ],
    {
      // Avoid repository-specific includes and resolve ~/ while HOME is available.
      cwd: parse(process.cwd()).root,
      env: { ...env, GIT_ALLOW_PROTOCOL: "", GIT_NO_LAZY_FETCH: "1" },
      signal,
      encoding: "buffer",
      maxBuffer: Infinity,
    },
  ).catch((error) => {
    if (error.code === 1) return { stdout: Buffer.alloc(0) }; // No entries.
    throw error;
  });
  // Unrelated paths need not be UTF-8. Compare the exact bytes of this checkout.
  const fields = stdout.toString("latin1").split("\0");
  const expected = Buffer.from(checkout).toString("latin1");
  let directory = "";
  for (let i = 0; i + 1 < fields.length; i += 2) {
    if (!["system", "global", "command"].includes(fields[i]!)) continue;
    const path = fields[i + 1]!.replaceAll(sep, "/");
    if (!path)
      directory = ""; // An empty entry resets earlier grants.
    else if (path === expected || path === expected + "/") directory = checkout;
  }
  return directory;
}

const worktreeCommands = new Set([
  "add",
  "apply",
  "commit",
  "diff",
  "read-tree",
  "status",
  "switch",
  "update-index",
  "update-ref",
  "write-tree",
]);

// Query the effective configuration in the same context as the operation.
export function worktreeConfig(args: readonly string[]) {
  let i = 0;
  while (args[i]?.startsWith("-"))
    i += ["-c", "-C", "--git-dir", "--work-tree"].includes(args[i]!) ? 2 : 1;
  const command = args[i];
  if (!command || !worktreeCommands.has(command)) return;
  const prefix = args.slice(0, i);
  return {
    // Match prefixes so Git cannot skip undecodable hook or driver names.
    query: [...prefix, ...configQuery("filter\\.|hook\\.")],
    command: (config: Buffer) => [
      ...prefix,
      "-c",
      "core.hooksPath=/dev/null",
      ...configOptions(config, command === "apply" ? "apply" : "compare"),
      ...args.slice(i),
    ],
  };
}

// Callers set core.fsmonitor=false. Matching it lets --get-regexp succeed
// even when no filter is configured.
function configQuery(pattern: string) {
  const keys = `^(core\\.fsmonitor$|${pattern})`;
  return ["config", "--null", "--get-regexp", keys];
}

const lfsPointer =
  /^[ \t\r\n]*version (?:https:\/\/(?:git-lfs|hawser)\.github\.com\/spec\/v1|http:\/\/git-media\.io\/v\/2)(?:\r?\n)+((?:ext-[ -~]+(?:\r?\n)+)*)oid sha256:([0-9a-f]{64})(?:\r?\n)+size \+?[0-9]+[ \t\r\n]*$/;

export const lfsSnapshot = {
  pointer: lfsPointer,
  query: [
    "-c",
    "core.fsmonitor=false",
    ...configQuery("filter\\.lfs\\.(clean|process)$"),
  ],
  options: (config: string) => configOptions(Buffer.from(config), "snapshot"),
};

type Filter = { clean?: string; process?: string; smudge?: string };

function overrideKey(key: string, kind: "filter" | "hook") {
  const bytes = Buffer.from(key, "latin1");
  if (key.includes("=") || !isUtf8(bytes))
    throw new Error(`Cannot override the configured Git ${kind}.`);
  return bytes.toString();
}

function configOptions(config: Buffer, mode: "compare" | "apply" | "snapshot") {
  const options: string[] = [];
  const commands = new Map<string, Filter>();
  for (const record of config.toString("latin1").split("\0")) {
    const split = record.indexOf("\n");
    const key = split < 0 ? record : record.slice(0, split);
    // Git 2.54+ runs configured hooks independently of core.hooksPath.
    // It also accepts hook.command with no subsection name.
    const hook = /^(hook(?:\..*)?)\.command$/s.exec(key);
    if (hook) {
      options.push("-c", overrideKey(hook[1]!, "hook") + ".enabled=false");
      continue;
    }
    const match = /^(filter\..*)\.(clean|process|smudge)$/s.exec(key);
    if (!match) continue;
    const name = overrideKey(match[1]!, "filter");
    const filter = commands.get(name) ?? {};
    filter[match[2] as keyof Filter] = split < 0 ? "" : record.slice(split + 1);
    commands.set(name, filter);
  }
  for (const [name, filter] of commands) {
    // Compare stale LFS files without running a checkout's filter commands.
    const lfs =
      mode !== "apply" &&
      name === "filter.lfs" &&
      filter.clean === "git-lfs clean -- %f" &&
      (!filter.process ||
        filter.process === "git-lfs filter-process" ||
        filter.process === "git-lfs filter-process --skip");
    // Private snapshots have no configured commands to disable.
    if (mode === "snapshot" && !lfs) continue;
    const replacement = lfs ? lfsComparison() : "";
    for (const setting of ["clean=", "process=" + replacement, "smudge="])
      options.push("-c", name + "." + setting);
    // Never unset an existing required flag. Read-only comparisons don't
    // need smudge, but a patch application can also write worktree files.
    if (filter.clean || filter.process || (mode === "apply" && filter.smudge))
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
  const script = quote(`(${compareLfs.toString()})(${lfsPointer})`);
  return `cd / && NODE_OPTIONS= BUN_OPTIONS= ${quote(runtime)} --input-type=commonjs -e ${script}`;
}

// Self-contained so Git needs no executable helper in the installed package.
function compareLfs(pointer: RegExp) {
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
