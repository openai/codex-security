import { spawn } from "node:child_process";
import { once } from "node:events";
import {
  lstat,
  mkdtemp,
  open,
  realpath,
  rm,
  stat,
  unlink,
  writeFile,
} from "node:fs/promises";
import { createServer, request, type IncomingHttpHeaders } from "node:http";
import { createConnection } from "node:net";
import { basename, dirname, join } from "node:path";
import { newId } from "../types.ts";
import { message, within } from "./files.ts";
import type { WorkerOptions } from "./options.ts";
import { executable, managed, type Supervisor } from "./supervisor.ts";

export const guestWork = "/work",
  guestBundle = "/run/kanban.cjs";
const guestSocket = "/run/inference.sock";

// Serialize struct sock_filter for bwrap --seccomp. bwrap installs it before
// the first guest instruction, so every Node thread and descendant inherits it.
export function seccomp(arch: string) {
  if (arch !== "x64" && arch !== "arm64")
    throw new Error("isolated guests require x86-64 or arm64 Linux");
  const x64 = arch === "x64";
  type Instruction = [code: number, yes: number, no: number, value: number];
  const load = (offset: number): Instruction => [0x20, 0, 0, offset];
  const equal = (value: number, yes: number, no: number): Instruction => [
    0x15,
    yes,
    no,
    value,
  ];
  const ret = (value: number): Instruction => [0x06, 0, 0, value];
  const deny = ret(0x50001); // SECCOMP_RET_ERRNO | EPERM
  const program: Instruction[] = [
    load(4),
    equal(x64 ? 0xc000003e : 0xc00000b7, 1, 0),
    ret(0x80000000),
    load(0),
    [0x45, 0, 1, 0x40000000],
    deny, // x32 syscall ABI
  ];
  // keyctl, add_key, request_key, io_uring_setup, bpf, perf_event_open, open_by_handle_at
  for (const nr of x64
    ? [250, 248, 249, 425, 321, 298, 304]
    : [219, 217, 218, 425, 280, 241, 265])
    program.push(equal(nr, 0, 1), deny);
  program.push(
    equal(x64 ? 41 : 198, 1, 0),
    equal(x64 ? 53 : 199, 0, 5), // socket, socketpair
    load(16),
    equal(1, 3, 0),
    equal(2, 2, 0),
    equal(10, 1, 0),
    deny, // AF_UNIX, AF_INET, AF_INET6
    ret(0x7fff0000),
  );
  const bytes = Buffer.alloc(program.length * 8);
  for (const [i, [code, yes, no, k]] of program.entries()) {
    bytes.writeUInt16LE(code, i * 8);
    bytes[i * 8 + 2] = yes;
    bytes[i * 8 + 3] = no;
    bytes.writeUInt32LE(k, i * 8 + 4);
  }
  return bytes;
}

export interface Isolation {
  bwrap: string;
  root: string;
  socket: string;
  privateDir: string;
}
export function sandboxArgs(
  iso: Isolation,
  bundle: string,
  work: string,
  verdict?: string,
) {
  const args = [
    iso.bwrap,
    "--unshare-all",
    "--unshare-user",
    "--unshare-pid",
    "--unshare-net",
    "--disable-userns",
    "--new-session",
    "--die-with-parent",
    "--cap-drop",
    "ALL",
    "--seccomp",
    "3",
    "--clearenv",
    "--setenv",
    "PATH",
    "/usr/local/bin:/usr/bin:/bin",
    "--setenv",
    "HOME",
    "/home/agent",
    "--setenv",
    "CODEX_HOME",
    "/home/agent/.codex",
    "--setenv",
    "LANG",
    "C.UTF-8",
    "--ro-bind",
    iso.root,
    "/",
    "--proc",
    "/proc",
    "--dev",
    "/dev",
    "--tmpfs",
    "/tmp",
    "--tmpfs",
    "/home",
    "--dir",
    "/home/agent",
    "--dir",
    "/home/agent/.codex",
    "--tmpfs",
    "/run",
    "--ro-bind",
    bundle,
    guestBundle,
    "--symlink",
    guestBundle,
    "/run/kanban",
    "--ro-bind",
    iso.socket,
    guestSocket,
  ];
  if (verdict !== undefined) {
    if (dirname(verdict) !== work)
      throw new Error(
        "verifier requires a verdict output within its workspace",
      );
    args.push(
      "--ro-bind",
      work,
      guestWork,
      "--bind",
      verdict,
      join(guestWork, basename(verdict)),
    );
  } else args.push("--bind", work, guestWork);
  return [
    ...args,
    "--chdir",
    guestWork,
    "--",
    "node",
    guestBundle,
    "worker",
    "_inference",
  ];
}

export async function launch(
  supervisor: Supervisor,
  iso: Isolation | undefined,
  target: string[],
  opts: Parameters<typeof managed>[2] & { verdict?: string },
) {
  if (!iso) return managed(supervisor, target, opts);
  const command = [
    ...sandboxArgs(iso, supervisor.entrypoint, opts.dir, opts.verdict),
    ...target,
  ];
  if (opts.verdict)
    await writeFile(opts.verdict, "", { mode: 0o600, flag: "wx" });
  const path = join(iso.privateDir, "filter-" + newId()),
    bytes = seccomp(process.arch);
  // Each bwrap gets its own open file description, positioned at byte zero.
  const file = await open(path, "wx+", 0o600);
  try {
    await unlink(path);
    if (
      (await file.write(bytes, 0, bytes.length, 0)).bytesWritten !==
      bytes.length
    )
      throw new Error("incomplete seccomp filter");
    await managed(supervisor, command, { ...opts, filter: file.fd });
  } finally {
    await file.close();
  }
}

export async function isolation(
  opts: WorkerOptions,
  supervisor: Supervisor,
  signal: AbortSignal,
) {
  if (!opts.rootfs && !opts.socket) return undefined;
  if (process.platform !== "linux" || !opts.rootfs || !opts.socket)
    throw new Error(
      "Linux, --isolated-rootfs and --inference-socket are required together",
    );
  const [root, socket, privateDir, bwrap] = await Promise.all([
    realpath(opts.rootfs),
    realpath(opts.socket),
    realpath(opts.dir),
    executable("bwrap"),
  ]);
  if (within(root, privateDir) || within(privateDir, root))
    throw new Error(
      "use a dedicated clean runtime image separate from the worker directory and host root",
    );
  for (const dir of ["proc", "dev", "home", "tmp", "run", "work"]) {
    if (
      !(await lstat(join(root, dir)).then(
        (s) => s.isDirectory(),
        () => false,
      ))
    )
      throw new Error("image needs a directory at /" + dir);
  }
  if (!(await stat(socket)).isSocket())
    throw new Error(
      "--inference-socket must name a dedicated inference relay Unix socket",
    );
  const iso = { root, socket, privateDir, bwrap };
  const dir = await mkdtemp(join(privateDir, "isolation-probe-"));
  try {
    await launch(supervisor, iso, [opts.codex, "--version"], {
      dir,
      task: "",
      signal: AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
    });
  } catch (e) {
    throw new Error("isolation startup probe: " + message(e), { cause: e });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
  return iso;
}

function endToEnd(headers: IncomingHttpHeaders) {
  const result = { ...headers };
  for (const key of [
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    ...(headers.connection ?? "")
      .toLowerCase()
      .split(",")
      .map((k) => k.trim()),
  ])
    delete result[key];
  return result;
}

// Runs in the guest network namespace. The destination is always the mounted,
// inference-only socket, including when the client supplies an absolute URL.
export function inferenceProxy(socket: string) {
  return createServer(
    { headersTimeout: 10_000, requestTimeout: 0 },
    (req, res) => {
      if (req.method !== "POST" || req.url?.split("?")[0] !== "/v1/responses") {
        res.writeHead(404).end();
        return;
      }
      const upstream = request(
        {
          socketPath: socket,
          path: req.url,
          method: "POST",
          headers: { ...endToEnd(req.headers), host: "inference" },
        },
        (response) => {
          res.writeHead(response.statusCode ?? 502, endToEnd(response.headers));
          response.on("error", (e) => res.destroy(e)).pipe(res);
        },
      );
      upstream.on("error", (e) => {
        if (res.headersSent) res.destroy(e);
        else res.writeHead(502).end();
      });
      res.on("close", () => upstream.destroy());
      req.on("error", (e) => upstream.destroy(e)).pipe(upstream);
    },
  );
}

export async function insideInference(
  [codex, ...args]: string[],
  signal?: AbortSignal,
) {
  if (!codex) throw new Error("missing guest Codex executable");
  signal?.throwIfAborted();
  const probe = createConnection(guestSocket);
  try {
    await once(probe, "connect", { signal: AbortSignal.timeout(2_000) });
  } finally {
    probe.destroy();
  }
  const proxy = inferenceProxy(guestSocket);
  try {
    proxy.listen(0, "127.0.0.1");
    await once(proxy, "listening");
    const address = proxy.address();
    if (!address || typeof address === "string")
      throw new Error("missing guest loopback listener");
    const opts = [
      "-c",
      'model_provider="kanban"',
      "-c",
      'model_providers.kanban.name="Kanban inference relay"',
      "-c",
      `model_providers.kanban.base_url="http://127.0.0.1:${address.port}/v1"`,
      "-c",
      'model_providers.kanban.wire_api="responses"',
    ];
    const child = spawn(codex, [...opts, ...args], {
      stdio: "inherit",
      signal,
    });
    const [code, killed] = await once(child, "close");
    if (killed) throw new Error("guest Codex terminated by " + killed);
    if (code) process.exitCode = code;
  } finally {
    proxy.close();
    proxy.closeAllConnections();
  }
}
