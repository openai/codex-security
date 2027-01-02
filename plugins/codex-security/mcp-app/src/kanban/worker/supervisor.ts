import { spawn, type StdioOptions } from "node:child_process";
import { once } from "node:events";
import { constants, readFileSync } from "node:fs";
import { access, open, readlink, stat } from "node:fs/promises";
import { Socket } from "node:net";
import { delimiter, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { CodexEvents, RateLimitError, terminalRateLimit } from "./progress.ts";

export async function executable(name: string) {
  for (const dir of name.includes("/")
    ? [""]
    : (process.env.PATH ?? "")
        .split(delimiter)
        .filter((s) => s.startsWith("/"))) {
    const path = resolve(dir, name);
    try {
      await access(path, constants.X_OK);
      if ((await stat(path)).isFile()) return path;
    } catch {
      continue;
    }
  }
  throw new Error("executable not found: " + name);
}

export async function lockDirectory(dir: string) {
  if (process.platform !== "linux")
    throw new Error("worker process supervision requires Linux");
  const flock = await executable("flock");
  const lock = await open(
    resolve(dir, ".worker.lock"),
    constants.O_RDWR | constants.O_CREAT | constants.O_NOFOLLOW,
    0o600,
  );
  try {
    // flock operates on the shared open file description. The lock survives
    // the helper and stays held by all guardians even if the worker is killed.
    const child = spawn(flock, ["-xn", "3"], {
      stdio: ["ignore", "ignore", "inherit", lock.fd],
    });
    if ((await once(child, "exit"))[0] !== 0)
      throw new Error(
        "workdir is in use by another worker or its exiting processes",
      );
    return lock;
  } catch (error) {
    await lock.close();
    throw error;
  }
}

// tini -s adopts orphaned descendants even when they setsid(). Keep its main
// child alive until it has waited for them all. Freeze the reaper only while
// signalling a batch, so none of those PIDs can be reaped and reused mid-batch.
function children(parent: number) {
  return readFileSync(`/proc/${parent}/task/${parent}/children`, "utf8")
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .map(Number)
    .filter((pid) => pid !== process.pid);
}
async function reap(parent: number) {
  while (children(parent).length) {
    try {
      process.kill(parent, "SIGSTOP");
      while (
        !/^State:\s+[Tt]\b/m.test(
          readFileSync(`/proc/${parent}/status`, "utf8"),
        )
      ) {
        if (process.ppid !== parent) throw new Error("worker subreaper exited");
        await sleep(1);
      }
      for (const pid of children(parent)) {
        try {
          process.kill(pid, "SIGKILL");
        } catch (e) {
          if ((e as NodeJS.ErrnoException).code !== "ESRCH") throw e;
        }
      }
    } finally {
      if (process.ppid === parent) process.kill(parent, "SIGCONT");
    }
    await sleep(10);
  }
}

export async function guardian(args: string[], signal?: AbortSignal) {
  const [mode, cmd, ...argv] = args;
  if (!cmd || !["seccomp", "plain"].includes(mode))
    throw new Error("missing managed command");
  const parent = process.ppid;
  if (
    !/\/(?:docker-init|tini(?:-static)?)$/.test(
      await readlink(`/proc/${parent}/exe`),
    )
  )
    throw new Error("guardian requires a tini subreaper");
  children(parent); // Check procfs before starting the first child.
  const life = new Socket({ fd: 3, readable: true, writable: false });
  try {
    signal?.throwIfAborted();
    const child = spawn(cmd, argv, {
      stdio:
        mode === "seccomp" ? ["inherit", "inherit", "inherit", 5] : "inherit",
    });
    const stop = () => {
      child.kill("SIGKILL");
    };
    const exited = once(child, "exit");
    life.once("end", stop).once("error", stop).resume();
    signal?.addEventListener("abort", stop, { once: true });
    try {
      const [code, killed] = await exited;
      if (killed) throw new Error("terminated by " + killed);
      if (code) process.exitCode = code;
    } finally {
      signal?.removeEventListener("abort", stop);
    }
  } finally {
    life.destroy();
    await reap(parent);
  }
}

export interface Supervisor {
  entrypoint: string;
  lock: number;
  tini: string;
}

// Closing fd 3, including by host crash, revokes the process. "close" is
// emitted after the reaper exits and all its diagnostic streams have drained.
export async function managed(
  supervisor: Supervisor,
  command: string[],
  opts: {
    dir: string;
    task: string;
    signal: AbortSignal;
    observe?: (label: string) => void;
    filter?: number;
  },
) {
  const { dir, task, signal, observe, filter } = opts;
  signal.throwIfAborted();
  const env =
    filter === undefined
      ? Object.fromEntries(
          Object.entries(process.env).filter(
            ([key]) => !key.startsWith("KANBAN_") && !key.startsWith("TINI_"),
          ),
        )
      : {};
  const stdio: StdioOptions = ["pipe", "pipe", "pipe", "pipe", supervisor.lock];
  if (filter !== undefined) stdio.push(filter);
  const child = spawn(
    supervisor.tini,
    [
      "-s",
      "--",
      process.execPath,
      supervisor.entrypoint,
      "worker",
      "_run",
      filter === undefined ? "plain" : "seccomp",
      ...command,
    ],
    { cwd: dir, env, detached: true, stdio },
  );
  const closed = once(child, "close");
  const stop = () => {
    child.stdio[3]?.destroy();
  };
  signal.addEventListener("abort", stop, { once: true });
  let tail: Buffer = Buffer.alloc(0);
  const append = (chunk: string | Buffer) => {
    tail = Buffer.concat([tail, Buffer.from(chunk)]).subarray(-4096);
  };
  const parser = observe && new CodexEvents(observe, append);
  child.stdout?.on("data", (data) =>
    parser ? parser.write(data) : append(data),
  );
  child.stderr?.on("data", append);
  let inputError: Error | undefined;
  child.stdin
    ?.on("error", (error: NodeJS.ErrnoException) => {
      if (error.code !== "EPIPE") {
        inputError = error;
        stop();
      }
    })
    .end(task);
  try {
    const [code, killed] = await closed;
    signal.throwIfAborted();
    if (inputError) throw inputError;
    if (code !== 0) {
      const diag = tail.toString().trim();
      throw new (terminalRateLimit(diag) ? RateLimitError : Error)(
        `Codex exited (${killed ?? code})\n${diag}`,
      );
    }
  } finally {
    signal.removeEventListener("abort", stop);
    stop();
  }
}
