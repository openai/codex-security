import { spawn } from "node:child_process";
import { mkdir, mkdtemp, realpath, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

export const hostedCommand = ["validate", "session"];

export async function runPaths(values, prefix) {
  const cli = values.cli && (await realpath(resolve(values.cli)));
  const cache = values.cache && resolve(values.cache);
  const out = values.out
    ? resolve(values.out)
    : await mkdtemp(join(tmpdir(), prefix));
  if (values.out) await mkdir(out, { mode: 0o700 });
  return { cli, cache, out };
}

export function startRun(out) {
  const controller = new AbortController();
  for (const name of ["SIGINT", "SIGTERM"]) {
    process.once(name, () => {
      process.exitCode = name === "SIGINT" ? 130 : 143;
      controller.abort();
    });
  }
  console.log("Results: " + out);
  return controller.signal;
}

export async function invokeCli(cli, repo, args, { input, signal } = {}) {
  const child = spawn(process.execPath, [cli, ...args], {
    cwd: repo,
    signal,
    stdio: ["pipe", "pipe", "pipe"],
  });
  const stdout = [];
  let stderr = "";
  child.stdout.on("data", (chunk) => stdout.push(chunk));
  child.stderr.setEncoding("utf8").on("data", (s) => {
    stderr += s;
  });
  const done = new Promise((accept, reject) => {
    child.on("error", reject);
    child.stdin.on("error", (error) => {
      if (error.code !== "EPIPE") reject(error);
    });
    child.on("close", (code, signal) =>
      accept({ code, signal, stdout: Buffer.concat(stdout), stderr }),
    );
  });
  child.stdin.end(input === undefined ? undefined : JSON.stringify(input));
  return done;
}

export async function writeCliLogs(dir, { code, stdout, stderr }) {
  await writeFile(join(dir, "stderr.log"), stderr, { mode: 0o600 });
  if (code !== 0) {
    await writeFile(join(dir, "stdout.log"), stdout, { mode: 0o600 });
  }
}
