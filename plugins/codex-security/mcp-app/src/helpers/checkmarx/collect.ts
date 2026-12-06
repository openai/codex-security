import type { ChildProcess } from "node:child_process";
import { once } from "node:events";
import * as fs from "node:fs";
import { constants } from "node:os";
import { join } from "node:path";
import { filesystemErrorMessage, fsPath } from "../helper-files";
import { spawnTool } from "../inventory-git";
import { regular, windows } from "../inventory-paths";
import { windowsEnvironment, createCapture, sourceBoundary } from "./paths";
import { request, usage } from "./products";

function start(
  command: string,
  args: string[],
  env: Record<string, string>,
  blocked: ReturnType<typeof sourceBoundary>,
) {
  // libuv's execvp can interpret a damaged native image as a script.
  if (!windows) {
    if (fs.existsSync("/bin/bash") && !blocked("/bin/bash")) {
      // Bash checks the binary header on ENOEXEC and preserves byte paths.
      args.unshift("-p", "-c", 'unset PWD SHLVL; exec "$@"', "bash", command);
      command = "/bin/bash";
    } else {
      const values = [command, ...args, ...Object.values(env)];
      if (!process.execve || values.some((value) => !value.isWellFormed()))
        throw new Error(
          "Use Node.js 22.15+ with UTF-8 arguments and environment, or install /bin/bash.",
        );
      // Some Node versions abort on execve failure, so disable core files.
      const exec = "process.execve(process.argv[1],process.argv.slice(1))";
      args.unshift(
        process.execPath,
        "--no-warnings",
        "-e",
        exec,
        "--",
        command,
      );
      args.unshift("-c", 'ulimit -c 0 && exec "$@"', "sh");
      command = "/bin/sh";
    }
  }
  const { TEMP, TMP, TMPDIR, HOME = "", CX_CONFIG_FILE_PATH = "" } = env;
  return spawnTool(
    command,
    args,
    {
      cwd: TEMP,
      env,
      stdio: ["ignore", 2, 2],
      detached: !windows,
      windowsHide: true,
    },
    { TEMP, TMP, TMPDIR, HOME, CX_CONFIG_FILE_PATH },
  ).child;
}

export async function collectCheckmarxCommand(args: string[]) {
  let options;
  try {
    options = request(args);
    if (!options) {
      console.log(usage);
      return 0;
    }
  } catch (error) {
    console.error(filesystemErrorMessage(error));
    return 2;
  }

  let child: ChildProcess | undefined;
  let interrupted = 0;
  const ignored = process.env._CODEX_COLLECTOR_IGNORED?.split(" ") ?? [];
  function stop(signal: NodeJS.Signals) {
    if (interrupted || ignored.includes(signal)) return;
    interrupted = 128 + constants.signals[signal];
    if (child?.pid) {
      if (windows) child.kill();
      else {
        // A credential helper may still be alive after its parent exits.
        try {
          process.kill(-child.pid, "SIGKILL");
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "ESRCH")
            child.kill("SIGKILL");
        }
      }
    }
  }
  const signals: NodeJS.Signals[] = windows
    ? ["SIGINT", "SIGTERM"]
    : ["SIGINT", "SIGTERM", "SIGHUP"];
  for (const signal of signals) process.on(signal, stop);
  let capture: string | undefined;
  try {
    const blocked = sourceBoundary(options.source);
    const tool = await options.prepare(blocked);
    if (interrupted) return interrupted;
    capture = createCapture(blocked);
    const work = join(capture, "work");
    fs.mkdirSync(fsPath(work), { mode: 0o700 });
    const env: Record<string, string> = {
      ...windowsEnvironment,
      TMP: work,
      TEMP: work,
      TMPDIR: work,
    };
    const args = tool.args(work, env);
    child = start(tool.command, args, env, blocked);
    await once(child, "close");
    const { exitCode: code, signalCode: signal } = child;
    if (interrupted) return interrupted;
    if (code !== 0)
      throw new Error(
        `The Checkmarx tool exited with status ${signal ? -constants.signals[signal] : code}.`,
      );
    const report = join(work, tool.name);
    if (!regular(report))
      throw new Error(
        "The Checkmarx tool did not produce the requested report.",
      );
    tool.verify(report);
    fs.chmodSync(fsPath(report), 0o600);
    const saved = join(capture, tool.name);
    // Yield during cleanup so a signal received while parsing is delivered
    // before publishing the report.
    await fs.promises.rename(fsPath(report), fsPath(saved));
    await fs.promises.rm(fsPath(work), { recursive: true });
    if (interrupted) return interrupted;
    if (!saved.isWellFormed())
      throw new Error("Report path cannot be encoded as UTF-8.");
    fs.writeFileSync(1, saved + "\n");
    capture = undefined;
    return 0;
  } catch (error) {
    console.error(filesystemErrorMessage(error));
    return interrupted || 1;
  } finally {
    for (const signal of signals) process.removeListener(signal, stop);
    if (capture) fs.rmSync(fsPath(capture), { recursive: true, force: true });
  }
}
