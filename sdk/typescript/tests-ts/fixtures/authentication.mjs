import { spawn } from "node:child_process";
import { existsSync, writeFileSync, writeSync } from "node:fs";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { setTimeout as delay } from "node:timers/promises";

async function codex(args, pidFile, instructions) {
  const command = (...expected) => isDeepStrictEqual(args, expected);
  if (command("login", "--with-api-key")) {
    const input = await process.stdin.reduce((text, chunk) => text + chunk, "");
    if (input.trim() !== "secret-key") {
      console.error("wrong key");
      process.exitCode = 2;
    } else if (pidFile) {
      return actions.interruptible("persist", "", pidFile);
    }
  } else if (command("login", "status")) {
    console.log("Logged in using ChatGPT");
  } else if (command("login", "--device-auth")) {
    if (pidFile) return actions.interruptible("ignore", instructions, pidFile);
    console.error("Listening on http://localhost:1455.");
    console.error("Listening on http://localhost.:1455.");
    console.error("Listening on http://callback.localhost:1455.");
    console.error("Listening on http://127.0.0.2:1455.");
    console.error("Listening on http://2130706433:1455.");
    console.error("Listening on http://0x7f000001:1455.");
    console.error("Listening on http://0.0.0.0:1455.");
    console.error("Listening on http://[::1]:1455.");
    console.error("Listening on http://[::]:1455.");
    console.error("Listening on http://[::ffff:127.0.0.1]:1455.");
    console.error("Listening on http://[::ffff:0.0.0.0]:1455.");
    console.error("Listening on http://[::127.0.0.1]:1455.");
    console.error(
      'Open "\u001b[32mhttps://127.auth.example.test/device\u001b[0m"',
    );
    console.error("Enter this one-time code");
    console.error("\u001b[36m8356-V2EGR\u001b[0m");
  } else if (!command("logout")) {
    console.error("unexpected args: " + JSON.stringify(args));
    process.exitCode = 3;
  }
}

async function emit(message, pidFile) {
  if (pidFile) writeFileSync(pidFile, String(process.pid));
  writeSync(2, message);
  while (pidFile && existsSync(pidFile)) await delay(25);
}

function watchdog(pidFile) {
  setTimeout(() => {
    if (pidFile) writeFileSync(pidFile, "expired");
    process.exit(1);
  }, 10_000).unref();
}

const actions = {
  codex: (...args) => codex(args),
  pendingLogin: (pidFile, instructions, ...args) =>
    codex(args, pidFile, instructions),
  write(message, exitCode = "0") {
    process.stderr.write(message, (error) =>
      process.exit(error ? 2 : Number(exitCode)),
    );
  },
  async verbose(stream, instructions) {
    if (instructions) {
      process.stderr.write(instructions);
      await delay(10);
    }
    process[stream].write("verbose authentication output ".repeat(3_000), () =>
      process.exit(0),
    );
  },
  interruptible(termination, instructions, pidFile) {
    process.on("SIGTERM", () => {
      if (termination === "persist") {
        writeFileSync(join(process.env.CODEX_HOME, "auth.json"), "late write");
      }
      if (termination !== "ignore") process.exit(0);
    });
    watchdog(pidFile);
    return emit(instructions, pidFile);
  },
  afterExit(exitCode, ...args) {
    // spawn installs the inherited descriptor before the parent can exit.
    spawn(
      process.execPath,
      [process.argv[1], "descendant", String(process.pid), ...args],
      {
        stdio: ["ignore", "ignore", "inherit"],
      },
    ).unref();
    process.exitCode = Number(exitCode);
  },
  async descendant(parentPid, message, pidFile) {
    watchdog(pidFile);
    while (true) {
      try {
        process.kill(Number(parentPid), 0);
      } catch (error) {
        if (error.code === "ESRCH") break;
        throw error;
      }
      await delay(25);
    }
    return emit(message, pidFile);
  },
};

const [action, ...args] = process.argv.slice(2);
await actions[action](...args);
