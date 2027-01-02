#!/usr/bin/env node
let daybreak = false;
async function launch() {
  const { existsSync, readFileSync, realpathSync } = await import("node:fs");
  const { pathToFileURL } = await import("node:url");
  const entrypoint = process.argv[1];
  if (entrypoint === undefined) {
    throw new Error("Cannot resolve CLI entrypoint.");
  }
  const launcher = pathToFileURL(realpathSync(entrypoint));
  const manifest = new URL("../package.json", launcher);
  daybreak =
    existsSync(manifest) &&
    JSON.parse(readFileSync(manifest, "utf8")).name === "@openai/daybreak";
  // Keep local Docker execution out of scan routing, completions and MCP.
  if (process.argv[2] === "optimize-container" && !process.env.COMPLETE) {
    const { run } = await import(
      new URL("./optimize-container/run.mjs", launcher)
    );
    return run(process.argv.slice(3), daybreak ? "daybreak" : "codex-security");
  }
  const { runCli } = await import(new URL("../dist/cli.js", launcher));
  return runCli();
}

void launch().then(
  (exitCode) => {
    process.exitCode = exitCode;
  },
  (error) => {
    const message = error instanceof Error ? error.message : String(error);
    const display = message.replaceAll(
      /[\u0000-\u0009\u000B-\u001F\u007F-\u009F\u2028\u2029]/gu,
      " ",
    );
    process.stderr.write(
      daybreak
        ? `daybreak: Failed to start Daybreak: ${display}\n`
        : `codex-security: Failed to start Codex Security: ${display}\n`,
    );
    process.exitCode = 2;
  },
);
