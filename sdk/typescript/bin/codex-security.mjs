#!/usr/bin/env node
async function launch() {
  const [{ realpathSync }, { dirname, join }, { pathToFileURL }] =
    await Promise.all([
      import("node:fs"),
      import("node:path"),
      import("node:url"),
    ]);
  const entrypoint = process.argv[1];
  if (entrypoint === undefined) {
    throw new Error("Cannot resolve CLI entrypoint.");
  }
  const bin = dirname(realpathSync(entrypoint));
  // Keep local Docker execution out of scan routing, completions and MCP.
  if (process.argv[2] === "optimize-container" && !process.env.COMPLETE) {
    const container = join(bin, "optimize-container", "run.mjs");
    const { run } = await import(pathToFileURL(container).href);
    return run(process.argv.slice(3));
  }
  const cli = join(bin, "..", "dist", "cli.js");
  const { runCli } = await import(pathToFileURL(cli).href);
  return await runCli();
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
      `codex-security: Failed to start Codex Security: ${display}\n`,
    );
    process.exitCode = 2;
  },
);
