import { dirname, parse, relative } from "node:path";
import { CodexSecurityStdioTransport } from "./src/stdio-transport.js";

async function createServer() {
  if (process.argv.includes("--artifact-writer")) {
    const { createCodexSecurityArtifactWriterServer } =
      await import("./artifact-writer-main.js");
    return createCodexSecurityArtifactWriterServer();
  }
  const { createCodexSecurityServer } = await import("./server.js");
  return createCodexSecurityServer();
}

async function main(): Promise<void> {
  if (process.argv[2] === "--check-deep-scan-target") {
    const { checkSelectedTargets } =
      await import("./src/deep-scan/selected-targets.js");
    const { readFileSync } = await import("node:fs");
    try {
      // The Windows launcher parks at the drive root to avoid locking the
      // plugin. Git lookup protects cwd, so run just this short-lived check
      // from the bundled plugin directory, like the workbench helpers.
      if (
        process.platform === "win32" &&
        relative(parse(__dirname).root, process.cwd()) === ""
      )
        process.chdir(dirname(__dirname));
      process.stdout.write(
        checkSelectedTargets(JSON.parse(readFileSync(0, "utf8"))),
      );
    } catch (error) {
      console.error(error instanceof Error ? error.message : error);
      process.exitCode = 1;
    }
    return;
  }
  if (process.argv.includes("--deep-scan-engine")) {
    const { runCliDeepScan } = await import("./deep-scan-main.js");
    await runCliDeepScan();
    return;
  }
  const artifactWriter = process.argv.includes("--artifact-writer");
  const server = await createServer();
  await server.connect(
    new CodexSecurityStdioTransport(
      process.stdin,
      process.stdout,
      // Only scan checkpoints need more than the SDK's default 10 MiB buffer.
      { maxBufferSize: Infinity },
    ),
  );
  let closing = false;
  const close = async (exitCode?: number): Promise<void> => {
    if (closing) return;
    closing = true;
    if (exitCode !== undefined) process.exitCode = exitCode;
    await server.close().catch((error: unknown) => {
      console.error(
        artifactWriter
          ? "Codex Security artifact writer failed to close:"
          : "Codex Security MCP server failed to close:",
        error,
      );
    });
  };
  process.stdin.once("end", () => void close());
  process.once("SIGINT", () => void close(130));
  process.once("SIGTERM", () => void close(143));
}

main().catch((error) => {
  const deep = process.argv.includes("--deep-scan-engine");
  if (deep && error instanceof Error && process.connected)
    process.send?.({ event: "deep_scan.failed", stack: error.stack }, () => {});
  console.error(
    deep
      ? "Codex Security Deep Scan failed:"
      : process.argv.includes("--artifact-writer")
        ? "Codex Security artifact writer failed to start:"
        : "Codex Security MCP server failed to start:",
    deep && error instanceof Error ? error.message : error,
  );
  process.exitCode = 1;
});
