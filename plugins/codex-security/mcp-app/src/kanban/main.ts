import { KanbanError } from "./types.ts";

async function main() {
  const [command, ...args] = process.argv.slice(2);
  if (command === "--snapshot-child" && process.send) {
    try {
      await (await import("./transfer.ts")).copySnapshotChild(args[0], args[1]);
    } finally {
      process.disconnect?.();
    }
    return;
  }
  const controller = new AbortController();
  for (const s of ["SIGINT", "SIGTERM"] as const)
    process.once(s, () => controller.abort());
  const opts = { signal: controller.signal, entrypoint: process.argv[1] };
  if (command === "mcp") {
    if (args.length === 1 && ["--help", "-h"].includes(args[0])) {
      await (await import("./cli.ts")).runCli(["help", "mcp"], opts);
      return;
    }
    if (args.length) throw new Error("Usage: kanban mcp");
    await (await import("./mcp.ts")).connectOperator(opts.signal);
  } else if (command === "worker") {
    await (await import("./worker/index.ts")).worker(args, opts);
  } else if (command === "agent") {
    await (await import("./worker/index.ts")).agent(args, opts.signal);
  } else {
    await (await import("./cli.ts")).runCli(process.argv.slice(2), opts);
  }
}
main().catch((error) => {
  const message = error instanceof Error ? error.message : String(error);
  console.error(
    error instanceof KanbanError && error.revision
      ? `${message} (current revision ${error.revision})`
      : message,
  );
  process.exitCode = 1;
});
