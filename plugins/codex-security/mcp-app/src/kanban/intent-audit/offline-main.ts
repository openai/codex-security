import { realpath } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";
import { openLocalBoard } from "../index.ts";
import { inspectIntentAudit, runIntentAudit } from "./index.ts";
import { summarizeIntentAudit } from "./summary.ts";

const help = `Run a scripted audit of the bundled photo pickup fixture. No login or model needed.

node mcp/intent-audit.cjs --data DIR [--board ID] [--inspect | --seed-only] [--json]

  --data DIR   Store the board and its attachments here.
  --board ID   Resume this board. Omit to create one.
  --inspect    Read this board's current coverage and decisions (also works on live boards).
  --seed-only  Queue the first ticket and leave it ready for a worker.
  --json       Include full source citations and ticket lineage in the output.

To run with a model, call run_codex_security_example_audit in the installed plugin.`;

async function main() {
  const { values } = parseArgs({
    options: {
      help: { type: "boolean", short: "h" },
      data: { type: "string" },
      board: { type: "string" },
      inspect: { type: "boolean" },
      "seed-only": { type: "boolean" },
      json: { type: "boolean" },
    },
  });
  if (values.help) {
    console.log(help);
    return;
  }
  if (!values.data?.trim())
    throw new Error(
      "Choose a board directory with --data DIR. See --help for examples.",
    );
  const boardId = values.board;
  if (values.inspect && (!boardId || values["seed-only"]))
    throw new Error("Use --inspect with --board ID and without --seed-only.");
  if (boardId === "") throw new Error("Supply an ID after --board.");

  const pluginRoot = resolve(dirname(await realpath(process.argv[1])), "..");
  const connection = openLocalBoard({ dataDir: resolve(values.data) });
  const controller = new AbortController();
  const stop = () => controller.abort();
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  const context = { connection, pluginRoot, signal: controller.signal };
  try {
    const result =
      values.inspect && boardId
        ? await inspectIntentAudit({ ...context, boardId })
        : await runIntentAudit({
            ...context,
            mode: "offline",
            boardId,
            seedOnly: values["seed-only"],
            onBoard: (id) => console.error("Board " + id),
          });
    console.log(
      values.json
        ? JSON.stringify(result, null, 2)
        : summarizeIntentAudit(result),
    );
  } finally {
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
    connection.close();
  }
}
main().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});
