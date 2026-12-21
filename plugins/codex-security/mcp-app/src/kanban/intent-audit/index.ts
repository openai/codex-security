import { join } from "node:path";
import type { StructuredReviewExecutor } from "../review-executor.ts";
import { runCodexTicket } from "../codex-worker.ts";
import type { BoardConnection } from "../index.ts";
import { newId } from "../types.ts";
import { locate, readFixture, pin, policy, sink } from "./fixture.ts";
import { readReceipt, type Mode } from "./records.ts";
import { replay } from "./replay.ts";
import { preparation, schedule, seed, stages } from "./workflow.ts";

interface Context {
  pluginRoot: string;
  connection: BoardConnection;
  signal?: AbortSignal;
}
export type IntentAuditOptions = Context & {
  boardId?: string;
  onBoard?: (id: string) => void;
  seedOnly?: boolean;
} & (
    | { mode: "live"; executor: StructuredReviewExecutor }
    | { mode: "offline"; executor?: StructuredReviewExecutor }
  );

function definition(mode: Mode) {
  return {
    name: "Photo pickup · " + (mode === "live" ? "Codex" : "scripted replay"),
    prompt: `Photo pickup intent audit v1 · ${mode} · static source trace\nFixture SHA-256 ${pin}\nScope includes the pickup policy, label operation and both of its callers.`,
    stages,
  };
}
function savedMode(prompt?: string): Mode {
  for (const mode of ["live", "offline"] as const)
    if (prompt === definition(mode).prompt) return mode;
  throw new Error(
    "This board does not describe the shipped photo pickup audit.",
  );
}

export async function runIntentAudit(options: IntentAuditOptions) {
  const {
    connection,
    pluginRoot,
    mode,
    signal = new AbortController().signal,
  } = options;
  const fixture = await readFixture(pluginRoot);
  const board = options.boardId
    ? await connection.call("board", { board_id: options.boardId }, signal)
    : await connection.call(
        "board-save",
        { board: definition(mode), request_id: newId() },
        signal,
      );
  const boardId = board.id!;
  if (savedMode(board.prompt) !== mode)
    throw new Error("Keep live and scripted reviews on separate boards.");
  options.onBoard?.(boardId);

  const files = await Promise.all(
    fixture.files.map(async (f) => {
      const uploaded = await connection.put(join(fixture.dir, f.path), signal);
      if (uploaded.digest !== f.digest)
        throw new Error(f.path + " changed during upload.");
      return uploaded;
    }),
  );
  await connection.call(
    "create",
    {
      board_id: boardId,
      ticket: { ...seed, files },
      request_id: "photo-pickup-seed/" + boardId,
    },
    signal,
  );

  if (!options.seedOnly) {
    const executor =
      mode === "offline" ? (options.executor ?? replay) : options.executor;
    if (!executor)
      throw new Error("Live audit requires a configured Codex worker.");
    const prepare = preparation(connection, fixture, mode);
    for (const wave of schedule) {
      const results = await Promise.allSettled(
        wave.map((stage, i) =>
          runCodexTicket({
            connection,
            boardId,
            executor,
            prepare,
            signal,
            stage,
            worker: `${mode}/${stage}/${i + 1}`,
            workingDirectory: fixture.dir,
          }),
        ),
      );
      for (const r of results) if (r.status === "rejected") throw r.reason;
    }
  }
  return inspectIntentAudit({ connection, boardId, pluginRoot, signal });
}

export async function inspectIntentAudit({
  connection,
  boardId,
  pluginRoot,
  signal,
}: Context & { boardId: string }) {
  const fixture = await readFixture(pluginRoot);
  const q = { board_id: boardId };
  const mode = savedMode((await connection.call("board", q, signal)).prompt);
  const cards = await connection.call("find", q, signal);
  const tickets = await Promise.all(
    cards.map(async ({ id }) => {
      const { ticket } = await connection.call(
        "show",
        { ...q, ticket_id: id },
        signal,
      );
      const { revision, title, status, parent, dependencies, hold, closed } =
        ticket;
      const receipt = closed
        ? await readReceipt(connection, ticket, mode, signal)
        : undefined;
      return {
        id,
        revision,
        title,
        status,
        parent,
        dependencies,
        hold,
        receipt,
      };
    }),
  );
  for (const { receipt } of tickets)
    for (const input of receipt?.inputs ?? [])
      if (
        !tickets.some(
          (t) =>
            t.id === input.id &&
            t.receipt?.publication.revision === input.revision,
        )
      )
        throw new Error(
          "A decision refers to a superseded publication on " + input.id,
        );

  const receipts = tickets.flatMap((t) => (t.receipt ? [t.receipt] : []));
  const validation = receipts
    .map((r) => r.body)
    .find((b) => b.kind === "validation");
  const inventory = fixture.files.map((f) => {
    const isPolicy = f.path === policy;
    const quote = isPolicy
      ? f.text.trimEnd()
      : f.text.slice(f.text.indexOf("export function")).trimEnd();
    const unit = locate(fixture, { path: f.path, quote });
    const record = receipts.find((r) =>
      f.path === policy || f.path === sink
        ? r.body.kind === "belief"
        : r.body.kind === "assessment" && r.body.path === f.path,
    );
    return {
      subject: isPolicy
        ? "pickup policy"
        : quote.slice("export function ".length, quote.indexOf("(")),
      ...unit,
      reviewedBy: record?.publication ?? null,
    };
  });
  const unresolved = validation?.decisions.some(
    (d) => d.disposition === "unresolved",
  );
  const complete =
    inventory.every((u) => u.reviewedBy) &&
    tickets.every((t) => t.receipt) &&
    !!validation &&
    !unresolved;
  return { boardId, mode, snapshot: pin, complete, inventory, tickets };
}
export type IntentAuditResult = Awaited<ReturnType<typeof inspectIntentAudit>>;

export { summarizeIntentAudit } from "./summary.ts";
