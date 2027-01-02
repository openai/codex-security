import { join } from "node:path";
import { sqliteDB } from "../schema.ts";
import { newId } from "../types.ts";
import { planSchema } from "./schemas.ts";
import type { Plan } from "./contracts.ts";

interface Binding {
  request: string;
  runId: string;
  boardId: string | null;
  plan: Plan;
}
const encode = (plan: Plan) => JSON.stringify(planSchema.parse(plan));

export function assertSamePlan(expected: Plan, actual: Plan) {
  if (encode(expected) !== encode(actual))
    throw new Error(
      "The source or board no longer matches the saved Thorough scan plan.",
    );
}

/** An imported or edited board is data. Only this local record of a Plan
 * request authorizes Run/Get to open a repository. It lives outside board
 * databases and is never populated by board import or worker reports. */
export function openBindings(dataDir: string) {
  const path = join(dataDir, "thorough.sqlite");
  const db = sqliteDB(path);
  try {
    db.exec(`CREATE TABLE IF NOT EXISTS runs(
      retry TEXT PRIMARY KEY, request TEXT NOT NULL, runId TEXT UNIQUE NOT NULL,
      boardId TEXT UNIQUE, plan TEXT NOT NULL
    ) STRICT`);
  } catch (error) {
    db.close();
    throw error;
  }
  function read(key: "boardId" | "retry", value: string): Binding | undefined {
    const row = db.prepare("SELECT * FROM runs WHERE " + key + "=?").get(value);
    if (row)
      return {
        request: String(row.request),
        runId: String(row.runId),
        boardId: row.boardId === null ? null : String(row.boardId),
        plan: planSchema.parse(JSON.parse(String(row.plan))),
      };
  }
  function retry(id: string, request: string) {
    const binding = read("retry", id);
    if (binding && binding.request !== request)
      throw new Error(
        "This requestId was already used with different scan inputs.",
      );
    return binding;
  }
  return {
    close() {
      db.close();
    },
    retry,
    reserve(id: string, request: string, plan: Plan) {
      // Save the resolved commit before board creation. If the process exits
      // during seeding, repeating the request repairs this exact board.
      db.prepare(
        "INSERT INTO runs(retry,request,runId,plan) VALUES(?,?,?,?) ON CONFLICT(retry) DO NOTHING",
      ).run(id, request, newId(), encode(plan));
      const binding = retry(id, request)!;
      assertSamePlan(binding.plan, plan);
      return binding;
    },
    bind(id: string, boardId: string) {
      const { changes } = db
        .prepare(
          "UPDATE runs SET boardId=? WHERE retry=? AND (boardId IS NULL OR boardId=?)",
        )
        .run(boardId, id, boardId);
      if (changes !== 1)
        throw new Error(
          "The saved scan is already bound to a different board.",
        );
    },
    lookup(boardId: string) {
      const binding = read("boardId", boardId);
      if (!binding)
        throw new Error("No Thorough scan was planned here for this board.");
      return binding;
    },
  };
}
