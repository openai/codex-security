import type { JsonObject } from "./host.js";
import { isReviewRefusal } from "../deduplication/refusal.js";
import { CodexSecurityError } from "../errors.js";
import { prepareFindingPrompt } from "../finding-prompt.js";
import { asRecord } from "../record.js";
import type { ReviewerRole } from "./contracts.js";
import { flow } from "./prompts.js";

export interface PatchRole {
  role: "solver" | ReviewerRole | "judge";
  prompt: string;
  outputSchema: JsonObject;
}

export type RunPatchTurn = (
  turn: PatchRole & {
    directory: string;
    signal: AbortSignal;
    onEvent(event: Readonly<Record<string, unknown>>): void;
  },
) => Promise<string>;

export async function runPatchTurn(
  run: RunPatchTurn,
  signal: AbortSignal,
  {
    role,
    directory,
    context,
    outputSchema,
    onCommandOutput,
    instructions,
    inlinePrompt,
  }: {
    role: PatchRole["role"];
    directory: string;
    context: object;
    inlinePrompt?: boolean;
    outputSchema: JsonObject;
    instructions?: string;
    onCommandOutput?: (output: string) => void;
  },
) {
  signal.throwIfAborted();
  let verifiedCalls = 0;
  const policy = new AbortController();
  const render = (data: string) =>
    [flow.prompts[role], instructions, "Execution context (data):\n" + data]
      .filter(Boolean)
      .join("\n\n");
  const data = JSON.stringify(context);
  // The host can mount a role workspace without mounting local prompt files.
  const prepared = inlinePrompt
    ? undefined
    : await prepareFindingPrompt(data, render);
  try {
    const message = await run({
      directory,
      role,
      outputSchema,
      prompt: prepared?.prompt ?? render(data),
      signal: AbortSignal.any([signal, policy.signal]),
      onEvent(event) {
        const params = asRecord(event["params"]);
        const method = event["method"];
        if (method === "error" || method === "turn/completed") {
          const error = asRecord(
            params?.["error"] ?? asRecord(params?.["turn"])?.["error"],
          );
          const detail = String(error?.["message"] ?? "");
          if (error && isReviewRefusal(detail, error["codexErrorInfo"]))
            policy.abort(
              new CodexSecurityError(
                detail || "Codex blocked the repair turn.",
              ),
            );
        }
        if (
          (role === "judge" || role === "solver") &&
          method === "item/completed"
        ) {
          const item = asRecord(params?.["item"]);
          if (
            item?.["type"] === "commandExecution" &&
            item["status"] === "completed" &&
            item["exitCode"] === 0 &&
            typeof item["command"] === "string" &&
            typeof item["cwd"] === "string" &&
            (typeof item["aggregatedOutput"] === "string" ||
              item["aggregatedOutput"] === null)
          ) {
            const output = item["aggregatedOutput"];
            if (role !== "judge" || output !== null) verifiedCalls++;
            if (typeof output === "string") onCommandOutput?.(output);
          }
        }
      },
    });
    policy.signal.throwIfAborted();
    signal.throwIfAborted();
    // Keep the answer intact until the judge response is checked for duplicate keys.
    if (!message.trimStart().startsWith("{") && isReviewRefusal(message))
      throw new CodexSecurityError(message);
    return { message, verifiedCalls };
  } catch (error) {
    policy.signal.throwIfAborted();
    throw error;
  } finally {
    await prepared?.[Symbol.asyncDispose]();
  }
}
