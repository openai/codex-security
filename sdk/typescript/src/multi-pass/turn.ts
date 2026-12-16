import type { JsonObject } from "../config.js";
import { isReviewRefusal } from "../deduplication/refusal.js";
import { CodexSecurityError } from "../errors.js";
import {
  createDependencyEvidenceCapture,
  isCommandEvidence,
} from "../validation/evidence-sources.js";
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
  }: {
    role: PatchRole["role"];
    directory: string;
    context: object;
    outputSchema: JsonObject;
    instructions?: string;
    onCommandOutput?: (output: string) => void;
  },
) {
  signal.throwIfAborted();
  const capture =
    role === "judge" || role === "solver"
      ? createDependencyEvidenceCapture({})
      : undefined;
  let verifiedCalls = 0;
  const policy = new AbortController();
  const prepared = await prepareFindingPrompt(JSON.stringify(context), (data) =>
    [flow.prompts[role], instructions, "Execution context (data):\n" + data]
      .filter(Boolean)
      .join("\n\n"),
  );
  try {
    const message = await run({
      directory,
      role,
      outputSchema,
      prompt: prepared.prompt,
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
        const evidence = capture?.(event);
        if (evidence && isCommandEvidence(evidence)) {
          const { output } = evidence.result;
          if (role !== "judge" || output !== null) verifiedCalls++;
          if (output !== null) onCommandOutput?.(output);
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
    await prepared[Symbol.asyncDispose]();
  }
}
