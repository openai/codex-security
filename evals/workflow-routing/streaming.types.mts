import type {
  Codex,
  ThreadEvent,
} from "../../sdk/typescript/node_modules/@openai/codex-sdk/dist/index.js";
import type { EvalCodex } from "../secret-discovery/harness.mts";
import type { RoutingCodex } from "./harness.mts";

type StructuredOptions = Parameters<
  ReturnType<EvalCodex["startThread"]>["runStreamed"]
>[1];
type RoutingOptions = Parameters<
  ReturnType<RoutingCodex["startThread"]>["runStreamed"]
>[1];
type Double = {
  startThread(): {
    runStreamed(): Promise<{ events: AsyncIterable<ThreadEvent> }>;
  };
};
type Accepts<T, Input extends T> = Input;

export type StreamedClientChecks = [
  Accepts<EvalCodex & RoutingCodex, Codex>,
  Accepts<EvalCodex & RoutingCodex, Double>,
  Accepts<RoutingOptions, { signal: AbortSignal }>,
  Accepts<StructuredOptions, { signal: AbortSignal; outputSchema: unknown }>,
  // @ts-expect-error Routing turns require a cancellation signal.
  Accepts<RoutingOptions, {}>,
  // @ts-expect-error Structured turns also require a cancellation signal.
  Accepts<StructuredOptions, { outputSchema: unknown }>,
  // @ts-expect-error Structured turns require an output schema.
  Accepts<StructuredOptions, { signal: AbortSignal }>,
  // @ts-expect-error A client requiring a schema cannot handle schema-free turns.
  Accepts<RoutingCodex, EvalCodex>,
];
