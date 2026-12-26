import type * as SDK from "@openai/codex-sdk";

export interface CodexProfileOptions extends Omit<SDK.CodexOptions, "config"> {
  codexPathOverride: string;
  profileName?: string;
  requestedPermissionProfile?: string;
  config?: Record<string, unknown>;
}

export type ProfileThreadOptions = Omit<
  SDK.ThreadOptions,
  "modelReasoningEffort"
> & {
  modelReasoningEffort?: string;
};

// Native exec may omit usage or individual counters. The adapter defaults
// cache writes to zero but preserves whether the counter was reported.
type ProfileUsage = Partial<SDK.Usage> & {
  cache_write_input_tokens: number;
  cache_write_input_tokens_reported?: false;
};
type NativeUsage = { usage?: ProfileUsage | null };
type ProfileEvent =
  | Exclude<SDK.ThreadEvent, SDK.TurnCompletedEvent>
  | (Omit<SDK.TurnCompletedEvent, "usage"> & NativeUsage);

export interface ProfileThread {
  readonly id: string | null;
  runStreamed(
    input: string,
    options?: SDK.TurnOptions,
  ): Promise<{ events: AsyncGenerator<ProfileEvent> }>;
  run(
    input: string,
    options?: SDK.TurnOptions,
  ): Promise<Omit<SDK.RunResult, "usage"> & NativeUsage>;
}

export function createCodexProfileClient(options: CodexProfileOptions): {
  startThread(options?: ProfileThreadOptions): ProfileThread;
  resumeThread(id: string, options?: ProfileThreadOptions): ProfileThread;
};
