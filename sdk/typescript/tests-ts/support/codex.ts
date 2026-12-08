import type {
  CodexOptions,
  ThreadEvent,
  ThreadOptions,
  TurnOptions,
} from "@openai/codex-sdk";

export function codexWithRun<Run>(run: Run) {
  return { startThread: () => ({ run }) };
}

export function jsonCodex(response: () => unknown) {
  return codexWithRun(async () => ({
    finalResponse: JSON.stringify(response()),
  }));
}

export function captureCodexTurn(
  events: (signal: AbortSignal) => AsyncGenerator<ThreadEvent>,
) {
  const captured: {
    codex?: CodexOptions & { nativeProfile?: string };
    thread?: ThreadOptions;
    turn?: TurnOptions;
    prompt?: string;
  } = {};
  return {
    captured,
    createCodex: (options: CodexOptions) => {
      captured.codex = options;
      return {
        startThread: (options?: ThreadOptions) => {
          captured.thread = options;
          return {
            id: null,
            async runStreamed(prompt: string, options: TurnOptions) {
              captured.prompt = prompt;
              captured.turn = options;
              return { events: events(options.signal!) };
            },
          };
        },
      };
    },
  };
}

export function modelResponseText(response: unknown) {
  return typeof response === "string" ? response : JSON.stringify(response);
}

export function recordingCodex(response: unknown) {
  const calls: { prompt: string; thread: ThreadOptions; turn: TurnOptions }[] =
    [];
  const codex = {
    startThread(thread: ThreadOptions) {
      return {
        async run(prompt: string, turn: TurnOptions) {
          calls.push({ prompt, thread, turn });
          const value =
            typeof response === "function"
              ? response(calls.length, prompt)
              : response;
          return { finalResponse: modelResponseText(value) };
        },
      };
    },
  };
  return { codex, calls };
}
