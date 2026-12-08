import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import type { CodexOptions, TurnOptions } from "@openai/codex-sdk";
import { expect } from "bun:test";
import type { ScanOptions } from "../../src/api.js";
import { TestClient } from "./api-client.js";
import { completedEvents, scanRuntimeDependencies } from "./api-events.js";

export async function prepareScanCaller(root: string) {
  const repo = join(root, "repo");
  const home = join(root, "home");
  const scanDir = join(root, "scan");
  await Promise.all(
    [repo, home, scanDir].map((dir) => mkdir(dir, { mode: 0o700 })),
  );
  return {
    root,
    repo,
    home,
    scanDir,
    environment: { CODEX_SECURITY_STATE_DIR: join(root, "state") },
  };
}

interface Invocation {
  route: "parent" | "direct";
  codex: CodexOptions;
  cwd: string | undefined;
  repository?: string;
  prompt: string;
  turn?: TurnOptions;
}

// Fail the selected engine after identifying the owner so a follow-up can resume it.
export async function observeDeepRoute(
  caller: Awaited<ReturnType<typeof prepareScanCaller>>,
  config: ConstructorParameters<typeof TestClient>[0],
  dependencies: ConstructorParameters<typeof TestClient>[1],
  options: ScanOptions = {},
) {
  const invocations: Invocation[] = [];
  const followUps: (Omit<Invocation, "route"> & { id: string })[] = [];
  const stop = new Error("captured direct or parent invocation");
  async function* capture(request: Invocation) {
    invocations.push(request);
    yield { type: "thread.started", thread_id: "owner" } as const;
    throw stop;
  }
  await using client = new TestClient(config, {
    ...scanRuntimeDependencies(caller.home, caller.scanDir),
    ...dependencies,
    createCodex: (codex) => ({
      startThread: ({ workingDirectory: cwd }) => ({
        id: null,
        runStreamed: async (prompt: string, turn?: TurnOptions) => ({
          events: capture({ route: "parent", codex, cwd, prompt, turn }),
        }),
      }),
      resumeThread: (id, { workingDirectory: cwd }) => ({
        id,
        async runStreamed(prompt: string, turn?: TurnOptions) {
          followUps.push({ id, codex, cwd, prompt, turn });
          return { events: completedEvents(id) };
        },
      }),
    }),
    async *runDeepScan({
      codexOptions: codex,
      scanDir: cwd,
      prompt,
      repository,
    }) {
      yield* capture({ route: "direct", codex, cwd, prompt, repository });
    },
  });
  await expect(
    client.run(caller.repo, { mode: "deep", ...options }),
  ).rejects.toBe(stop);
  expect(invocations).toHaveLength(1);
  expect(followUps).toHaveLength(options.postScanPrompt ? 1 : 0);
  return { ...invocations[0]!, followUps };
}
