import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import type { CodexOptions, TurnOptions } from "@openai/codex-sdk";
import { expect } from "bun:test";
import type { ScanOptions } from "../../src/api.js";
import { TestClient } from "./api-client.js";
import { scanRuntimeDependencies } from "./api-events.js";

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

// Stop immediately before the selected engine would start external work.
export async function observeDeepRoute(
  caller: Awaited<ReturnType<typeof prepareScanCaller>>,
  config: ConstructorParameters<typeof TestClient>[0],
  dependencies: ConstructorParameters<typeof TestClient>[1],
  options: ScanOptions = {},
) {
  const invocations: Invocation[] = [];
  const stop = new Error("captured direct or parent invocation");
  function capture(request: Invocation): never {
    invocations.push(request);
    throw stop;
  }
  await using client = new TestClient(config, {
    ...scanRuntimeDependencies(caller.home, caller.scanDir),
    ...dependencies,
    canRunDirectDeepScan: () => true,
    createCodex: (codex) => ({
      startThread: ({ workingDirectory: cwd }) => ({
        id: null,
        runStreamed: async (prompt: string, turn?: TurnOptions) =>
          capture({ route: "parent", codex, cwd, prompt, turn }),
      }),
    }),
    async *runDeepScan({
      codexOptions: codex,
      scanDir: cwd,
      prompt,
      repository,
    }) {
      capture({ route: "direct", codex, cwd, prompt, repository });
    },
  });
  try {
    await client.run(caller.repo, { mode: "deep", ...options });
  } catch (error) {
    if (error !== stop) throw error;
  }
  expect(invocations).toHaveLength(1);
  return invocations[0]!;
}
