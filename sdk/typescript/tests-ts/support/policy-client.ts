import { mkdirSync } from "node:fs";
import { join } from "node:path";
import type {
  CodexOptions,
  ThreadEvent,
  ThreadOptions,
  TurnOptions,
} from "@openai/codex-sdk";
import { mock } from "bun:test";
import type {
  CodexSecurityConfig,
  SecurityPolicyStage,
  SecurityPolicyOptions,
} from "../../src/index.js";
import { completedTurn, preparedRuntime } from "./api-events.js";
import { rejecting } from "./errors.js";
import { InternalSecurity } from "./internal-security.js";
import { stageResult } from "./security-policy.js";
import { completedMessage } from "./usage-rollout.js";

export function createPolicyClient(
  f: { root: string; repository: string; outputDir: string },
  options: {
    stream?: (
      stage: SecurityPolicyStage,
      signal: AbortSignal,
    ) => AsyncGenerator<ThreadEvent>;
    onRevision?: () => Promise<void>;
    secureOutput?: (path: string) => Promise<void>;
    surface?: "cli" | "sdk";
    config?: CodexSecurityConfig | Record<string, unknown>;
    environment?: NodeJS.ProcessEnv;
  } = {},
) {
  const codexHome = join(f.root, "codex-home");
  const ambientHome = join(f.root, "ambient [codex-home]{fixture}");
  mkdirSync(codexHome, { recursive: true, mode: 0o700 });
  const runtime = preparedRuntime(codexHome);
  Object.assign(runtime.environment, options.environment);
  const createCodex = mock((_config: CodexOptions) => {
    return {
      startThread: (threadOptions: ThreadOptions) => {
        const stage = stages[threads.length]!;
        threads.push(threadOptions);
        return {
          id: null,
          async runStreamed(prompt: string, turn: TurnOptions) {
            prompts.push(prompt);
            turns.push(turn);
            return {
              events:
                options.stream?.(stage, turn.signal!) ?? policyEvents(stage),
            };
          },
        };
      },
    };
  });
  const threads: ThreadOptions[] = [];
  const prompts: string[] = [];
  const turns: TurnOptions[] = [];
  const stages: SecurityPolicyStage[] = [
    "architecture",
    "threat_model",
    "policy",
  ];
  const prepare = mock(async () => runtime);
  const security = new InternalSecurity(
    { ...options.config },
    {
      environment: {
        CODEX_HOME: ambientHome,
        CODEX_SECURITY_STATE_DIR: join(f.root, "state"),
        ...options.environment,
      },
      prepareRuntime: prepare,
      preparePolicyOutputDirectory: async (path: string) => {
        await options.secureOutput?.(path);
      },
      repositoryRevision: async () => {
        await options.onRevision?.();
        return "synthetic-revision";
      },
      runWorkbench: rejecting("Policy generation must not register a scan."),
      createCodex,
    },
    { surface: options.surface ?? "sdk" },
  );
  return {
    ...f,
    ambientHome,
    ambientCredentialsGlob: join(
      f.root,
      "ambient [[]codex-home[]][{]fixture[}]",
      "{auth.json,config.toml,*.config.toml,.*.config.toml.tmp}",
    ),
    security,
    runtime,
    threads,
    prompts,
    turns,
    prepare,
    configuration: () => createCodex.mock.lastCall![0],
    generate: (options: SecurityPolicyOptions = {}) =>
      security.generatePolicy(f.repository, {
        outputDir: f.outputDir,
        ...options,
      }),
    preflight: (options: SecurityPolicyOptions = {}) =>
      security.preflightPolicy(f.repository, {
        outputDir: f.outputDir,
        ...options,
      }),
    [Symbol.asyncDispose]: () => security.close(),
  };
}

export async function* policyEvents(
  stage: SecurityPolicyStage,
  result = stageResult(stage),
): AsyncGenerator<ThreadEvent> {
  yield { type: "thread.started", thread_id: `policy-${stage}` };
  yield { type: "turn.started" };
  yield completedMessage("result", JSON.stringify(result));
  yield completedTurn({ input_tokens: 100, output_tokens: 10 });
}
