import { randomUUID } from "node:crypto";
import { cp, mkdir, readFile, rm } from "node:fs/promises";
import { join, relative } from "node:path";
import * as sdk from "../../sdk/typescript/dist/api.js";
import { deepScanOptions } from "../../sdk/typescript/dist/deep-config.js";
import {
  codexExecutableReadPaths,
  resolveCodexCommand,
} from "../../sdk/typescript/dist/runtime.js";
import type { CodexSecurity as Client } from "../../sdk/typescript/src/api.js";
import type { PreparedStandardEval } from "./fixtures.mts";
import { gradeResult, type Result } from "./grade.mts";
import {
  hashText,
  StateCleanupError,
  type RunReport,
  type Variant,
} from "./experiment.mts";

const { CodexSecurity, DEFAULT_DEPENDENCIES, scanAuthentication } =
  sdk as unknown as typeof import("../../sdk/typescript/src/api.js");
type Dependencies = NonNullable<ConstructorParameters<typeof CodexSecurity>[1]>;

export async function snapshotCodexExecutable(environment: NodeJS.ProcessEnv) {
  const command = resolveCodexCommand(environment).command;
  const paths = await codexExecutableReadPaths(command);
  return {
    command,
    files: await Promise.all(
      paths.map(async (path) => ({
        path,
        sha256: hashText(await readFile(path)),
      })),
    ),
  };
}

export function preflightStandardEval(
  environment: NodeJS.ProcessEnv,
  budgetMinutes: number,
) {
  if (scanAuthentication(environment).method !== "api_key") {
    throw new Error(
      "The Standard time-budget eval requires OPENAI_API_KEY or CODEX_API_KEY. Saved logins are not supported by this developer eval.",
    );
  }
  deepScanOptions({ mode: "standard", maxTimeMinutes: budgetMinutes });
}

interface GradedResult {
  report: RunReport;
  semanticResult: Result;
}

export interface ObservedSession {
  delegated: boolean;
  cliVersion: string | null;
  turns: { model: string | null; reasoningEffort: string | null }[];
}

function observedString(value: unknown) {
  return typeof value === "string" && value.trim() ? value : null;
}

export interface StandardRunOptions {
  model: string;
  reasoningEffort: string;
  pair: number;
  variant: Variant;
  maxTimeMinutes?: number;
  signal?: AbortSignal;
  observation: {
    prompt?: string;
    usage?: unknown;
    sessions?: ObservedSession[];
    archived?: GradedResult;
  };
}

export type StandardRunner = (
  prepared: PreparedStandardEval,
  options: StandardRunOptions,
) => Promise<GradedResult>;

export function createStandardRunner({
  stateRoot,
  outputRoot,
  environment = process.env,
  createClient = (config, dependencies) =>
    new CodexSecurity(
      config,
      { ...DEFAULT_DEPENDENCIES, ...dependencies },
      { surface: "sdk" },
    ),
  createCodex = DEFAULT_DEPENDENCIES.createCodex,
}: {
  stateRoot: string;
  outputRoot: string;
  environment?: NodeJS.ProcessEnv;
  createClient?: (
    config: ConstructorParameters<typeof CodexSecurity>[0],
    dependencies: Dependencies,
  ) => Pick<Client, "run" | "close">;
  createCodex?: Dependencies["createCodex"];
}): StandardRunner {
  return async (prepared, options) => {
    const stateDirectory = join(stateRoot, randomUUID());
    const scanDirectory = join(stateDirectory, "scan");
    const archiveDirectory = join(
      outputRoot,
      `pair-${options.pair}-${options.variant}`,
      "scan",
    );
    await mkdir(scanDirectory, { recursive: true, mode: 0o700 });
    const client = createClient(
      {
        pluginPath: prepared.runtime,
        codexOverrides: {
          model: options.model,
          model_reasoning_effort: options.reasoningEffort,
        },
      },
      {
        environment: {
          ...environment,
          CODEX_SECURITY_STATE_DIR: stateDirectory,
        },
        createCodex: async (settings) => {
          const codex = await createCodex(settings);
          return {
            startThread: (threadOptions) => {
              const thread = codex.startThread(threadOptions);
              return {
                get id() {
                  return thread.id;
                },
                runStreamed: (prompt, turnOptions) => {
                  options.observation.prompt ??= prompt;
                  return thread.runStreamed(prompt, turnOptions);
                },
              };
            },
          };
        },
      },
    );
    const current = new Map<string, ObservedSession>();
    const sessions: ObservedSession[] = [];
    let failure: unknown;
    let graded: GradedResult | undefined;
    try {
      const result = await client.run(prepared.repo, {
        onSessionEvent({ threadId, worker, event }) {
          const type = event["type"];
          if (type !== "session_meta" && type !== "turn_context") return;
          const payload = event["payload"];
          if (!payload || typeof payload !== "object") return;
          const fields = payload as Record<string, unknown>;
          let session = current.get(threadId);
          if (!session || type === "session_meta") {
            session = {
              delegated: worker !== undefined,
              cliVersion: null,
              turns: [],
            };
            current.set(threadId, session);
            sessions.push(session);
          }
          if (type === "session_meta") {
            session.cliVersion = observedString(fields["cli_version"]);
          } else {
            session.turns.push({
              model: observedString(fields["model"]),
              reasoningEffort: observedString(fields["effort"]),
            });
          }
        },
        mode: "standard",
        maxTimeMinutes: options.maxTimeMinutes,
        signal: options.signal,
        onMeasurement: ({ coverage, usage, missingThreadCount }) => {
          // Measurements are cumulative. Only complete totals belong in summary math.
          options.observation.usage =
            coverage === "complete"
              ? usage
              : { coverage, knownUsage: usage, missingThreadCount };
        },
        outputDir: scanDirectory,
      });
      options.observation.usage ??= result.turnResult.usage;
      const semanticResult = {
        findings: result.findings.findings,
        review: result.review,
        threatModel: result.threatModel,
      };
      graded = {
        semanticResult,
        report: {
          ...gradeResult(semanticResult, prepared.fixture),
          scanId: result.manifest.scan.id,
          scanDir: archiveDirectory,
          reportPath: join(
            archiveDirectory,
            relative(result.scanDir, result.reportPath),
          ),
        },
      };
      return graded;
    } catch (error) {
      failure = error;
      throw error;
    } finally {
      options.observation.sessions = sessions;
      const failures: unknown[] = failure === undefined ? [] : [failure];
      try {
        await client.close();
      } catch (error) {
        failures.push(error);
      }
      try {
        await cp(scanDirectory, archiveDirectory, { recursive: true });
        if (graded) options.observation.archived = graded;
      } catch (error) {
        failures.push(error);
      }
      try {
        await rm(stateDirectory, { recursive: true, force: true });
      } catch (error) {
        failures.push(error);
        throw new StateCleanupError(failures, failures.map(String).join("\n"));
      }
      if (failures.length > 1)
        throw new AggregateError(failures, failures.map(String).join("\n"));
      if (failures.length === 1 && failure === undefined) throw failures[0];
    }
  };
}
