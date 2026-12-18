import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import type {
  CodexOptions,
  ThreadEvent,
  TurnCompletedEvent,
  Usage,
} from "@openai/codex-sdk";
import { CodexSecurity, runScanEvents } from "../../src/api.js";
import type { ScanOptions } from "../../src/index.js";
import { PLUGIN_ROOT, copyCompletedScan } from "../plugin-root.js";

type PreparedRuntime = Awaited<
  ReturnType<
    NonNullable<
      NonNullable<
        ConstructorParameters<typeof CodexSecurity>[1]
      >["prepareRuntime"]
    >
  >
>;

export async function prepareScanDirectories(root: string) {
  const repository = join(root, "repository");
  const codexHome = join(root, "codex-home");
  const scanDir = join(root, "scan");
  await mkdir(repository);
  await mkdir(codexHome);
  await mkdir(scanDir, { mode: 0o700 });
  return { repository, codexHome, scanDir };
}

export function preparedRuntime(
  codexHome: string,
  marketplaceRoot = PLUGIN_ROOT,
): PreparedRuntime {
  return {
    codexHome,
    deepScanConfigPath: join(codexHome, "deep-scan.toml"),
    plugin: {
      pluginRoot: PLUGIN_ROOT,
      marketplaceRoot,
      installedRoot: PLUGIN_ROOT,
      marketplaceName: "codex-security-sdk",
      name: "codex-security",
      version: "0.1.0",
    },
    environment: {},
    credentialsAvailable: true,
  };
}

export function scanRuntimeDependencies(codexHome: string, scanDir: string) {
  return {
    prepareRuntime: async () => preparedRuntime(codexHome),
    prepareOutputDir: async () => scanDir,
    repositoryRevision: async () => "deadbeef",
  };
}

export type ScanObserverName = Parameters<
  NonNullable<ScanOptions["onObserverError"]>
>[0];

type ScanEventOptions = Omit<
  Parameters<typeof runScanEvents>[0],
  "thread" | "events" | "signal" | "scanDir" | "pluginRoot" | "expectation"
> & { abortController?: AbortController };

export function completedTurn(
  usage: Pick<Usage, "input_tokens" | "output_tokens"> & Partial<Usage> = {
    input_tokens: 10,
    output_tokens: 3,
    cached_input_tokens: 2,
    reasoning_output_tokens: 1,
  },
): TurnCompletedEvent {
  return {
    type: "turn.completed",
    usage: {
      input_tokens: usage.input_tokens,
      cached_input_tokens: usage.cached_input_tokens ?? 0,
      cache_write_input_tokens: usage.cache_write_input_tokens ?? 0,
      output_tokens: usage.output_tokens,
      reasoning_output_tokens: usage.reasoning_output_tokens ?? 0,
    },
  };
}

export async function* completedEvents(
  threadId = "thread-1",
  events?: AsyncIterable<ThreadEvent>,
): AsyncGenerator<ThreadEvent> {
  yield { type: "thread.started", thread_id: threadId };
  yield { type: "turn.started" };
  if (events) yield* events;
  else {
    yield {
      type: "item.completed",
      item: { id: "message-1", type: "agent_message", text: "scan complete" },
    };
  }
  yield completedTurn();
}

export function runEvents(
  scanDir: string,
  events: AsyncGenerator<ThreadEvent>,
  options: Partial<ScanEventOptions> = {},
  repositoryRevision = "deadbeef",
): ReturnType<typeof runScanEvents> {
  return runScanEvents({
    thread: { id: null },
    events,
    signal: (options.abortController ?? new AbortController()).signal,
    scanDir,
    scanId: "scan_example_001",
    pluginRoot: PLUGIN_ROOT,
    model: "gpt-5.6-sol",
    ...options,
    expectation: {
      repository: "/repository",
      repositoryRevision,
      target: { kind: "repository", paths: [] },
      mode: "standard",
      pluginVersion: "0.1.0",
    },
  });
}

export async function* failedEvents(
  message = "Could not draft fixes.",
): AsyncGenerator<ThreadEvent> {
  yield { type: "turn.failed", error: { message } };
}

export function completedCodex(root: string, threadId: string | null = null) {
  return (_options: CodexOptions) =>
    codexWithStream(async () => {
      await copyCompletedScan(root);
      return { events: completedEvents() };
    }, threadId);
}

export function collectObserverErrors(errors: [ScanObserverName, string][]) {
  return (observer: ScanObserverName, error: unknown) => {
    errors.push([observer, (error as Error).message]);
  };
}

export function codexWithStream<Run>(
  runStreamed: Run,
  threadId: string | null = null,
) {
  return { startThread: () => ({ id: threadId, runStreamed }) };
}

export function codexFactory<Run>(
  runStreamed: Run,
  threadId: string | null = null,
) {
  return () => codexWithStream(runStreamed, threadId);
}
