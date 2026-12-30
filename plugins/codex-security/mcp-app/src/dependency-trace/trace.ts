import { availableParallelism } from "node:os";
import { createTraceCache } from "./cache.ts";
import { scopeSummary } from "./rule-config.ts";
import { localProvider, sourceFileScopes } from "./provider.ts";
import type {
  DeferDiscovery,
  ScopeResult,
  TraceProvider,
  TraceRequest,
  TraceResult,
  TraceScope,
} from "./types.ts";

// A native scan runs one job with a 256 MiB rule limit, plus process overhead.
// Leave headroom when many CPU threads share a small memory allocation.
const BYTES_PER_LOOKUP = 512 * 1024 * 1024;

export function traceConcurrency(
  // Bun reads navigator.hardwareConcurrency, which PDF.js can clear.
  threads = availableParallelism() ?? 1,
  availableBytes = process.availableMemory(),
): number {
  return Math.max(
    1,
    Math.min(threads, Math.floor(availableBytes / BYTES_PER_LOOKUP)),
  );
}

function scopeKey(scope: TraceScope) {
  return JSON.stringify([
    scope.kind,
    scope.package,
    scope.version,
    scope.symbol,
    scope.source_symbol,
    scope.source_terms,
    scope.files,
    scope.path,
    ...(scope.rules === undefined
      ? []
      : [scopeSummary(scope).ruleConfigSha256]),
  ]);
}

type Lookup = (
  scope: TraceScope,
  signal: AbortSignal,
  defer: DeferDiscovery,
) => Promise<ScopeResult>;

export async function processTrace(
  request: TraceRequest,
  lookup: Lookup,
  concurrency: number,
  signal?: AbortSignal,
): Promise<TraceResult> {
  signal?.throwIfAborted();
  const controller = new AbortController();
  const stopped = AbortSignal.any([
    controller.signal,
    ...(signal ? [signal] : []),
  ]);
  const deadline = setTimeout(() => controller.abort(), request.time_budget_ms);
  const interrupted = Promise.withResolvers<undefined>();
  const onStop = () => interrupted.resolve(undefined);
  stopped.addEventListener("abort", onStop, { once: true });
  type Scheduled = {
    node: TraceResult["scopes"][number];
    children: TraceScope[];
    finish?: () => Promise<ScopeResult>;
  };
  const scheduled = new Map<string, Scheduled>();
  const pending = new Set<Scheduled>();
  const deferred: Scheduled[] = [];
  const frontier = new Map<string, TraceScope>();
  const limits = new Set<string>();

  function schedule(scope: TraceScope, hops: number) {
    const key = scopeKey(scope);
    const existing = scheduled.get(key);
    if (existing !== undefined) {
      // A later completion can reveal a shorter path to an already visited
      // scope. Reuse its children at the new depth without another lookup.
      if (hops < existing.node.hops) {
        existing.node.hops = hops;
        expand(existing);
      }
      return;
    }
    if (hops > request.max_hops) {
      frontier.set(key, scope);
      return;
    }
    frontier.delete(key);
    const entry: Scheduled = {
      node: { scope, hops, evidence: [], complete: false },
      children: [],
    };
    scheduled.set(key, entry);
    pending.add(entry);
  }

  function expand({ node: { scope, hops }, children }: Scheduled) {
    // Scanning a discovered file batch is part of the same search.
    const discovery = scope.kind === "search" && scope.source_terms;
    for (const child of children) schedule(child, discovery ? hops : hops + 1);
  }

  const running = new Map<
    Scheduled,
    Promise<{ entry: Scheduled; result: ScopeResult }>
  >();
  try {
    const base = { package: request.package, version: request.version };
    const operation = {
      symbol: request.symbol,
      source_symbol: request.source_symbol,
      ...(request.rules === undefined
        ? {}
        : { rules: structuredClone(request.rules) }),
    };
    for (const path of request.paths ?? (request.files ? [] : ["."])) {
      schedule(
        {
          ...base,
          ...operation,
          source_terms: request.source_terms,
          kind: "search",
          path,
        },
        0,
      );
      if (request.symbol && !request.source_terms)
        schedule({ ...base, kind: "manifests", path }, 0);
    }
    for (const scope of sourceFileScopes(
      { ...base, ...operation, kind: "file" },
      request.files ?? [],
    ))
      schedule(scope, 0);
    while (
      !stopped.aborted &&
      (pending.size || running.size || deferred.length)
    ) {
      // Finish primary work first, even with a single worker. Resuming the same
      // scope neither consumes a hop nor discards evidence on a deadline.
      if (!pending.size && !running.size) {
        for (const entry of deferred) pending.add(entry);
        deferred.length = 0;
      }
      for (const entry of pending) {
        if (running.size >= concurrency) break;
        pending.delete(entry);
        const finish = entry.finish;
        entry.finish = undefined;
        const search = finish
          ? finish()
          : lookup(entry.node.scope, stopped, (work) => {
              entry.finish = work;
              deferred.push(entry);
            });
        const task = search.catch((error: unknown): ScopeResult => ({
          evidence: entry.node.evidence,
          next: entry.children,
          complete: false,
          reason: error instanceof Error ? error.message : String(error),
        }));
        running.set(
          entry,
          task.then((result) => ({ entry, result })),
        );
      }
      const done = await Promise.race([
        interrupted.promise,
        ...running.values(),
      ]);
      if (!done || stopped.aborted) break;
      const { entry, result } = done;
      running.delete(entry);
      const { node } = entry;
      node.complete = result.complete && !entry.finish;
      node.reason = result.reason;
      node.evidence = result.evidence;
      if (result.ruleExecution) node.ruleExecution = result.ruleExecution;
      if (result.textMatches) node.textMatches = result.textMatches;
      if (result.omissions) node.omissions = result.omissions;
      if (entry.children !== result.next) {
        entry.children = result.next;
        expand(entry);
      }
    }
    signal?.throwIfAborted();
    if (request.source_terms) {
      // Deduplicate overlapping directories without depending on scan timing.
      const seen = new Set<string>();
      for (const scopeId of [...scheduled.keys()].sort()) {
        const { node } = scheduled.get(scopeId)!;
        node.evidence = node.evidence.filter((item) => {
          const key = JSON.stringify(item);
          if (seen.has(key)) return false;
          seen.add(key);
          return true;
        });
      }
    }
    const scopes = Array.from(scheduled.values(), ({ node }) => node);
    if (stopped.aborted) limits.add("time budget");
    if (frontier.size) limits.add("hop limit");
    return {
      frontier: [...frontier.values()].slice(0, 12),
      complete: limits.size === 0 && scopes.every((entry) => entry.complete),
      limits: [...limits],
      scopes,
    };
  } finally {
    clearTimeout(deadline);
    stopped.removeEventListener("abort", onStop);
    controller.abort();
  }
}

// Every tool call in one check shares the native process slots and cache.
export function createDependencyTracer(
  root: string,
  provider: TraceProvider = localProvider(root),
  concurrency = traceConcurrency(),
) {
  const running = new Set<Promise<ScopeResult>>();
  const cache = createTraceCache();
  const lifetime = new AbortController();

  async function lookup(
    scope: TraceScope,
    signal: AbortSignal,
    defer: DeferDiscovery,
  ) {
    signal.throwIfAborted();
    const fingerprint = () =>
      provider.fingerprint?.(scope, signal).catch(() => undefined);
    const key = (identity: string) =>
      JSON.stringify([scopeKey(scope), identity]);
    const before = await fingerprint();
    if (before) {
      const cached = cache.read(key(before));
      if (cached) return cached;
    }
    signal.throwIfAborted();
    const result = await provider.run(scope, signal, (work) =>
      defer(() => acquire(work, signal)),
    );
    if (result.complete && result.fingerprint) {
      signal.throwIfAborted();
      if (result.fingerprint !== (await fingerprint())) {
        return {
          ...result,
          complete: false,
          reason: "Source changed during analysis.",
        };
      }
      if (!signal.aborted) cache.store(key(result.fingerprint), result);
    }
    return result;
  }

  async function acquire(
    work: () => Promise<ScopeResult>,
    signal: AbortSignal,
  ) {
    while (running.size >= concurrency) {
      signal.throwIfAborted();
      await Promise.race(running).catch(() => {});
    }
    signal.throwIfAborted();
    const task = work();
    running.add(task);
    try {
      return await task;
    } finally {
      running.delete(task);
    }
  }

  return {
    trace(request: TraceRequest, signal?: AbortSignal) {
      const stop = signal
        ? AbortSignal.any([lifetime.signal, signal])
        : lifetime.signal;
      return processTrace(
        request,
        (scope, signal, defer) =>
          acquire(() => lookup(scope, signal, defer), signal),
        concurrency,
        stop,
      );
    },
    async close() {
      lifetime.abort();
      await Promise.allSettled(running);
      cache.clear();
      provider.close?.();
    },
  };
}
