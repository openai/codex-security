import { availableParallelism } from "node:os";
import { createTraceCache } from "./cache.ts";
import { scopeSummary } from "./rule-config.ts";
import {
  discoveryPublisher,
  localProvider,
  sourceFileScopes,
} from "./provider.ts";
import type {
  DeferDiscovery,
  DiscoverText,
  PublishDiscovery,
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
  publish: PublishDiscovery,
) => Promise<ScopeResult>;

export async function processTrace(
  request: TraceRequest,
  lookup: Lookup,
  concurrency: number,
  signal?: AbortSignal,
  active = new Set<Promise<void>>(),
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
  };
  const scheduled = new Map<string, Scheduled>();
  const pending = new Set<Scheduled>();
  const deferred = new Map<Scheduled, DiscoverText>();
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

  const running = new Set<Promise<void>>();
  async function run(entry: Scheduled, finish?: DiscoverText) {
    const { node } = entry;
    const publish = discoveryPublisher(node, stopped);
    try {
      if (finish) {
        const status = await finish(publish);
        if (!stopped.aborted) {
          node.complete = status.complete;
          node.reason = status.reason;
        }
      } else {
        let additional: DiscoverText | undefined;
        const result = await lookup(
          node.scope,
          stopped,
          (work) => {
            additional = work;
          },
          publish,
        );
        if (stopped.aborted) return;
        node.complete = result.complete && !additional;
        node.reason = result.reason;
        node.evidence = result.evidence;
        if (result.ruleExecution) node.ruleExecution = result.ruleExecution;
        if (result.textMatches) node.textMatches = result.textMatches;
        if (result.omissions) node.omissions = result.omissions;
        entry.children = result.next;
        expand(entry);
        if (additional) deferred.set(entry, additional);
      }
    } catch (error) {
      if (!stopped.aborted) {
        node.complete = false;
        node.reason = error instanceof Error ? error.message : String(error);
      }
    }
  }

  // Register a waiting lookup before another trace can reclaim its slot
  // for supplemental work. Both phases share the same session limit.
  async function acquire(entry: Scheduled, finish?: DiscoverText) {
    while (active.size >= concurrency) {
      if (stopped.aborted) return;
      await Promise.race(active);
    }
    if (stopped.aborted) return;
    const task = run(entry, finish).finally(() => active.delete(task));
    active.add(task);
    return task;
  }

  function start(entry: Scheduled, finish?: DiscoverText) {
    const task = acquire(entry, finish).finally(() => running.delete(task));
    running.add(task);
  }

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
      (pending.size || running.size || deferred.size)
    ) {
      // Structural work has priority. A busy worker must not prevent another
      // worker from reporting text hits for a completed directory lookup.
      for (const entry of pending) {
        if (running.size >= concurrency) break;
        pending.delete(entry);
        start(entry);
      }
      for (const [entry, finish] of deferred) {
        if (running.size >= concurrency) break;
        deferred.delete(entry);
        start(entry, finish);
      }
      await Promise.race([interrupted.promise, ...running]);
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
  const active = new Set<Promise<void>>();
  const cache = createTraceCache();
  const lifetime = new AbortController();

  const lookup: Lookup = async (scope, signal, defer, publish) => {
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
    const result = await provider.run(scope, signal, { publish, defer });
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
  };

  return {
    trace(request: TraceRequest, signal?: AbortSignal) {
      const stop = signal
        ? AbortSignal.any([lifetime.signal, signal])
        : lifetime.signal;
      return processTrace(request, lookup, concurrency, stop, active);
    },
    async close() {
      lifetime.abort();
      await Promise.allSettled(active);
      cache.clear();
      provider.close?.();
    },
  };
}
