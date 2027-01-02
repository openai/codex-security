import type { RateLimit } from "./usage-schema";
import type { DatabaseSync } from "node:sqlite";
import { compareCodePoints } from "../helpers/json";
import { rolloutLines, stateDatabase } from "./rollout-files";
import { saveScanSessions, threads, type SessionLinks } from "./scan-thread";
import { usageReceipts } from "./usage-receipts";
import { readRolloutUsage } from "./rollout-usage";
import { transaction } from "./transaction";
import {
  discoverRollouts,
  usageRequest,
  usageScan,
  type UsageRequest,
} from "./usage-graph";
import { compareTokenQuality } from "./usage-merge";
import {
  addModelTokens,
  addTokens,
  emptyTokens,
  isoformat,
  timestamp,
  tokenFields,
  uncachedInput,
  UsageError,
  type Tokens,
} from "./usage-values";

function unavailable(
  reason: string,
  warnings?: Set<string>,
  rates?: RateLimit[],
) {
  return {
    coverage: "unavailable",
    source: "codex_rollout",
    threadCount: 0,
    warnings: [...new Set([reason, ...(warnings ?? [])])].sort(),
    ...(rates?.length ? { accountRateLimits: rates } : {}),
  };
}

export async function collectScanUsage(
  db: DatabaseSync,
  state: string,
  request: UsageRequest & { sessionLinks?: SessionLinks; live?: boolean },
  env: NodeJS.ProcessEnv,
  observed: bigint,
  completedAt?: string,
  completedTurnId?: string,
) {
  const scan = transaction(db, "BEGIN", () => usageScan(db, state, request));
  const { warnings } = scan;
  // Only registered roots belong in history. Live requests can add other IDs.
  const links = request.sessionLinks;
  if (links)
    for (const id of threads([...scan.owners, ...scan.workers]))
      links.set(id, null);
  const started = timestamp(scan.startedAt);
  if (started === undefined) return unavailable("scan_window_unavailable");
  // Live usage includes later validation. For a retry, bound rollout events
  // by the saved end time except for the identified completion turn.
  let ended = timestamp(completedAt) ?? observed;
  const runtime = usageReceipts(state, scan, started, ended, false, links);
  // Each SDK session can own a separate tree of spawned threads.
  for (const id of runtime.sessionIds) {
    scan.roots.add(id);
    scan.parents.add(id);
  }
  let index;
  try {
    const path = stateDatabase(env);
    if (path) index = await discoverRollouts(path, scan, started, ended);
  } catch {
    // A missing or unreadable index cannot invalidate the SDK receipts.
  }
  if (!index) warnings.add("codex_state_unavailable");
  if (!index?.sessions.size && !runtime.receipts.size)
    return unavailable(
      index ? "scan_thread_unavailable" : "codex_state_unavailable",
      warnings,
    );

  const missing = index?.missing ?? new Set(scan.roots);
  const excluded = new Set<string>();
  const accepted = new Map<string, { parent?: string; complete: boolean }>();
  const measured = new Map<string, Tokens>();
  const modelGroups = new Map<string, Map<string, Tokens>>();
  const rates = new Map<string, RateLimit>();
  let updated: bigint | undefined;
  function measure(id: string, tokens: Tokens, at?: bigint) {
    measured.set(id, tokens);
    if (at !== undefined && (updated === undefined || updated < at))
      updated = at;
  }
  for (const [id, session] of index?.sessions ?? []) {
    const parent = session.root ? undefined : session.parentThreadId;
    if (parent !== undefined && excluded.has(parent)) {
      excluded.add(id);
      continue;
    }
    if (parent !== undefined && !accepted.has(parent)) {
      missing.add(id);
      warnings.add("thread_lineage_incomplete");
      continue;
    }
    const usage = await readRolloutUsage(rolloutLines(session.path), {
      threadId: id,
      parentThreadId: parent,
      startedAt: started,
      completedAt: ended,
      completedTurnId: id === request.threadId ? completedTurnId : undefined,
      resumeOwner:
        scan.mode === "standard" &&
        !!scan.dedicated &&
        scan.continuation === id,
      isScanOwner: scan.mode === "deep" && scan.owner === id,
    }).catch(() => {
      missing.add(id);
      warnings.add("rollout_unavailable");
    });
    if (!usage) continue;
    if (usage.warnings.has("thread_outside_scan_window")) {
      excluded.add(id);
      continue;
    }
    for (const warning of usage.warnings) warnings.add(warning);
    if (
      usage.warnings.has("thread_identity_mismatch") ||
      usage.warnings.has("thread_ownership_unavailable")
    ) {
      missing.add(id);
      continue;
    }
    accepted.set(id, {
      parent: usage.parentThreadId,
      complete: !usage.warnings.size,
    });
    for (const [key, rate] of usage.rateLimits)
      if (!rates.has(key) || rates.get(key)!.observedAt < rate.observedAt)
        rates.set(key, rate);
    if (
      usage.warnings.has("token_usage_unavailable") ||
      usage.warnings.has("token_breakdown_unavailable")
    ) {
      missing.add(id);
      continue;
    }
    measure(id, usage.tokens, usage.tokensUpdatedAt);
    if (request.live && usage.models.size) modelGroups.set(id, usage.models);
  }

  // Directory matches may precede their parents. Follow verified spawn edges
  // from saved roots, including newly added descendants. Children of a shared
  // conversation always need their own registration or receipt.
  if (links) {
    const children = Map.groupBy(
      accepted.keys(),
      (id) => accepted.get(id)?.parent,
    );
    for (const parent of links.keys()) {
      const shared =
        scan.owners.includes(parent) &&
        !(scan.dedicated && parent === scan.continuation);
      for (const id of children.get(parent) ?? [])
        if (
          id !== parent &&
          (links.has(id) ||
            (!shared && index?.sessions.get(id)?.parentThreadId === parent))
        )
          links.set(id, parent);
    }
  }

  // A missing or rejected owner rollout never reaches the turn check in
  // readRolloutUsage. Worker receipts alone cannot establish completion.
  if (completedTurnId !== undefined && !measured.has(request.threadId))
    warnings.add("completion_turn_unavailable");

  // SDK receipts are cumulative. A larger subtotal improves measurement but
  // does not establish coverage for descendants or compaction requests.
  let usedReceipt = false;
  for (const [id, receipt] of runtime.receipts) {
    const native = measured.get(id);
    if (native && compareTokenQuality(receipt.tokens, native) <= 0) continue;
    // Reclassify cache writes when one model owns the entire thread.
    // Otherwise a stale group cannot borrow another thread's tokens.
    const group = modelGroups.get(id);
    if (native && group) {
      const only = group.size === 1 && group.entries().next().value;
      if (
        only &&
        only[1].inputTokens === receipt.tokens.inputTokens &&
        only[1].outputTokens === receipt.tokens.outputTokens
      )
        group.set(only[0], receipt.tokens);
      else if (
        tokenFields.some((key) => native[key] > receipt.tokens[key]) ||
        uncachedInput(native) > uncachedInput(receipt.tokens)
      )
        modelGroups.delete(id);
    }
    usedReceipt = true;
    measure(id, receipt.tokens, receipt.updated);
    // A completed SDK session can be ahead of its indexed rollout.
    const session = runtime.sessionIds.has(id);
    if (native && (session || native.totalTokens >= receipt.tokens.totalTokens))
      continue;
    accepted.set(id, { complete: false });
    missing.add(id);
    warnings.add(
      session
        ? "session_rollout_usage_incomplete"
        : "worker_rollout_usage_incomplete",
    );
  }
  for (const [id, { complete }] of accepted)
    if (complete) runtime.missing.delete(`thread:${id}`);
  if (runtime.missing.size) warnings.add("worker_usage_unavailable");
  const accountRateLimits = [...rates.keys()]
    .sort(compareCodePoints)
    .map((key) => rates.get(key)!);
  if (!accepted.size) return unavailable("scan_thread_unavailable", warnings);
  const noBreakdown = "token_breakdown_unavailable";
  if (!measured.size)
    return unavailable(
      warnings.has(noBreakdown) ? noBreakdown : "token_usage_unavailable",
      warnings,
      accountRateLimits,
    );
  const emptyRole = () => ({ ...emptyTokens(), threadCount: 0 });
  const byRole = { parent: emptyRole(), workers: emptyRole() };
  const tokens = emptyTokens();
  const scope = runtime.scope;
  const models = new Map<string, Tokens>();
  try {
    for (const [id, count] of measured) {
      const role = scan.parents.has(id) ? byRole.parent : byRole.workers;
      role.threadCount++;
      addTokens(role, count);
      scope.add(`thread:${id}`);
    }
    for (const role of Object.values(byRole)) {
      if (
        uncachedInput(role) < 0 ||
        role.totalTokens !== role.inputTokens + role.outputTokens
      )
        return unavailable(noBreakdown, warnings, accountRateLimits);
      addTokens(tokens, role);
    }
    for (const group of modelGroups.values())
      for (const [model, count] of group) addModelTokens(models, model, count);
  } catch (error) {
    // Individually safe counters can overflow when combined across threads.
    if (!(error instanceof UsageError)) throw error;
    return unavailable(noBreakdown, warnings, accountRateLimits);
  }
  for (const id of missing) runtime.missing.add(`thread:${id}`);
  for (const entry of runtime.missing) scope.add(entry);
  const missingThreadCount = runtime.missing.size;
  if (
    (usedReceipt || completedTurnId !== undefined) &&
    updated !== undefined &&
    updated > ended
  )
    ended = updated;
  const byModel = Array.from(models, ([model, count]) => ({ model, ...count }));
  // Live budget checks distinguish measured writes from legacy estimates.
  if (request.live)
    for (const count of [tokens, ...byModel])
      count.cacheWriteInputTokensReported ??= true;
  return {
    coverage: warnings.size || missingThreadCount ? "partial" : "complete",
    source: usedReceipt ? "codex_runtime" : "codex_rollout",
    ...tokens,
    threadCount: measured.size,
    coverageScope: [...scope].sort(compareCodePoints),
    byRole,
    ...(byModel.length ? { byModel } : {}),
    window: { startedAt: isoformat(started), endedAt: isoformat(ended) },
    observedAt: isoformat(observed),
    accountRateLimits,
    ...(updated === undefined ? {} : { tokensUpdatedAt: isoformat(updated) }),
    ...(missingThreadCount ? { missingThreadCount } : {}),
    ...(warnings.size ? { warnings: [...warnings].sort() } : {}),
  };
}

export async function collectTerminalUsage(
  db: DatabaseSync,
  state: string,
  scanId: string,
  completedAt: string,
  completion?: { threadId: string; turnId: string },
) {
  const sessionLinks: SessionLinks = new Map();
  const usage = await collectScanUsage(
    db,
    state,
    { scanId, threadId: completion?.threadId ?? "", sessionLinks },
    process.env,
    BigInt(Date.now()) * 1000n,
    completedAt,
    completion?.turnId,
  );
  saveScanSessions(db, scanId, sessionLinks);
  return usage;
}

export async function readScanUsage(
  db: DatabaseSync,
  state: string,
  payload: unknown,
) {
  const request = usageRequest.safeParse(payload);
  if (!request.success)
    throw new Error(
      "read-scan-usage requires a scanId, threadId and optional validationThreadId.",
    );
  return collectScanUsage(
    db,
    state,
    { ...request.data, live: true },
    process.env,
    BigInt(Date.now()) * 1000n,
  );
}
