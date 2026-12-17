import type { DatabaseSync } from "node:sqlite";
import { compareCodePoints } from "../helpers/json";
import { isRecord } from "../record";
import { rolloutLines, stateDatabase } from "./rollout-files";
import { quality, usageReceipts } from "./usage-receipts";
import { readRolloutUsage } from "./rollout-usage";
import { transaction } from "./transaction";
import { discoverRollouts, usageScan, type Session } from "./usage-graph";
import {
  addTokens,
  emptyTokens,
  isoformat,
  timestamp,
  uncachedInput,
  UsageRequiresPython,
  type RateLimit,
  type Tokens,
} from "./usage-values";

type Request = {
  scanId: string;
  threadId: string;
  validationThreadId?: string;
};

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
  request: Request,
  env: NodeJS.ProcessEnv,
  observed: bigint,
  completedTurnId?: string,
  completedAt?: string,
) {
  const scan = transaction(db, "BEGIN", () => usageScan(db, request));
  const { warnings } = scan;
  const started = timestamp(scan.startedAt);
  if (started === undefined) return unavailable("scan_window_unavailable");
  // Live reads include validation after completion. Finalization admits only
  // the bound completion turn beyond the stored window.
  let ended =
    completedAt !== undefined
      ? (timestamp(completedAt) ?? observed)
      : completedTurnId === undefined
        ? observed
        : (timestamp(scan.completedAt) ?? observed);
  const runtime = usageReceipts(state, scan, started, ended);
  // Each SDK session can own a separate tree of spawned threads.
  for (const id of runtime.sessionIds) {
    scan.roots.add(id);
    scan.parents.add(id);
  }
  const graph = stateDatabase(env);
  let sessions = new Map<string, Session>();
  let missing = new Set(scan.roots);
  if (graph) {
    try {
      ({ sessions, missing } = await discoverRollouts(
        graph,
        scan,
        started,
        ended,
      ));
    } catch (error) {
      if (error instanceof UsageRequiresPython) throw error;
      warnings.add("codex_state_unavailable");
    }
  } else warnings.add("codex_state_unavailable");
  if (!sessions.size && !runtime.receipts.size)
    return unavailable(
      warnings.has("codex_state_unavailable")
        ? "codex_state_unavailable"
        : "scan_thread_unavailable",
      warnings,
    );

  const excluded = new Set<string>();
  const accepted = new Set<string>();
  const complete = new Set<string>();
  const measured = new Map<string, Tokens>();
  const rates = new Map<string, RateLimit>();
  let updated: bigint | undefined;
  function measure(id: string, tokens: Tokens, at?: bigint) {
    measured.set(id, tokens);
    if (at !== undefined && (updated === undefined || updated < at))
      updated = at;
  }
  for (const [id, session] of sessions) {
    const parent = session.parentThreadId;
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
    }).catch((error: unknown) => {
      if (error instanceof UsageRequiresPython) throw error;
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
    accepted.add(id);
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
    if (!usage.warnings.size) complete.add(id);
    measure(id, usage.tokens, usage.tokensUpdatedAt);
  }

  // SDK receipts are cumulative. A larger subtotal improves measurement but
  // does not establish coverage for descendants or compaction requests.
  let usedReceipt = false;
  for (const [id, receipt] of runtime.receipts) {
    const native = measured.get(id);
    if (native && quality(receipt.tokens, native) <= 0) continue;
    usedReceipt = true;
    accepted.add(id);
    measure(id, receipt.tokens, receipt.updated);
    if (runtime.sessionIds.has(id)) {
      // A completed SDK session can be ahead of its indexed rollout.
      if (!native) {
        missing.add(id);
        warnings.add("session_rollout_usage_incomplete");
      }
    } else if (!native || native.totalTokens < receipt.tokens.totalTokens) {
      complete.delete(id);
      missing.add(id);
      warnings.add("worker_rollout_usage_incomplete");
    }
  }
  for (const id of runtime.missing)
    if (!complete.has(id)) {
      missing.add(id);
      warnings.add("worker_usage_unavailable");
    }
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
  for (const id of missing)
    scope.add(id.startsWith("worker-attempt:") ? id : `thread:${id}`);
  if (
    (usedReceipt || completedTurnId !== undefined) &&
    updated !== undefined &&
    updated > ended
  )
    ended = updated;
  return {
    coverage: warnings.size || missing.size ? "partial" : "complete",
    source: usedReceipt ? "codex_runtime" : "codex_rollout",
    ...tokens,
    threadCount: measured.size,
    coverageScope: [...scope].sort(compareCodePoints),
    byRole,
    window: { startedAt: isoformat(started), endedAt: isoformat(ended) },
    observedAt: isoformat(observed),
    accountRateLimits,
    ...(updated === undefined ? {} : { tokensUpdatedAt: isoformat(updated) }),
    ...(missing.size ? { missingThreadCount: missing.size } : {}),
    ...(warnings.size ? { warnings: [...warnings].sort() } : {}),
  };
}

export async function readScanUsage(
  db: DatabaseSync,
  state: string,
  payload: unknown,
) {
  if (
    !isRecord(payload) ||
    typeof payload.scanId !== "string" ||
    typeof payload.threadId !== "string" ||
    (payload.validationThreadId !== undefined &&
      typeof payload.validationThreadId !== "string")
  )
    throw new Error(
      "read-scan-usage requires a scanId, threadId and optional validationThreadId.",
    );
  if (process.platform !== "linux") return { requiresPython: true };
  try {
    const usage = await collectScanUsage(
      db,
      state,
      payload as Request,
      process.env,
      BigInt(Date.now()) * 1000n,
    );
    if ("cacheWriteInputTokens" in usage)
      usage.cacheWriteInputTokensReported ??= true;
    return usage;
  } catch (error) {
    if (error instanceof UsageRequiresPython) return { requiresPython: true };
    throw error;
  }
}
