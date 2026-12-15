import { ancestors } from "../helpers/inventory-paths";
import { lstatSync, readdirSync, realpathSync } from "node:fs";
import { basename, join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { compareCodePoints } from "../helpers/json";
import { isRecord } from "../record";
import {
  readReceipt,
  rolloutLines,
  rolloutPath,
  stateDatabase,
} from "./rollout-files";
import { readRolloutUsage, usageCounts } from "./rollout-usage";
import { transaction } from "./transaction";
import {
  discoverRollouts,
  usageScan,
  type Session,
  type UsageScan,
} from "./usage-graph";
import {
  addTokens,
  emptyTokens,
  isoformat,
  parseUsageJson,
  timestamp,
  uncachedInput,
  UsageRequiresPython,
  type RateLimit,
  type Tokens,
} from "./usage-values";

type Receipt = { tokens: Tokens; updated: bigint };
type Request = {
  scanId: string;
  threadId: string;
  validationThreadId?: string;
};

function quality(a: Tokens, b: Tokens) {
  return (
    a.totalTokens - b.totalTokens ||
    Number(a.cacheWriteInputTokensReported !== false) -
      Number(b.cacheWriteInputTokensReported !== false)
  );
}

async function workerReceipts(
  state: string,
  scan: UsageScan,
  begin: bigint,
  end: bigint,
) {
  const receipts = new Map<string, Receipt>();
  const missing = new Set<string>();
  const scope = new Set<string>();
  const result = { receipts, missing, scope };
  if (scan.mode !== "deep") return result;
  if (basename(scan.id) !== scan.id || scan.id === "." || scan.id === "..")
    throw new Error("Invalid scan identifier for worker usage receipts.");
  const directory = join(state, "codex-home", "worker-usage", scan.id);
  try {
    if (
      !realpathSync
        .native(directory, { encoding: "buffer" })
        .equals(Buffer.from(directory))
    )
      throw new UsageRequiresPython();
  } catch (error) {
    if (
      (error as NodeJS.ErrnoException).code === "ENOENT" &&
      ![...ancestors(directory)].some((path) =>
        lstatSync(path, { throwIfNoEntry: false })?.isSymbolicLink(),
      )
    )
      return result;
    throw new UsageRequiresPython();
  }
  try {
    for (const file of readdirSync(directory).sort(compareCodePoints)) {
      if (!file.endsWith(".json")) continue;
      const attempt = file.slice(0, -5);
      const path = rolloutPath(join(directory, file));
      if (!path || !attempt || file.includes("\ufffd"))
        throw new UsageRequiresPython();
      const bytes = await readReceipt(path);
      if (bytes.subarray(0, 3).equals(Buffer.from("\ufeff")))
        throw new UsageRequiresPython();
      const receipt = parseUsageJson(bytes);
      if (
        !isRecord(receipt) ||
        receipt.schemaVersion !== 1 ||
        receipt.source !== "codex_sdk" ||
        receipt.usageScope !== "thread_cumulative" ||
        receipt.scanId !== scan.id ||
        receipt.attemptId !== attempt ||
        !["discovery", "compare", "dedup"].includes(receipt.kind as string)
      )
        throw new UsageRequiresPython();
      const started = timestamp(receipt.startedAt);
      const updated = timestamp(receipt.observedAt);
      if (started === undefined || updated === undefined)
        throw new UsageRequiresPython();
      if (started < begin || started > end) continue;
      scope.add(`worker-attempt:${attempt}`);
      const id = receipt.threadId;
      if (typeof id !== "string" || !id) {
        missing.add(`worker-attempt:${attempt}`);
        continue;
      }
      scope.add(`thread:${id}`);
      const tokens = usageCounts(receipt.usage);
      if (!tokens) {
        missing.add(id);
        continue;
      }
      const previous = receipts.get(id);
      if (
        !previous ||
        (quality(tokens, previous.tokens) ||
          (updated > previous.updated ? 1 : 0)) > 0
      )
        receipts.set(id, { tokens, updated });
    }
  } catch {
    // Retain Python's receipt diagnostics. Never quote raw rollout JSON.
    throw new UsageRequiresPython();
  }
  return result;
}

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
  const runtime = await workerReceipts(state, scan, started, ended);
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
    if (!native || native.totalTokens < receipt.tokens.totalTokens) {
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
