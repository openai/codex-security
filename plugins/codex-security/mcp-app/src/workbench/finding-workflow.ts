import type { DatabaseSync, SQLInputValue } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { lstatSync } from "node:fs";
import { isAbsolute, sep } from "node:path";
import { createHash } from "node:crypto";
import * as z from "zod/v4";
import { resolvedPathText } from "../helpers/helper-files";
import {
  parseJson,
  requireFiniteNumbers,
  stringifyJson,
} from "../helpers/json";
import { isRecord } from "../record";
import { setupTools } from "./repository-scope";
import { directoryContentDigest, checkoutGit } from "./checkout-digest";
import { prepareTargetCheck } from "./checked-target";
import { targetWarnings } from "./completion-target";
import { stripScanText } from "./scan-text";
import { transaction } from "./transaction";
import { costWarning, recordedEstimate } from "./usage-schema";
import { parseUsageJson, UsageRequiresPython } from "./usage-values";

const defer = { requiresPython: true };
const bindings = {
  repositoryPath: "repository_path",
  scanRequestDigest: "scan_request_digest",
  scanId: "scan_id",
  scanDir: "scan_dir",
  artifactDigest: "artifact_digest",
  destination: "destination",
};
const stages = ["scan", "publish", "dedupe"] as const;
type Stage = (typeof stages)[number];
type RecordValue = Record<string, unknown>;
type State = RecordValue & {
  id: string;
  stages: Record<Stage, RecordValue>;
  scope?: { repositoryId?: string; allRepositories?: boolean };
};
const amount = z.number().nonnegative();
const bounds = z
  .object({
    context: z.literal("unknown"),
    min: amount,
    max: amount.nullable(),
  })
  .refine((v) => v.max === null || v.min <= v.max);
const rates = z.object({
  input: amount,
  cacheRead: amount,
  cacheWrite: amount,
  output: amount,
});
const pricing = z.object({
  asOf: z.string(),
  source: z.string(),
  context: z.literal("short"),
  serviceTier: z.literal("standard"),
  usdPerMillionTokens: rates,
});

// Older receipts can carry independently invalid pricing and range metadata.
function recordedCost(json: string | null) {
  if (!json) return {};
  let saved: unknown;
  try {
    saved = parseUsageJson(Buffer.from(json), true);
  } catch (error) {
    if (error instanceof SyntaxError) return {};
    throw error;
  }
  if (!isRecord(saved)) return {};
  const { usage } = saved;
  if (
    isRecord(usage) &&
    (usage.coverage === "partial" ||
      (Array.isArray(usage.warnings) && usage.warnings.includes(costWarning)))
  )
    return { recordedCost: null };
  const cost = "usage" in saved ? saved.cost : saved;
  if (!isRecord(cost)) return {};
  const checked = recordedEstimate.safeParse(cost);
  if (!checked.success) return {};
  const result: RecordValue = checked.data;
  if (typeof cost.cacheWriteInputTokensReported === "boolean")
    result.cacheWriteInputTokensReported = cost.cacheWriteInputTokensReported;
  const range = bounds.safeParse(cost.estimatedUsdRange);
  if (range.success) result.estimatedUsdRange = range.data;
  if (isRecord(cost.pricing)) {
    const price = pricing.safeParse(cost.pricing);
    const long = rates.safeParse(cost.pricing.longContextUsdPerMillionTokens);
    if (price.success)
      result.pricing = {
        ...price.data,
        ...(long.success ? { longContextUsdPerMillionTokens: long.data } : {}),
      };
  }
  return { recordedCost: result };
}

const columns = [
  ...Object.values(bindings),
  "scope_repository_id",
  "scope_all_repositories",
  ...stages.flatMap((k) => [k + "_status", k + "_error"]),
  "results_json",
];
const quoted = columns.map((k) => `'${k}',w.${k}`).join(",");
function initial(id: string): State {
  return {
    id,
    stages: {
      scan: { status: "pending" },
      publish: { status: "pending" },
      dedupe: { status: "pending" },
    },
  };
}
function read(db: DatabaseSync, id: string): State | null {
  const row = db
    .prepare(
      `SELECT json_object(${quoted},'cost',s.cost_json) AS data
    FROM finding_workflows w LEFT JOIN scans s ON s.id=w.scan_id AND s.scan_dir=w.scan_dir AND s.status='complete'
    WHERE w.id=?`,
    )
    .get(id);
  if (!row) return null;
  const saved = JSON.parse(String(row.data));
  const state: State = { ...initial(id), ...recordedCost(saved.cost) };
  for (const [field, column] of Object.entries(bindings))
    if (saved[column] !== null) state[field] = saved[column];
  if (saved.scope_repository_id !== null)
    state.scope = { repositoryId: saved.scope_repository_id };
  else if (saved.scope_all_repositories !== null)
    state.scope = { allRepositories: Boolean(saved.scope_all_repositories) };
  const results = parseJson(saved.results_json) as RecordValue;
  for (const stage of stages) {
    const value = state.stages[stage];
    value.status = saved[stage + "_status"];
    if (saved[stage + "_error"] !== null) value.error = saved[stage + "_error"];
    if (stage in results) value.result = results[stage];
  }
  if ("dedupePendingWrite" in results)
    state.stages.dedupe.pendingWrite = results.dedupePendingWrite;
  return state;
}

function save(db: DatabaseSync, state: State, now: string) {
  const results: RecordValue = {};
  for (const stage of stages)
    if ("result" in state.stages[stage])
      results[stage] = state.stages[stage].result;
  if ("pendingWrite" in state.stages.dedupe)
    results.dedupePendingWrite = state.stages.dedupe.pendingWrite;
  requireFiniteNumbers(state);
  const values = [
    ...Object.keys(bindings).map((k) => state[k] ?? null),
    state.scope?.repositoryId ?? null,
    state.scope?.allRepositories === undefined
      ? null
      : Number(state.scope.allRepositories),
    ...stages.flatMap((k) => [
      state.stages[k].status,
      state.stages[k].error ?? null,
    ]),
    stringifyJson(results, 0),
  ] as SQLInputValue[];
  db.prepare(
    `INSERT INTO finding_workflows(id,created_at,updated_at,${columns.join(",")})
     VALUES (?,?,?,${columns.map(() => "?").join(",")}) ON CONFLICT(id) DO UPDATE SET
     updated_at=excluded.updated_at,${columns.map((k) => k + "=excluded." + k).join(",")}`,
  ).run(state.id, now, now, ...values);
}

export function registerWorkflowScan(
  db: DatabaseSync,
  id: string,
  scanId: string,
  scanDir: string,
  now: string,
) {
  const state = read(db, id);
  if (!state)
    throw new Error(
      "The workflow must be started before registering its scan.",
    );
  if (state.stages.scan.status === "completed")
    throw new Error("The workflow scan is already complete.");
  if (state.scanId) {
    const previous = db
      .prepare(
        `SELECT s.status,s.recipe_json AS old,a.recipe_json AS attempt
        FROM scans s JOIN scans a ON a.id=? WHERE s.id=?`,
      )
      .get(scanId, String(state.scanId));
    if (previous?.status === "complete")
      throw new Error(
        "Reuse the workflow's completed scan instead of registering another.",
      );
    const rubric = (raw: unknown) =>
      (parseJson(String(raw ?? "{}")) as RecordValue).severityRubric ?? null;
    if (
      previous &&
      !isDeepStrictEqual(rubric(previous.old), rubric(previous.attempt))
    )
      throw new Error(
        "Another attempt registered a different severity rubric. Retry this workflow to reuse its saved rubric.",
      );
  }
  save(db, { ...state, scanId, scanDir }, now);
}

async function source(db: DatabaseSync, args: RecordValue) {
  if (process.platform !== "linux" || typeof args.repository !== "string")
    return defer;
  const evidence = args.evidence === true;
  // An optional evidence snapshot can disappear between validation turns.
  // Never follow a replacement symlink when deciding whether to reuse it.
  if (
    evidence &&
    args.optional === true &&
    !lstatSync(args.repository, { throwIfNoEntry: false })?.isDirectory()
  )
    return { source: null };
  const target = resolvedPathText(args.repository);
  if (!target.isWellFormed() || (evidence && target !== args.repository))
    return defer;
  const paths = args.privateStatePaths ?? [];
  if (
    !Array.isArray(paths) ||
    paths.some((p) => typeof p !== "string" || !isAbsolute(p))
  )
    throw new Error("Private runtime paths must be absolute paths.");
  const excluded = [
    ...new Set(paths.map((path) => resolvedPathText(path, false))),
  ].sort((a, b) =>
    Buffer.compare(
      Buffer.from(a.replaceAll(sep, "\0")),
      Buffer.from(b.replaceAll(sep, "\0")),
    ),
  );
  if (excluded.includes(target))
    throw new Error(
      "Private runtime storage must not exclude the repository root.",
    );
  const privateStatePaths = excluded.filter((p) =>
    p.startsWith(target.endsWith(sep) ? target : target + sep),
  );
  if (privateStatePaths.some((p) => !p.isWellFormed())) return defer;
  const content = await directoryContentDigest(
    target,
    privateStatePaths,
    evidence ? "evidence" : "source",
  );
  if (!content) return defer;
  let revision = "unversioned";
  const refs = createHash("sha256");
  if (!evidence && !args.gitDisabled) {
    const tools = setupTools(target, db);
    if (!tools?.git) return defer;
    const head = checkoutGit(tools.git, target, ["rev-parse", "HEAD"]);
    if (head.status === 0) revision = head.stdout.toString().trim();
    const refsResult = checkoutGit(tools.git, target, ["show-ref"]);
    if (refsResult.status === 0)
      refs.update(
        refsResult.stdout
          .toString("latin1")
          .replace(/^[\x09-\x0d ]+|[\x09-\x0d ]+$/g, ""),
        "latin1",
      );
  }
  return {
    source: {
      repository: target,
      revision,
      refsDigest: refs.digest("hex"),
      content,
      ...(privateStatePaths.length ? { privateStatePaths } : {}),
    },
  };
}

function change(
  db: DatabaseSync,
  id: string,
  args: RecordValue,
  binding: RecordValue,
) {
  const state = read(db, id) ?? initial(id);
  for (const [field, value] of Object.entries(binding)) {
    if (!Object.hasOwn(bindings, field) && field !== "scope")
      throw new Error("Unknown workflow binding.");
    if (Object.hasOwn(state, field) && !isDeepStrictEqual(state[field], value))
      throw new Error(
        `Workflow ${id} is already bound to a different ${field}. Use another --workflow-id.`,
      );
    state[field] = value;
  }
  if (args.action !== "bind") {
    const stage = args.stage as Stage;
    if (!stages.includes(stage)) throw new Error("Unknown workflow stage.");
    const current = state.stages[stage];
    if (current.status !== "completed") {
      if (args.action === "begin") current.status = "running";
      else if (args.action === "complete" && "result" in args)
        state.stages[stage] = { status: "completed", result: args.result };
      else if (args.action === "fail" && "error" in args) {
        current.status = "failed";
        current.error = args.error;
        if ("result" in args) current.result = args.result;
      } else if (
        args.action === "prepare-dedupe" &&
        "pendingWrite" in args &&
        "result" in args
      ) {
        current.result = args.result;
        current.pendingWrite = args.pendingWrite;
      } else throw new Error("Unknown workflow action.");
    }
  }
  save(db, state, new Date().toISOString());
  return { workflow: state };
}

export async function findingWorkflow(db: DatabaseSync, payload: unknown) {
  if (
    !isRecord(payload) ||
    typeof payload.id !== "string" ||
    !stripScanText(payload.id)
  )
    throw new Error("workflowId must be a nonempty string.");
  const { id } = payload;
  const binding = isRecord(payload.binding) ? payload.binding : {};
  const version = () => db.prepare("PRAGMA data_version").get()!.data_version;
  const before = payload.replay === true ? version() : undefined;
  if (payload.replay === true) {
    const id = String(binding.scanId);
    const scan = db
      .prepare(
        `SELECT completion_warnings_json
      FROM scans WHERE id=? AND status='complete'`,
      )
      .get(id);
    if (!scan)
      throw new Error("Cannot verify the saved scan. Use a new workflow ID.");
    const [warning] = targetWarnings(
      JSON.parse(String(scan.completion_warnings_json)),
    );
    if (warning) throw new Error(warning + " Use a new workflow ID.");
    try {
      if (!(await prepareTargetCheck(db, id)?.())) return defer;
    } catch (error) {
      if (!(error instanceof Error) || "code" in error) return defer;
      throw new Error(error.message + " Use a new workflow ID.");
    }
  }
  if (payload.action === "source") {
    try {
      return await source(db, payload);
    } catch {
      return defer;
    }
  }
  try {
    if (payload.action === "get") return { workflow: read(db, id) };
    return transaction(db, "BEGIN IMMEDIATE", () =>
      payload.replay === true && version() !== before
        ? defer
        : change(db, id, payload, binding),
    );
  } catch (error) {
    if (error instanceof UsageRequiresPython) return defer;
    throw error;
  }
}
