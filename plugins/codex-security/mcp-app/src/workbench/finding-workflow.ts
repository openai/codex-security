import { storedCompletionWarnings } from "./scan-summary";
import {
  workflowBinding,
  type WorkflowBinding,
  type WorkflowSource,
} from "../finding-store";
import { requireSqliteText } from "./database";
import type { DatabaseSync, SQLInputValue } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { lstatSync } from "node:fs";
import { isAbsolute, sep } from "node:path";
import { createHash } from "node:crypto";
import { recoveredScanCost } from "../scan-cost-schema";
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
import { dataVersion, transaction } from "./transaction";
import { costWarning } from "./usage-schema";
import { parseUsageJson } from "./usage-values";

const bindings = {
  repositoryPath: "repository_path",
  scanRequestDigest: "scan_request_digest",
  scanId: "scan_id",
  scanDir: "scan_dir",
  artifactDigest: "artifact_digest",
  destination: "destination",
} as const satisfies Record<Exclude<keyof WorkflowBinding, "scope">, string>;
const stages = ["scan", "publish", "dedupe"] as const;
type Stage = (typeof stages)[number];
type RecordValue = Record<string, unknown>;
type StageState = {
  status: "pending" | "running" | "completed" | "failed";
  result?: unknown;
  error?: string;
  previousError?: string;
};
type State = RecordValue & {
  id: string;
  stages: Record<Stage, StageState> & {
    dedupe: StageState & { pendingWrite?: unknown };
  };
  scope?: { repositoryId?: string; allRepositories?: boolean };
};
function recordedCost(json: string | null) {
  if (!json) return {};
  let saved: unknown;
  try {
    saved = parseUsageJson(json);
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
  const checked = recoveredScanCost.safeParse(
    "usage" in saved ? saved.cost : saved,
  );
  return checked.success ? { recordedCost: checked.data } : {};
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
  requireSqliteText([id]);
  const row = db
    .prepare(
      `SELECT json_object(${quoted},'cost',s.cost_json) AS data
    FROM finding_workflows w LEFT JOIN scans s ON s.id=w.scan_id AND s.scan_dir=w.scan_dir AND s.status='complete'
    WHERE w.id=?`,
    )
    .get(id);
  if (!row) return null;
  const saved = JSON.parse(String(row.data)) as Record<
    (typeof bindings)[keyof typeof bindings] | `${Stage}_error`,
    string | null
  > &
    Record<`${Stage}_status`, StageState["status"]> & {
      cost: string | null;
      scope_repository_id: string | null;
      scope_all_repositories: number | null;
      results_json: string;
    };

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
    value.status = saved[`${stage}_status`];
    const error = saved[`${stage}_error`];
    if (error !== null) {
      if (value.status === "running") value.previousError = error;
      else value.error = error;
    }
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
  // An older helper drops this field on save, even on a completed stage.
  if (
    state.stages.dedupe.status !== "pending" ||
    "pendingWrite" in state.stages.dedupe
  )
    results.dedupeWriterVersion = 1;
  requireFiniteNumbers(state);
  const values = [
    ...Object.keys(bindings).map((k) => state[k] ?? null),
    state.scope?.repositoryId ?? null,
    state.scope?.allRepositories === undefined
      ? null
      : Number(state.scope.allRepositories),
    ...stages.flatMap((k) => [
      state.stages[k].status,
      state.stages[k].error ?? state.stages[k].previousError ?? null,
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

async function source(
  db: DatabaseSync,
  args: RecordValue,
): Promise<{ source: WorkflowSource | null }> {
  if (typeof args.repository !== "string")
    throw new Error("A workflow source repository is required.");
  const evidence = args.evidence === true;
  let target: string;
  try {
    target = resolvedPathText(args.repository);
    if (
      !target.isWellFormed() ||
      !lstatSync(target).isDirectory() ||
      (evidence && target !== args.repository)
    )
      throw new Error("The validation evidence directory was replaced.");
  } catch (error) {
    if (args.optional === true) return { source: null };
    throw error;
  }
  const paths = args.privateStatePaths ?? [];
  if (
    !Array.isArray(paths) ||
    !paths.every(
      (p: unknown): p is string => typeof p === "string" && isAbsolute(p),
    )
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
  let content;
  try {
    content = await directoryContentDigest(
      target,
      privateStatePaths,
      evidence ? "evidence" : "source",
    );
    if (!content)
      throw new Error("Could not read the workflow source directory.");
  } catch (error) {
    if (args.optional === true) return { source: null };
    throw error;
  }
  let revision = "unversioned";
  const refs = createHash("sha256");
  const git = !evidence && !args.gitDisabled && setupTools(target, db)?.git;
  if (git) {
    const head = checkoutGit(git, target, ["rev-parse", "HEAD"]);
    if (head.status === 0) revision = head.stdout.toString().trim();
    const refsResult = checkoutGit(git, target, ["show-ref"]);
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
  binding: WorkflowBinding,
) {
  const state = read(db, id) ?? initial(id);
  for (const [field, value] of Object.entries(binding)) {
    if (Object.hasOwn(state, field) && !isDeepStrictEqual(state[field], value))
      throw new Error(
        `Workflow ${id} is already bound to a different ${field}. Use another --workflow-id.`,
      );
    state[field] = value;
  }
  if (args.action !== "bind") {
    const stage = stages.find((candidate) => candidate === args.stage);
    if (!stage) throw new Error("Unknown workflow stage.");
    const current = state.stages[stage];
    if (stage === "dedupe") {
      const { result, pendingWrite, status } = state.stages.dedupe;
      const conflict = () =>
        new Error("Another review prepared this workflow. Retry the workflow.");
      if (
        args.action === "prepare-dedupe" &&
        (status === "completed" ||
          (pendingWrite !== undefined &&
            (!isDeepStrictEqual(result, args.result) ||
              !isDeepStrictEqual(pendingWrite, args.pendingWrite))))
      )
        throw conflict();
      if (pendingWrite !== undefined && args.action === "fail") {
        // Losing or canceled reviewers cannot invalidate the prepared decision.
        if (
          "expectedDedupe" in args &&
          !isDeepStrictEqual(args.expectedDedupe, { result, pendingWrite })
        )
          return { workflow: state };
        if ("result" in args && !isDeepStrictEqual(args.result, result))
          throw conflict();
      }
      if (
        (pendingWrite !== undefined || status === "completed") &&
        args.action === "complete"
      ) {
        // Early receipts omitted scan-local representatives, reconstructed on replay.
        const expected =
          isRecord(result) &&
          isRecord(args.result) &&
          !("scanRepresentativeFindingIds" in result) &&
          "scanRepresentativeFindingIds" in args.result
            ? {
                ...result,
                scanRepresentativeFindingIds:
                  args.result.scanRepresentativeFindingIds,
              }
            : result;
        if (!isDeepStrictEqual(expected, args.result)) throw conflict();
      }
    }
    if (current.status !== "completed") {
      if (args.action === "begin") {
        if (current.error !== undefined) current.previousError = current.error;
        delete current.error;
        current.status = "running";
      } else if (args.action === "complete" && "result" in args)
        state.stages[stage] = { status: "completed", result: args.result };
      else if (args.action === "fail" && typeof args.error === "string") {
        current.status = "failed";
        delete current.previousError;
        current.error = args.error;
        if ("result" in args) current.result = args.result;
      } else if (
        args.action === "prepare-dedupe" &&
        stage === "dedupe" &&
        "pendingWrite" in args &&
        "result" in args
      ) {
        current.result = args.result;
        state.stages.dedupe.pendingWrite = args.pendingWrite;
      } else throw new Error("Unknown workflow action.");
    }
  }
  save(db, state, new Date().toISOString());
  return { workflow: state };
}

async function verifyReplay(db: DatabaseSync, id: string) {
  const query = db.prepare(`SELECT completion_warnings_json, target_path,
    json_array(target_id, target_path, target_revision, target_device, target_inode,
      repository_generation, scan_dir, mode, scope, diff_target_kind, diff_base_revision,
      diff_head_revision, target_snapshot_digest, diff_content_digest, seal_manifest_digest) AS binding FROM scans WHERE id=? AND status='complete'`);
  try {
    const { version, scan, tools, check } = transaction(db, "BEGIN", () => {
      const scan = query.get(id);
      if (!scan) throw new Error("Cannot verify the saved scan.");
      const [warning] = targetWarnings(
        storedCompletionWarnings(scan.completion_warnings_json),
      );
      if (warning) throw new Error(warning);
      return {
        version: dataVersion(db),
        scan,
        tools: setupTools(String(scan.target_path), db),
        check: prepareTargetCheck(db, id),
      };
    });
    if (!(await check?.())) throw new Error("Cannot verify the saved scan.");
    // Concurrent stage updates are safe. Recheck the checkout binding and
    // ownership without hashing its contents under the writer lock.
    return () =>
      dataVersion(db) === version ||
      (isDeepStrictEqual(scan, query.get(id)) &&
        isDeepStrictEqual(tools, setupTools(String(scan.target_path), db)) &&
        !!prepareTargetCheck(db, id));
  } catch (error) {
    if (!(error instanceof Error)) throw error;
    throw new Error(error.message + " Use a new workflow ID.");
  }
}

export async function findingWorkflow(db: DatabaseSync, payload: unknown) {
  if (
    !isRecord(payload) ||
    typeof payload.id !== "string" ||
    !stripScanText(payload.id)
  )
    throw new Error("workflowId must be a nonempty string.");
  const { id } = payload;
  const parsed = workflowBinding.safeParse(payload.binding ?? {});
  if (!parsed.success) throw new Error("Unknown workflow binding.");
  const binding = parsed.data;
  const { scope, ...fields } = binding;
  requireSqliteText([scope?.repositoryId, ...Object.values(fields)]);
  const recheck =
    payload.replay === true
      ? await verifyReplay(db, String(binding.scanId))
      : undefined;
  if (payload.action === "source") return source(db, payload);
  if (payload.action === "get") return { workflow: read(db, id) };
  return transaction(db, "BEGIN IMMEDIATE", () => {
    if (recheck && !recheck())
      throw new Error(
        "The saved scan changed during verification. Retry this workflow.",
      );
    return change(db, id, payload, binding);
  });
}
