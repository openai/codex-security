import { startScan, type ScanStart } from "./scan-start";
import { findingWorkflow } from "./finding-workflow";
import { handoffCommand } from "./scan-handoff";
import { isHandoffCommand, isFindingAction, isScanStart } from "./cli-options";
import { assignedRemediation, findingAction } from "./finding-actions";
import { lstatSync } from "node:fs";
import * as z from "zod/v4";
import type { DatabaseSync } from "node:sqlite";
import { deepScanCommand, isDeepScanCommand } from "./deep-state";
import { findingIssues } from "./finding-issues";
import { parseJson } from "../helpers/json";
import {
  openWorkbenchDatabase,
  readHistory,
  withReadOnlyDatabase,
  workbenchDatabasePath,
} from "./database";
import { localDedupe, type LocalDedupeRequest } from "./local-dedupe";
import {
  listStoredFindings,
  storeFindings,
  type EmbeddedFinding,
} from "./findings";
import {
  findPotentialDuplicates,
  listDedupeGroups,
  storeDedupeGroups,
} from "./duplicates";
import { workflowReview, type ReviewRequest } from "./workflow-review";
import {
  listExternalFindings,
  listExternalImports,
  storeExternalFindings,
  type ExternalFindingSelection,
  type ExternalFindingsImport,
} from "./external-findings";
import {
  listExternalFindingPublications,
  recordExternalFindingPublications,
  type ExternalPublicationLinks,
} from "./external-finding-publications";

import {
  readSeverityClassification,
  severityCheckpoint,
  type SeverityCheckpoint,
} from "./severity";
import {
  listGlobalFindings,
  listRepositories,
  type GlobalFindings,
  type RepositoryList,
} from "./finding-index";
import { listFindings, type FindingPageRequest } from "./finding-page";
import { getScan } from "./scan-context";
import {
  compareScans,
  listUnmatchedScanPairs,
  saveScanComparison,
  type CompareRequest,
  type MatchingPlan,
} from "./scan-comparison";
import { scanFeedback } from "./scan-feedback";
import { listScans, type ScanList } from "./scan-list";
import { readProgress, updateProgress } from "./scan-progress";
import { readScanRecipe, renameScan, setScanCostLimit } from "./scan-metadata";
import { restoreArchive, type RestoreArchive } from "./scan-archive";
import { resumeCliScan } from "./scan-resume";
import { registerCliScan, type Registration } from "./scan-registration";
import { bindScanThread } from "./scan-thread";
import type { Setup } from "./setup-inspection";
import {
  inspectionCommand,
  workspaceCommand,
  type WorkspaceSetup,
} from "./workspace-setup";
import { savedExport } from "./saved-exports";
import { completionCommand, isCompletionCommand } from "./scan-completion";
import { readScanUsage } from "./scan-usage";
import { finalizeScanUsage } from "./usage-completion";
import { stopScan } from "./scan-stop";
import { recoverResults } from "./scan-recovery";

export async function workbenchCommand(
  command: string,
  input: string,
  scanId?: string,
): Promise<unknown> {
  const request = parseJson(input) as {
    stateDirectory: string;
    payload: unknown;
  };
  return dispatchWorkbench(
    command,
    request.stateDirectory,
    request.payload,
    scanId,
  );
}

const comparison = z.strictObject({
  beforeScanId: z.string(),
  afterScanId: z.string(),
  matchesJson: z.string(),
  saveIfMissing: z.boolean().optional(),
  expectedReverseHash: z.string().optional(),
});

const scanContext = z.strictObject({
  scanId: z.string(),
  occurrenceId: z.string().optional(),
  includeCoverageDetails: z.boolean().optional(),
  checkTarget: z.literal(true).optional(),
  modelThreadId: z.string().optional(),
  contextClaimToken: z.string().optional(),
});

export function pollProgress(path: string, id: string, upgrade = false) {
  if (!lstatSync(path, { throwIfNoEntry: false }))
    throw new Error("Codex Security scan not found.");
  const read = (db: DatabaseSync) => readProgress(db, id);
  try {
    return withReadOnlyDatabase(path, read);
  } catch (error) {
    // The CLI can upgrade old schemas. Direct progress polls must remain read-only.
    if (
      upgrade &&
      error instanceof Error &&
      "errcode" in error &&
      error.errcode === 1 &&
      /^no such (table|column): /u.test(error.message)
    )
      return readHistory(path, read);
    throw error;
  }
}

export async function dispatchWorkbench(
  command: string,
  stateDirectory: string,
  payload: unknown,
  scanId?: string,
): Promise<unknown> {
  if (
    command === "write-scan-draft" ||
    command === "save-scan-artifact" ||
    command === "save-artifact"
  ) {
    const { scanWriteCommand } = await import("./scan-draft");
    return scanWriteCommand(stateDirectory, command, payload);
  }

  if (command === "inspect-target" || command === "inspect-setup")
    return inspectionCommand(command, payload as Setup);
  if (isDeepScanCommand(command))
    return deepScanCommand(command, stateDirectory, payload);

  const path = workbenchDatabasePath(stateDirectory);
  if (isScanStart(command))
    return startScan(path, command, payload as ScanStart);
  if (isHandoffCommand(command)) return handoffCommand(path, command, payload);
  if (isFindingAction(command)) return findingAction(path, command, payload);

  const metadata = payload as {
    scanId: string;
    name: string;
    allowUnavailable?: boolean;
  };
  function requireScanId() {
    if (typeof metadata?.scanId !== "string")
      throw new Error(`${command} requires payload.scanId.`);
    return metadata.scanId;
  }

  // Choose migration locking at each operation. Always await the handler
  // before closing the connection, including asynchronous filesystem work.
  async function run<T>(
    action: (db: DatabaseSync) => T,
    options?: { deferred: boolean },
  ) {
    const database = await openWorkbenchDatabase(path, options);
    try {
      return await action(database);
    } finally {
      database.close();
    }
  }
  const deferred = { deferred: true };
  if (isCompletionCommand(command))
    return run((db) => completionCommand(db, stateDirectory, command, payload));

  switch (command) {
    case "finding-issues":
      return findingIssues(path, payload);
    case "register-cli-scan":
      return registerCliScan(path, payload as Registration);
    case "create-workspace":
    case "save-workspace":
    case "get-workspace":
      return workspaceCommand(path, command, payload as WorkspaceSetup);
    case "list-unmatched-scan-pairs":
      return listUnmatchedScanPairs(path, payload as MatchingPlan);
    case "compare-scans":
      return compareScans(path, payload as CompareRequest);
    case "save-scan-comparison": {
      const parsed = comparison.safeParse(payload);
      if (!parsed.success)
        throw new Error("Invalid save-scan-comparison request.");
      return saveScanComparison(path, parsed.data);
    }
    case "export-findings":
      return savedExport(path, payload);
    case "list-global-findings":
      return listGlobalFindings(path, payload as GlobalFindings);
    case "list-repositories":
      return listRepositories(path, payload as RepositoryList);
    case "list-scans":
      return listScans(path, payload as ScanList);
    case "read-severity-classification": {
      const id = scanId ?? metadata?.scanId;
      if (typeof id !== "string")
        throw new Error("read-severity-classification requires --scan-id.");
      return readSeverityClassification(path, id);
    }
    case "get-scan": {
      requireScanId();
      if ("requestId" in metadata || "actionToken" in metadata) {
        if ("checkTarget" in metadata)
          throw new Error(
            "Cannot combine check-target with a remediation request.",
          );
        return assignedRemediation(path, payload);
      }
      // Never ignore an unfamiliar authorization field or target recheck.
      const parsed = scanContext.safeParse(payload);
      if (!parsed.success) throw new Error("Invalid get-scan request.");
      return getScan(path, parsed.data);
    }
    case "list-findings":
      requireScanId();
      return listFindings(path, payload as FindingPageRequest);
    case "get-scan-progress":
      return pollProgress(path, requireScanId());
    case "get-scan-feedback":
      return scanFeedback(path, requireScanId());
    case "get-cli-scan-resume": {
      const id = requireScanId();
      return run(
        (db) => resumeCliScan(db, id, metadata.allowUnavailable),
        deferred,
      );
    }
    case "get-scan-recipe": {
      const id = requireScanId();
      return run((db) => readScanRecipe(db, id), deferred);
    }
    case "rename-scan": {
      const id = requireScanId();
      if (typeof metadata.name !== "string")
        throw new Error("rename-scan requires payload.name.");
      return run((db) => renameScan(db, id, metadata.name));
    }
    case "local-dedupe":
      return run((db) =>
        localDedupe(
          db,
          payload as LocalDedupeRequest,
          new Date().toISOString(),
        ),
      );
    case "store-external-findings":
      return run((db) =>
        storeExternalFindings(
          db,
          payload as ExternalFindingsImport,
          new Date().toISOString(),
        ),
      );
    case "finding-workflow-state":
      return run((db) => findingWorkflow(db, payload), deferred);
    case "finding-workflow-review": {
      const request = payload as ReviewRequest;
      return run((db) => workflowReview(db, request), {
        deferred: request?.action !== "save-review",
      });
    }
    case "read-external-findings":
      return run(
        (db) => listExternalFindings(db, payload as ExternalFindingSelection),
        deferred,
      );
    case "list-external-imports":
      return run(
        (db) => listExternalImports(db, payload as { repository: string }),
        deferred,
      );
    case "record-external-finding-publications":
      return run((db) =>
        recordExternalFindingPublications(
          db,
          payload as ExternalPublicationLinks,
          new Date().toISOString(),
        ),
      );
    case "list-external-finding-publications":
      return run(
        (db) =>
          listExternalFindingPublications(
            db,
            payload as { repository: string; id?: string },
          ),
        deferred,
      );
    case "severity-classification":
      return run((db) =>
        severityCheckpoint(
          db,
          payload as SeverityCheckpoint,
          new Date().toISOString(),
        ),
      );
    case "store-findings": {
      const { entries, repositoryId } = payload as {
        entries: EmbeddedFinding[];
        repositoryId?: string;
      };
      return run((db) =>
        storeFindings(db, entries, new Date().toISOString(), repositoryId),
      );
    }
    case "store-dedupe-groups": {
      const { groups, cacheKeys } = payload as {
        groups: string[][];
        cacheKeys?: Record<string, string>;
      };
      return run((db) =>
        storeDedupeGroups(db, groups, new Date().toISOString(), cacheKeys),
      );
    }
    case "list-dedupe-groups":
    case "find-potential-duplicates": {
      const selection = payload as {
        findingId: string;
        cacheKeys?: Record<string, string>;
        scope?: { repositoryId?: string; allRepositories?: true };
      };
      if (typeof selection?.findingId !== "string")
        throw new Error("findingId must be a string.");
      const { findingId, scope, cacheKeys } = selection;
      if (command === "list-dedupe-groups")
        return run((db) => listDedupeGroups(db, findingId), deferred);
      if (
        !(
          typeof scope?.repositoryId === "string" &&
          scope.allRepositories === undefined
        ) &&
        !(scope?.allRepositories === true && scope.repositoryId === undefined)
      )
        throw new Error(
          "scope must specify either repositoryId or allRepositories: true.",
        );
      return run(
        (db) =>
          findPotentialDuplicates(db, findingId, scope.repositoryId, cacheKeys),
        deferred,
      );
    }
    case "list-stored-findings": {
      const page = payload as { limit: number; offset: number };
      if (
        !Number.isSafeInteger(page?.limit) ||
        page.limit <= 0 ||
        !Number.isSafeInteger(page.offset) ||
        page.offset < 0
      )
        throw new Error(
          "limit must be a positive integer and offset a non-negative integer.",
        );
      return run((db) => listStoredFindings(db, page), deferred);
    }
    case "restore-cli-scan-archive":
      return run(
        (db) => restoreArchive(db, payload as RestoreArchive),
        deferred,
      );
    case "update-progress": {
      const result = await run((db) => updateProgress(db, payload), deferred);
      if ("readContext" in result && result.readContext)
        return getScan(path, { scanId: result.readContext });
      return result;
    }
    case "set-scan-thread":
      return run((db) => bindScanThread(db, payload));
    case "set-scan-cost-limit":
      return run((db) => setScanCostLimit(db, stateDirectory, payload));
    case "read-scan-usage":
      return run((db) => readScanUsage(db, stateDirectory, payload), deferred);
    case "finalize-scan-usage":
      return run((db) => finalizeScanUsage(db, stateDirectory, payload));
    case "fail-scan":
    case "cancel-scan":
      return run((db) => stopScan(db, stateDirectory, command, payload));
    case "preserve-scan-results":
    case "recover-scan-results":
      return run((db) => recoverResults(db, stateDirectory, command, payload));
    default:
      throw new Error(`Unknown workbench command: ${command}`);
  }
}
