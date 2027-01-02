import { listFindingUpdates } from "./finding-updates";
import { startScan, type ScanStart } from "./scan-start";
import { findingWorkflow } from "./finding-workflow";
import { handoffCommand } from "./scan-handoff";
import { isHandoffCommand, isFindingAction, isScanStart } from "./cli-options";
import { assignedRemediation, findingAction } from "./finding-actions";
import { lstatSync } from "node:fs";
import type { DatabaseSync } from "node:sqlite";
import { deepScanCommand, isDeepScanCommand } from "./deep-state";
import { findingIssues } from "./finding-issues";
import { parseJson } from "../helpers/json";
import {
  type DatabaseOptions,
  historyLookup,
  withWorkbenchDatabase,
  readHistory,
  withReadOnlyDatabase,
  workbenchDatabasePath,
} from "./database";
import { localDedupe } from "./local-dedupe";
import { listStoredFindings, storeFindings } from "./findings";
import type { FindingStoreCommands } from "../finding-store";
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
  storeCheckedExternalFindings,
  externalVersions,
} from "./external-findings";
import { confirmTransaction } from "./transaction";
import {
  listExternalFindingPublications,
  recordExternalFindingPublications,
} from "./external-finding-publications";

import { readSeverityClassification, severityCheckpoint } from "./severity";
import {
  listGlobalFindings,
  listRepositoryFindings,
  listRepositories,
} from "./finding-index";
import { getFinding, listFindings } from "./finding-page";
import { getScan, scanContextRequest } from "./scan-context";
import {
  compareScans,
  listUnmatchedScanPairs,
  saveComparisonRequest,
  saveScanComparison,
} from "./scan-comparison";
import { scanFeedback } from "./scan-feedback";
import { listScans } from "./scan-list";
import { readProgress, updateProgress } from "./scan-progress";
import { readScanRecipe, renameScan, setScanCostLimit } from "./scan-metadata";
import { restoreArchive } from "./scan-archive";
import { resumeCliScan } from "./scan-resume";
import { registerCliScan } from "./scan-registration";
import { bindScanThread } from "./scan-thread";
import type { Setup } from "./setup-inspection";
import {
  inspectionCommand,
  workspaceCommand,
  type WorkspaceSetup,
} from "./workspace-setup";
import { savedExport } from "./saved-exports";
import {
  checkFindingScope,
  completionCommand,
  isCompletionCommand,
  stopScan,
} from "./scan-completion";
import { readScanUsage } from "./scan-usage";
import { finalizeScanUsage } from "./usage-completion";
import { recoverResults } from "./scan-recovery";

export async function workbenchCommand(
  command: string,
  input: string,
  scanId?: string,
): Promise<unknown> {
  const request = parseJson(input) as {
    stateDirectory: string;
    payload: unknown;
    checkedImport?: Parameters<typeof storeCheckedExternalFindings>[1];
  };
  if (
    (command === "store-checked-external-findings" ||
      command === "store-external-findings") &&
    request.checkedImport
  ) {
    const store =
      command === "store-checked-external-findings"
        ? storeCheckedExternalFindings
        : storeExternalFindings;
    const batch = request.checkedImport;
    return withWorkbenchDatabase(
      workbenchDatabasePath(request.stateDirectory),
      {},
      (db) =>
        store(db, batch, new Date().toISOString(), () =>
          confirmTransaction(
            "Local import canceled before committing findings.",
          ),
        ),
    );
  }
  return dispatchWorkbench(
    command,
    request.stateDirectory,
    request.payload,
    scanId,
  );
}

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

  function withPath<T>(action: (path: string, request: T) => unknown) {
    return action(path, payload as T);
  }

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

  function run<T, R>(
    action: (db: DatabaseSync, request: T) => R,
    options: DatabaseOptions = {},
  ) {
    return withWorkbenchDatabase(path, options, (db) =>
      action(db, payload as T),
    );
  }
  const deferred = { deferred: true };
  if (isCompletionCommand(command))
    return run((db) => completionCommand(db, stateDirectory, command, payload));

  function runTimestamped<T>(
    action: (db: DatabaseSync, request: T, time: string) => unknown,
  ) {
    return run((db) => action(db, payload as T, new Date().toISOString()));
  }

  // Keep commands that need additional authorization or input checks in the switch below.
  const actions: Record<string, () => unknown> = {
    "finding-issues": () => withPath(findingIssues),
    "register-cli-scan": () => withPath(registerCliScan),
    "list-unmatched-scan-pairs": () => withPath(listUnmatchedScanPairs),
    "compare-scans": () => withPath(compareScans),
    "export-findings": () => withPath(savedExport),
    "list-global-findings": () => withPath(listGlobalFindings),
    "list-repository-findings": () => withPath(listRepositoryFindings),
    "get-finding": () => withPath(getFinding),
    "list-repositories": () => withPath(listRepositories),
    "list-scans": () => withPath(listScans),
    "list-finding-updates": () => run(listFindingUpdates, deferred),
    "check-finding-scope": () => run(checkFindingScope, deferred),
    "finding-workflow-state": () => run(findingWorkflow, deferred),
    "read-external-findings": () => run(listExternalFindings, historyLookup),
    "list-external-imports": () => run(listExternalImports, historyLookup),
    "list-external-finding-publications": () =>
      run(listExternalFindingPublications, historyLookup),
    "restore-cli-scan-archive": () => run(restoreArchive, deferred),
    "local-dedupe": () => runTimestamped(localDedupe),
    "read-external-versions": () => withPath(externalVersions),
    "store-checked-external-findings": () =>
      runTimestamped(storeCheckedExternalFindings),
    "store-external-findings": () => runTimestamped(storeExternalFindings),
    "record-external-finding-publications": () =>
      runTimestamped(recordExternalFindingPublications),
    "severity-classification": () => runTimestamped(severityCheckpoint),
  };
  if (typeof command === "string" && Object.hasOwn(actions, command))
    return actions[command]();

  switch (command) {
    case "create-workspace":
    case "save-workspace":
    case "get-workspace":
      return workspaceCommand(path, command, payload as WorkspaceSetup);
    case "save-scan-comparison": {
      const parsed = saveComparisonRequest.safeParse(payload);
      if (!parsed.success)
        throw new Error("Invalid save-scan-comparison request.");
      return saveScanComparison(path, parsed.data);
    }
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
      const parsed = scanContextRequest.safeParse(payload);
      if (!parsed.success) throw new Error("Invalid get-scan request.");
      return getScan(path, parsed.data);
    }
    case "list-findings":
      requireScanId();
      return withPath(listFindings);
    case "get-scan-progress":
      return pollProgress(path, requireScanId());
    case "get-scan-feedback":
      return scanFeedback(path, requireScanId());
    case "get-cli-scan-resume": {
      const id = requireScanId();
      return run(
        (db) => resumeCliScan(db, id, metadata.allowUnavailable),
        historyLookup,
      );
    }
    case "get-scan-recipe": {
      const id = requireScanId();
      return run((db) => readScanRecipe(db, id), historyLookup);
    }
    case "rename-scan": {
      const id = requireScanId();
      if (typeof metadata.name !== "string")
        throw new Error("rename-scan requires payload.name.");
      return run((db) => renameScan(db, id, metadata.name));
    }
    case "finding-workflow-review": {
      const request = payload as ReviewRequest;
      return run(workflowReview, {
        deferred: request?.action !== "save-review",
      });
    }
    case "store-findings": {
      const { entries, repositoryId } =
        payload as FindingStoreCommands[typeof command]["input"];
      return run((db) =>
        storeFindings(db, entries, new Date().toISOString(), repositoryId),
      );
    }
    case "store-dedupe-groups": {
      const { groups, cacheKeys, scope } =
        payload as FindingStoreCommands[typeof command]["input"];
      return run((db) =>
        storeDedupeGroups(
          db,
          groups,
          new Date().toISOString(),
          cacheKeys,
          scope,
        ),
      );
    }
    case "list-dedupe-groups":
    case "find-potential-duplicates": {
      const selection =
        payload as FindingStoreCommands[typeof command]["input"];
      if (typeof selection?.findingId !== "string")
        throw new Error("findingId must be a string.");
      const { findingId } = selection;
      if (command === "list-dedupe-groups")
        return run((db) => listDedupeGroups(db, findingId), deferred);
      const { scope, cacheKeys } =
        payload as FindingStoreCommands[typeof command]["input"];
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
      const page = payload as FindingStoreCommands[typeof command]["input"];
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
    case "update-progress": {
      const result = await run(updateProgress, deferred);
      if ("readContext" in result && result.readContext)
        return getScan(path, { scanId: result.readContext });
      return result;
    }
    case "set-scan-thread":
      return run(bindScanThread);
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
