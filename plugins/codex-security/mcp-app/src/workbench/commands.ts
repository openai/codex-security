import { startScan, type ScanStart } from "./scan-start";
import { findingWorkflow } from "./finding-workflow";
import { handoffCommand } from "./scan-handoff";
import {
  isHandoffCommand,
  isFindingAction,
  isScanStart,
} from "../workbench-operations";
import { assignedRemediation, findingAction } from "./finding-actions";
import { lstatSync } from "node:fs";
import { deepScanCommand } from "./deep-state";
import { findingIssues } from "./finding-issues";
import { parseJson } from "../helpers/json";
import {
  openWorkbenchDatabase,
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
import { getScan, type ScanContextRequest } from "./scan-context";
import {
  compareScans,
  listUnmatchedScanPairs,
  saveScanComparison,
  type CompareRequest,
  type SaveRequest,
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
  if (command === "finding-issues")
    return findingIssues(workbenchDatabasePath(stateDirectory), payload);
  if (isScanStart(command))
    return startScan(
      workbenchDatabasePath(stateDirectory),
      command,
      payload as ScanStart,
    );
  if (command === "register-cli-scan")
    return registerCliScan(
      workbenchDatabasePath(stateDirectory),
      payload as Registration,
    );
  if (command === "inspect-target" || command === "inspect-setup")
    return inspectionCommand(command, payload as Setup);
  if (
    command === "create-workspace" ||
    command === "save-workspace" ||
    command === "get-workspace"
  )
    return workspaceCommand(
      workbenchDatabasePath(stateDirectory),
      command,
      payload as WorkspaceSetup,
    );
  if (command === "list-unmatched-scan-pairs")
    return listUnmatchedScanPairs(
      workbenchDatabasePath(stateDirectory),
      payload as MatchingPlan,
    );
  if (command === "compare-scans")
    return compareScans(
      workbenchDatabasePath(stateDirectory),
      payload as CompareRequest,
    );
  if (command === "save-scan-comparison") {
    const request = payload as SaveRequest;
    if (
      typeof request?.beforeScanId !== "string" ||
      typeof request.afterScanId !== "string" ||
      typeof request.matchesJson !== "string" ||
      (request.saveIfMissing !== undefined &&
        typeof request.saveIfMissing !== "boolean") ||
      (request.expectedReverseHash !== undefined &&
        typeof request.expectedReverseHash !== "string") ||
      Object.keys(request).some(
        (key) =>
          ![
            "beforeScanId",
            "afterScanId",
            "matchesJson",
            "saveIfMissing",
            "expectedReverseHash",
          ].includes(key),
      )
    )
      throw new Error("Invalid save-scan-comparison request.");
    return saveScanComparison(workbenchDatabasePath(stateDirectory), request);
  }
  if (isHandoffCommand(command))
    return handoffCommand(
      workbenchDatabasePath(stateDirectory),
      command,
      payload,
    );
  if (isFindingAction(command))
    return findingAction(
      workbenchDatabasePath(stateDirectory),
      command,
      payload,
    );
  if (command === "export-findings")
    return savedExport(workbenchDatabasePath(stateDirectory), payload);
  if (command === "list-global-findings")
    return listGlobalFindings(
      workbenchDatabasePath(stateDirectory),
      payload as GlobalFindings,
    );
  if (command === "list-repositories")
    return listRepositories(
      workbenchDatabasePath(stateDirectory),
      payload as RepositoryList,
    );
  if (command === "list-scans")
    return listScans(
      workbenchDatabasePath(stateDirectory),
      payload as ScanList,
    );
  if (command === "read-severity-classification") {
    const selectedScanId = scanId ?? (payload as { scanId?: unknown })?.scanId;
    if (typeof selectedScanId !== "string")
      throw new Error("read-severity-classification requires --scan-id.");
    return readSeverityClassification(
      workbenchDatabasePath(stateDirectory),
      selectedScanId,
    );
  }
  if (
    command === "begin-deep-scan" ||
    command === "claim-deep-scan-coordinator" ||
    command === "fail-deep-scan" ||
    command === "finish-deep-scan" ||
    command === "record-deep-scan-publication-failure" ||
    command === "get-deep-scan" ||
    command === "upsert-deep-scan-worker" ||
    command === "record-deep-scan-iteration" ||
    command === "acknowledge-deep-scan-result"
  )
    return deepScanCommand(command, stateDirectory, payload);
  const metadata = payload as { scanId: string; name: string };
  if (
    command === "get-scan" ||
    command === "get-scan-recipe" ||
    command === "get-cli-scan-resume" ||
    command === "get-scan-progress" ||
    command === "rename-scan" ||
    command === "get-scan-feedback" ||
    command === "list-findings"
  ) {
    if (typeof metadata?.scanId !== "string")
      throw new Error(`${command} requires payload.scanId.`);
    if (command === "get-scan") {
      if (
        "checkTarget" in metadata &&
        (metadata.checkTarget !== true ||
          "requestId" in metadata ||
          "actionToken" in metadata)
      )
        return { requiresCompatibility: true };
      if ("requestId" in metadata || "actionToken" in metadata)
        return assignedRemediation(
          workbenchDatabasePath(stateDirectory),
          payload,
        );
      // Do not silently drop target rechecks or unknown authorization fields.
      if (
        Object.keys(metadata).some(
          (key) =>
            ![
              "scanId",
              "occurrenceId",
              "includeCoverageDetails",
              "checkTarget",
              "modelThreadId",
              "contextClaimToken",
            ].includes(key),
        )
      )
        return { requiresCompatibility: true };
      return getScan(
        workbenchDatabasePath(stateDirectory),
        payload as ScanContextRequest,
      );
    }
    if (command === "list-findings")
      return listFindings(
        workbenchDatabasePath(stateDirectory),
        payload as FindingPageRequest,
      );
    if (command === "get-scan-progress") {
      // Poll a registered SDK scan without migrating or taking a writer lock.
      const path = workbenchDatabasePath(stateDirectory);
      if (!lstatSync(path, { throwIfNoEntry: false }))
        throw new Error("Codex Security scan not found.");
      return withReadOnlyDatabase(path, (database) => {
        try {
          return readProgress(database, metadata.scanId);
        } catch (error) {
          // This fast path must not initialize or migrate historical stores.
          if (
            error instanceof Error &&
            "errcode" in error &&
            error.errcode === 1 &&
            /^no such (table|column): /u.test(error.message)
          )
            return { requiresCompatibility: true };
          throw error;
        }
      });
    }
    if (command === "get-scan-feedback")
      return scanFeedback(
        workbenchDatabasePath(stateDirectory),
        metadata.scanId,
      );
    if (command === "rename-scan" && typeof metadata.name !== "string")
      throw new Error("rename-scan requires payload.name.");
  }
  const page = payload as { limit: number; offset: number };
  if (
    command === "list-stored-findings" &&
    (!Number.isSafeInteger(page.limit) ||
      page.limit <= 0 ||
      !Number.isSafeInteger(page.offset) ||
      page.offset < 0)
  )
    throw new Error(
      "limit must be a positive integer and offset a non-negative integer.",
    );
  const selection = payload as {
    findingId: string;
    cacheKeys?: Record<string, string>;
    scope?: { repositoryId?: string; allRepositories?: true };
  };
  if (
    (command === "find-potential-duplicates" ||
      command === "list-dedupe-groups") &&
    typeof selection?.findingId !== "string"
  )
    throw new Error("findingId must be a string.");
  if (command === "find-potential-duplicates") {
    const scope = selection.scope;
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
  }
  const database = await openWorkbenchDatabase(
    workbenchDatabasePath(stateDirectory),
    {
      deferred:
        (command !== "finding-workflow-review" ||
          (payload as ReviewRequest)?.action !== "save-review") &&
        command !== "local-dedupe" &&
        command !== "store-findings" &&
        command !== "store-external-findings" &&
        command !== "record-external-finding-publications" &&
        command !== "store-dedupe-groups" &&
        command !== "rename-scan" &&
        command !== "set-scan-thread" &&
        command !== "set-scan-cost-limit" &&
        command !== "finalize-scan-usage" &&
        command !== "cancel-scan" &&
        command !== "preserve-scan-results" &&
        command !== "recover-scan-results" &&
        command !== "fail-scan" &&
        !isCompletionCommand(command) &&
        command !== "severity-classification",
    },
  );
  try {
    if (command === "local-dedupe")
      return localDedupe(
        database,
        payload as LocalDedupeRequest,
        new Date().toISOString(),
      );
    if (command === "store-external-findings")
      return storeExternalFindings(
        database,
        payload as ExternalFindingsImport,
        new Date().toISOString(),
      );
    if (command === "finding-workflow-state")
      return await findingWorkflow(database, payload);
    if (command === "finding-workflow-review")
      return workflowReview(database, payload as ReviewRequest);
    if (command === "read-external-findings")
      return listExternalFindings(
        database,
        payload as ExternalFindingSelection,
      );
    if (command === "list-external-imports")
      return listExternalImports(database, payload as { repository: string });
    if (command === "record-external-finding-publications")
      return recordExternalFindingPublications(
        database,
        payload as ExternalPublicationLinks,
        new Date().toISOString(),
      );
    if (command === "list-external-finding-publications")
      return listExternalFindingPublications(
        database,
        payload as { repository: string; id?: string },
      );
    if (command === "severity-classification")
      return severityCheckpoint(
        database,
        payload as SeverityCheckpoint,
        new Date().toISOString(),
      );
    if (command === "store-findings") {
      const { entries, repositoryId } = payload as {
        entries: EmbeddedFinding[];
        repositoryId?: string;
      };
      return storeFindings(
        database,
        entries,
        new Date().toISOString(),
        repositoryId,
      );
    }
    if (command === "store-dedupe-groups")
      return storeDedupeGroups(
        database,
        (payload as { groups: string[][] }).groups,
        new Date().toISOString(),
        selection.cacheKeys,
      );
    if (command === "list-dedupe-groups")
      return listDedupeGroups(database, selection.findingId);
    if (command === "restore-cli-scan-archive")
      return restoreArchive(database, payload as RestoreArchive);
    if (command === "get-cli-scan-resume")
      return await resumeCliScan(
        database,
        metadata.scanId,
        (payload as { allowUnavailable?: boolean }).allowUnavailable,
      );
    if (command === "get-scan-recipe")
      return readScanRecipe(database, metadata.scanId);
    if (command === "update-progress") {
      const result = updateProgress(database, payload);
      if ("readContext" in result && result.readContext)
        return await getScan(workbenchDatabasePath(stateDirectory), {
          scanId: result.readContext,
        });
      return result;
    }
    if (command === "rename-scan")
      return renameScan(database, metadata.scanId, metadata.name);
    if (command === "set-scan-thread") return bindScanThread(database, payload);
    if (command === "set-scan-cost-limit")
      return await setScanCostLimit(database, stateDirectory, payload);
    if (isCompletionCommand(command))
      return await completionCommand(
        database,
        stateDirectory,
        command,
        payload,
      );
    if (command === "read-scan-usage")
      return await readScanUsage(database, stateDirectory, payload);
    if (command === "finalize-scan-usage")
      return await finalizeScanUsage(database, stateDirectory, payload);
    if (command === "fail-scan" || command === "cancel-scan")
      return await stopScan(database, stateDirectory, command, payload);
    if (
      command === "preserve-scan-results" ||
      command === "recover-scan-results"
    )
      return await recoverResults(database, stateDirectory, command, payload);
    if (command === "find-potential-duplicates")
      return findPotentialDuplicates(
        database,
        selection.findingId,
        selection.scope!.repositoryId,
        selection.cacheKeys,
      );
    if (command !== "list-stored-findings")
      throw new Error(`Unknown workbench command: ${command}`);
    return listStoredFindings(database, page);
  } finally {
    database.close();
  }
}
