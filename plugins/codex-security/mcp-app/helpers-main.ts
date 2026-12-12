import {
  scanStartNames,
  handoffCommands,
  findingActionNames,
} from "./src/workbench-operations";
export { startDependencyToolServer } from "./src/dependency-trace/host-server.js";
import { closeSync, readFileSync, existsSync, realpathSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
export {
  parseCanonicalScanDraft,
  parseCurrentFindings,
} from "./src/artifact-scan-draft.js";
export {
  restoreScanArtifact,
  scanRestorationIdentity,
} from "./src/scan-read-root.js";
export { exportScanArtifact } from "./src/artifact-export.js";
export { projectSavedModel } from "./src/scan-finalization.js";
export { readRolloutUsage } from "./src/workbench/rollout-usage.js";
export { rolloutLines } from "./src/workbench/rollout-files.js";
export { timestamp as usageTimestamp } from "./src/workbench/usage-values.js";
export {
  digestSealedScanFiles,
  loadSealedContract,
  matchesSavedArtifact,
  readSealedScanFile,
  readThreatModelExport,
  requireSealedScanFile,
} from "./src/sealed-contract.js";
import { withInventoryToolPaths } from "./src/helpers/inventory-git.js";
export {
  inventoryToolPath,
  protectedHostPathResolver,
} from "./src/helpers/inventory-git.js";
export { validateTrackingSource } from "./src/helpers/validate-tracking-source.js";
export async function validatePatchRiskAssessment(value: unknown) {
  const validator =
    await import("./src/helpers/validate-patch-risk-assessment.js");
  return validator.validatePatchRiskAssessment(value);
}
export async function createDependencyGraphSession(
  ...args: Parameters<
    typeof import("./src/dependency-trace/session.js").createDependencyGraphSession
  >
) {
  const { createDependencyGraphSession } =
    await import("./src/dependency-trace/session.js");
  return createDependencyGraphSession(...args);
}
import { parseArgs } from "node:util";
import { isMainThread, parentPort, workerData } from "node:worker_threads";
import { resolveSecurityMdCommand } from "./src/helpers/resolve-security-md";
import { decodePosixBytes } from "./src/helpers/posix-path";
import {
  normalizeCandidateBatch,
  normalizeCandidatesCommand,
} from "./src/helpers/normalize-candidates";
import { validateScanContractCommand } from "./src/helpers/validate-scan-contract.js";
import { validateTrackingSourceCommand } from "./src/helpers/validate-tracking-source.js";
import { deepReviewInputCommand } from "./src/helpers/deep-review-input";
import { inventoryCommand } from "./src/helpers/generate-inventory";
import { bindRepoScopesCommand } from "./src/helpers/bind-repo-scopes";
import {
  escapeControls,
  requireFiniteNumbers,
  stringifyJson,
} from "./src/helpers/json";
import { decodeUtf8 } from "./src/helpers/utf8";

const lazyCommands = new Map<string, (args: string[]) => Promise<number>>();

// Importing the bundled parser does not invoke its CLI adapter.
const entryPath = import.meta.url.startsWith("file:")
  ? fileURLToPath(import.meta.url)
  : import.meta.url;
lazyCommands.set("snapshot-sqlite", async (args) => {
  const { snapshotSqlite } = await import("./src/helpers/snapshot-sqlite");
  if (args.length !== 2) {
    console.error("Usage: snapshot-sqlite <source> <destination>");
    return args.includes("--help") ? 0 : 2;
  }
  await snapshotSqlite(args[0], args[1]);
  return 0;
});
lazyCommands.set("build-explorer", async (args) => {
  const { buildExplorerCommand } = await import("./src/helpers/build-explorer");
  return buildExplorerCommand(args, dirname(dirname(entryPath)));
});
lazyCommands.set("deep-scan-config", async (args) => {
  try {
    const { values } = parseArgs({
      args,
      options: {
        "available-parallelism": { type: "string" },
        help: { type: "boolean", short: "h" },
      },
    });
    if (values.help) {
      console.log("Usage: deep-scan-config --available-parallelism N");
      return 0;
    }
    const count = values["available-parallelism"];
    if (!count || !/^\d+$/u.test(count) || !(Number(count) > 0))
      throw new Error("--available-parallelism must be a positive integer.");
    const { deepSetup } = await import("./src/workbench/setup-inspection");
    console.log(JSON.stringify(deepSetup().settings));
    return 0;
  } catch (error) {
    console.error(
      escapeControls(error instanceof Error ? error.message : String(error)),
    );
    return 2;
  }
});
const invokedPath = process.argv[1];
lazyCommands.set("collect-checkmarx", async (args) => {
  const modulePath = entryPath.endsWith(".ts")
    ? "./src/helpers/checkmarx/collect.ts"
    : "./collect-checkmarx.mjs";
  const module = await import(modulePath);
  const { collectCheckmarxCommand } = module.default ?? module;
  return collectCheckmarxCommand(args);
});
if (
  invokedPath &&
  existsSync(invokedPath) &&
  realpathSync(invokedPath) === realpathSync(entryPath)
) {
  if (isMainThread) runHelper();
  else parentPort!.postMessage(normalizeCandidateBatch(workerData));
}

function runHelper(): void {
  let commandLine = process.argv.slice(2);
  let posixHome = process.env.HOME;
  if (commandLine[0] === "--helper") {
    if (process.platform === "win32") {
      commandLine = commandLine.slice(1);
    } else {
      const encoded = readFileSync(3, "ascii");
      closeSync(3);
      const [homeSet, home, ...args] = decodePosixBytes(
        Buffer.from(encoded.trim(), "hex"),
      )
        .split("\0")
        .slice(0, -1);
      posixHome = homeSet ? home : undefined;
      commandLine = args;
    }
  }
  const [command, ...args] = commandLine;
  const lazyCommand = lazyCommands.get(command);
  const workbenchUsage: Record<string, string> = {
    "workbench-cli": "Usage: workbench-cli < request.json",
    "write-scan-draft":
      "Usage: write-scan-draft (reads stateDirectory and a staged draft payload from stdin)",
    "save-scan-artifact":
      "Usage: save-scan-artifact (reads stateDirectory, scanId, artifactPath and base64 content from stdin)",
    "save-artifact":
      "Usage: save-artifact (reads an artifactRoot, artifactPath and base64 content payload from stdin)",
    ...Object.fromEntries(
      findingActionNames.map((command) => [
        command,
        `Usage: ${command}\nReads a JSON object on stdin with stateDirectory and payload. Updates the selected finding.`,
      ]),
    ),
    "database-info":
      "Usage: database-info (reads a JSON absolute state-directory string from stdin)",
    "local-dedupe":
      "Usage: local-dedupe\nReads a JSON object from stdin with an absolute stateDirectory and a prepare or embed payload.",
    "store-findings":
      "Usage: store-findings\nReads a JSON object from stdin with an absolute stateDirectory and payload.entries containing finding and embedding records; payload.repositoryId is optional.",
    "list-stored-findings":
      "Usage: list-stored-findings\nReads a JSON object from stdin with an absolute stateDirectory, positive payload.limit and non-negative payload.offset.",
    "finding-workflow-state":
      "Usage: finding-workflow-state\nReads stateDirectory and a workflow request as payload from JSON on stdin.",
    "finding-workflow-review":
      "Usage: finding-workflow-review\nReads a JSON object from stdin with an absolute stateDirectory and a get-review or save-review payload.",
    "store-external-findings":
      "Usage: store-external-findings\nReads a JSON object from stdin with an absolute stateDirectory and payload containing repository, provider, sourceKey and findings with source_finding_id and evidence.",
    "read-external-findings":
      "Usage: read-external-findings\nReads a JSON object from stdin with an absolute stateDirectory and payload.repository. Select an id, an importId, or a list of findings with id and version.",
    "list-external-imports":
      "Usage: list-external-imports\nReads a JSON object from stdin with an absolute stateDirectory and payload.repository.",
    "record-external-finding-publications":
      "Usage: record-external-finding-publications\nReads a JSON object from stdin with an absolute stateDirectory and publication receipts for stored finding versions.",
    "list-external-finding-publications":
      "Usage: list-external-finding-publications\nReads a JSON object from stdin with an absolute stateDirectory and payload.repository. Select an optional finding id.",
    "find-potential-duplicates":
      "Usage: find-potential-duplicates\nReads a JSON object from stdin with an absolute stateDirectory, payload.findingId and payload.scope containing either repositoryId or allRepositories: true.",
    "store-dedupe-groups":
      "Usage: store-dedupe-groups\nReads a JSON object from stdin with an absolute stateDirectory and payload.groups containing arrays of finding IDs.",
    "list-dedupe-groups":
      "Usage: list-dedupe-groups\nReads a JSON object from stdin with an absolute stateDirectory and payload.findingId.",
    "export-findings":
      "Usage: export-findings\nReads stateDirectory and payload with scanId, optional artifact, format and validateOnly from JSON on stdin.",
    "list-findings":
      "Usage: list-findings\nReads stateDirectory, payload.scanId and page filters from JSON on stdin. Lists finding previews.",
    "list-global-findings":
      "Usage: list-global-findings\nReads stateDirectory and finding filters from JSON on stdin. Lists indexed findings.",
    "list-repositories":
      "Usage: list-repositories\nReads stateDirectory and repository filters from JSON on stdin. Lists repositories.",
    "list-unmatched-scan-pairs":
      "Usage: list-unmatched-scan-pairs\nReads stateDirectory, payload.repository and optional matching filters from JSON on stdin.",
    "compare-scans":
      "Usage: compare-scans\nReads stateDirectory, payload.beforeScanId, afterScanId and optional matching filters from JSON on stdin.",
    "save-scan-comparison":
      "Usage: save-scan-comparison\nReads stateDirectory, payload.beforeScanId, afterScanId, matchesJson and optional write guards from JSON on stdin.",
    "list-scans":
      "Usage: list-scans\nReads stateDirectory and scan filters from JSON on stdin. Lists scans.",
    "begin-deep-scan":
      "Usage: begin-deep-scan\nReads stateDirectory and a Deep Scan request from JSON on stdin.",
    "claim-deep-scan-coordinator":
      "Usage: claim-deep-scan-coordinator\nReads stateDirectory and a coordinator claim from JSON on stdin.",
    "finish-deep-scan":
      "Usage: finish-deep-scan\nReads stateDirectory and a Deep Scan completion from JSON on stdin.",
    "fail-deep-scan":
      "Usage: fail-deep-scan\nReads stateDirectory and a Deep Scan failure from JSON on stdin.",
    "record-deep-scan-publication-failure":
      "Usage: record-deep-scan-publication-failure\nReads stateDirectory and a stopped publication error from JSON on stdin.",
    "get-deep-scan":
      "Usage: get-deep-scan\nReads stateDirectory and payload.scanId and payload.threadId from JSON on stdin.",
    "upsert-deep-scan-worker":
      "Usage: upsert-deep-scan-worker\nReads stateDirectory and a worker mutation payload from JSON on stdin.",
    "record-deep-scan-iteration":
      "Usage: record-deep-scan-iteration\nReads stateDirectory and a checkpoint payload with ordered inputWorkerId entries from JSON on stdin.",
    "acknowledge-deep-scan-result":
      "Usage: acknowledge-deep-scan-result\nReads stateDirectory and payload.scanId from JSON on stdin.",
    "rename-scan":
      "Usage: rename-scan\nReads a JSON object from stdin with an absolute stateDirectory and payload containing scanId and name. Changes only the scan's display name.",
    "finding-issues":
      "Usage: finding-issues\nReads stateDirectory and payload from JSON on stdin. Inspects or records issue receipts for a sealed scan. Set requireHistory to bind publication to a completed local scan.",
    "get-scan-feedback":
      "Usage: get-scan-feedback\nReads stateDirectory and payload.scanId from JSON on stdin. Returns reviewed false positives.",
    "inspect-target":
      "Usage: inspect-target\nReads payload.targetPath from JSON on stdin. Returns directory and Git metadata.",
    "inspect-setup":
      "Usage: inspect-setup\nReads the selected setup from JSON on stdin. Returns validated setup.",
    "create-workspace":
      "Usage: create-workspace\nReads stateDirectory and a workspace setup payload from JSON on stdin.",
    "get-workspace":
      "Usage: get-workspace\nReads stateDirectory and workspaceId and threadId in the payload from JSON on stdin.",
    "save-workspace":
      "Usage: save-workspace\nReads stateDirectory and a workspace setup payload from JSON on stdin.",
    ...Object.fromEntries(
      handoffCommands.map((command) => [
        command,
        `Usage: ${command}\nReads stateDirectory and the scan ownership fields in payload from JSON on stdin.`,
      ]),
    ),
    "get-scan":
      "Usage: get-scan\nReads stateDirectory and payload.scanId from JSON on stdin. Plain reads accept occurrenceId and includeCoverageDetails. Remediation assignments require occurrenceId, requestId and actionToken.",
    "get-scan-progress":
      "Usage: get-scan-progress\nReads stateDirectory and payload.scanId from JSON on stdin. Returns current progress.",
    "update-progress":
      "Usage: update-progress\nReads stateDirectory and a progress payload from JSON on stdin. Model updates return the progress snapshot. Deep Scan coordinator writes may request ackOnly. refreshScopeFileCount checks the saved inventory receipt.",
    ...Object.fromEntries(
      scanStartNames.map((command) => [
        command,
        `Usage: ${command}\nReads workspace or conversation scan settings as JSON on stdin.`,
      ]),
    ),
    "prepare-scan-completion":
      "Usage: prepare-scan-completion\nReads stateDirectory and payload.scanId, optionally claimToken, from JSON on stdin.",
    "complete-scan":
      "Usage: complete-scan\nReads stateDirectory and scan ownership, turn and cost fields in payload from JSON on stdin.",
    "complete-budget-exhausted-scan":
      "Usage: complete-budget-exhausted-scan\nReads stateDirectory and payload.scanId, costJson and optional message from JSON on stdin.",
    "register-cli-scan":
      "Usage: register-cli-scan\nReads a fresh scan registration from JSON on stdin.",
    "get-cli-scan-resume":
      "Usage: get-cli-scan-resume\nChecks the owning session and original checkout.",
    "restore-cli-scan-archive":
      "Usage: restore-cli-scan-archive\nRestores an unregistered sibling archive.",
    "get-scan-recipe":
      "Usage: get-scan-recipe\nReads a JSON object from stdin with an absolute stateDirectory and payload.scanId. Returns the saved public launch recipe.",
    "set-scan-thread":
      "Usage: set-scan-thread\nReads a JSON object from stdin with an absolute stateDirectory and payload containing scanId, threadId and optional timeBudgetStartedAt. Use the full scanId exactly as returned by scan registration, including case.",
    "set-scan-cost-limit":
      "Usage: set-scan-cost-limit\nReads a JSON object from stdin with an absolute stateDirectory and payload containing a full scanId and a higher maxCostUsd. Requires Linux and /usr/bin/flock.",
    "read-scan-usage":
      "Usage: read-scan-usage\nReads a JSON object from stdin with an absolute stateDirectory and payload containing scanId, threadId and optional validationThreadId.",
    "finalize-scan-usage":
      "Usage: finalize-scan-usage\nReads a JSON object from stdin with an absolute stateDirectory and payload containing scanId, threadId, turnId and optional turnStatus. Requires Linux and /usr/bin/flock.",
    "cancel-scan":
      "Usage: cancel-scan\nReads stateDirectory and payload containing scanId, optional threadId and costJson from JSON on stdin.",
    "preserve-scan-results":
      "Usage: preserve-scan-results\nReads stateDirectory and payload containing scanId, optional threadId, claimToken and coordinatorGeneration from JSON on stdin.",
    "recover-scan-results":
      "Usage: recover-scan-results\nReads stateDirectory and payload.scanId from JSON on stdin.",
    "fail-scan":
      "Usage: fail-scan\nReads stateDirectory and payload containing scanId, message, optional modelThreadId, claimToken and costJson from JSON on stdin.",
    "severity-classification":
      "Usage: severity-classification\nReads a JSON object from stdin with an absolute stateDirectory and payload describing the begin, save, or finish action.",
    "read-severity-classification":
      "Usage: read-severity-classification --scan-id <id>\nReads a JSON object from stdin with an absolute stateDirectory. Reads saved assessments without updating the database.",
  };
  if (
    command === "generate-in-scope-files" ||
    command === "make-repo-scope-input" ||
    command === "make-hosted-repo-scope-input" ||
    command === "make-diff-rank-input"
  ) {
    void withInventoryToolPaths(() => inventoryCommand(command, args)).then(
      (code) => {
        process.exitCode = code;
      },
    );
  } else if (command === "resolve-security-md") {
    process.exitCode = resolveSecurityMdCommand(args, posixHome);
  } else if (command === "normalize-candidates") {
    process.exitCode = normalizeCandidatesCommand(args, posixHome);
  } else if (command === "validate-patch-risk-assessment") {
    void import("./src/helpers/validate-patch-risk-assessment").then(
      ({ validatePatchRiskAssessmentCommand }) => {
        process.exitCode = validatePatchRiskAssessmentCommand(args);
      },
    );
  } else if (command === "finalize-scan-contract") {
    void import("./src/scan-finalization")
      .then(({ finalizeScanCommand }) => finalizeScanCommand(args))
      .catch((error: unknown) => {
        console.error(
          escapeControls(
            error instanceof Error ? error.message : String(error),
          ),
        );
        process.exitCode = 1;
      });
  } else if (command === "validate-scan-contract") {
    void validateScanContractCommand(args, posixHome).then((status) => {
      process.exitCode = status;
    });
  } else if (lazyCommand) {
    void lazyCommand(args).then((status) => {
      process.exitCode = status;
    });
  } else if (command === "validate-tracking-source") {
    void validateTrackingSourceCommand(args, posixHome).then((status) => {
      process.exitCode = status;
    });
  } else if (command === "copy-deep-review-input") {
    process.exitCode = deepReviewInputCommand(args, posixHome);
  } else if (command === "bind-repo-scopes") {
    process.exitCode = bindRepoScopesCommand(args, posixHome);
  } else if (Object.hasOwn(workbenchUsage, command)) {
    void (async () => {
      const { values } = parseArgs({
        args,
        options: {
          help: { type: "boolean", short: "h" },
          ...(command === "read-severity-classification"
            ? { "scan-id": { type: "string" as const } }
            : {}),
        },
      });
      if (values.help) {
        console.log(workbenchUsage[command]);
        return;
      }
      let result: unknown;
      if (command === "workbench-cli") {
        const { workbenchCli } = await import("./src/workbench/cli");
        result = await workbenchCli(JSON.parse(decodeUtf8(readFileSync(0))));
      } else if (command === "database-info") {
        const { databaseInfo } = await import("./src/workbench/database");
        result = await databaseInfo(JSON.parse(decodeUtf8(readFileSync(0))));
      } else {
        const { workbenchCommand } = await import("./src/workbench/commands");
        result = await workbenchCommand(
          command,
          decodeUtf8(readFileSync(0)),
          values["scan-id"] as string | undefined,
        );
      }
      // Preparation commits before response serialization, as other workbench writes do.
      if (command === "local-dedupe") requireFiniteNumbers(result);
      if (result !== undefined) printWorkbenchResult(result);
    })().catch((error: unknown) => {
      console.error(
        escapeControls(error instanceof Error ? error.message : String(error)),
      );
      process.exitCode =
        error instanceof Error &&
        "exitCode" in error &&
        (error.exitCode === 2 || error.exitCode === 73)
          ? error.exitCode
          : 1;
    });
  } else {
    console.error(
      `Usage: launch_codex_security_mcp[.cmd] --helper <generate-in-scope-files | make-repo-scope-input | make-diff-rank-input | resolve-security-md | normalize-candidates | validate-patch-risk-assessment | ${Array.from(lazyCommands.keys()).join(" | ")} | finalize-scan-contract | validate-scan-contract | validate-tracking-source | copy-deep-review-input | bind-repo-scopes | ${Object.keys(workbenchUsage).join(" | ")}> [options]`,
    );
    process.exitCode = 2;
  }
}

function printWorkbenchResult(result: unknown) {
  console.log(
    stringifyJson(result, 0).replace(/[\p{Cc}\p{Cf}]/gu, (character) =>
      character
        .split("")
        .map((unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, "0")}`)
        .join(""),
    ),
  );
}
export async function runWorkbenchCli(args: string[]) {
  try {
    const { runWorkbench } = await import("./src/workbench/cli");
    const result = await runWorkbench(args);
    if (result !== undefined) printWorkbenchResult(result);
  } catch (error) {
    console.error(
      escapeControls(error instanceof Error ? error.message : String(error)),
    );
    process.exitCode =
      error instanceof Error &&
      "exitCode" in error &&
      (error.exitCode === 2 || error.exitCode === 73)
        ? error.exitCode
        : 1;
  }
}
