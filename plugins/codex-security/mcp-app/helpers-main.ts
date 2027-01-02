import {
  commands,
  isCommand,
  payloadKey,
  workbenchHelpers,
} from "./src/workbench/cli-options";
export { startDependencyToolServer } from "./src/dependency-trace/host-server.js";
import { closeSync, readFileSync, existsSync, realpathSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { SealedContractError } from "./src/contract-values.js";
export {
  createDraftDigest,
  parseCanonicalScanDraft,
  parseCurrentFindings,
} from "./src/artifact-scan-draft.js";
export {
  restoreScanArtifact,
  scanRestorationIdentity,
} from "./src/scan-read-root.js";
export { exportScanArtifact } from "./src/artifact-export.js";
export { sourceReferenceWarnings } from "./src/finding-source.js";
export { chainReferences } from "./src/lead-citations.js";
export { projectSavedModel } from "./src/scan-finalization.js";
export { readRolloutUsage } from "./src/workbench/rollout-usage.js";
export { preserveProfilePaths } from "./src/helpers/helper-files.js";
export { rolloutLines } from "./src/workbench/rollout-files.js";
export { timestamp as usageTimestamp } from "./src/workbench/usage-values.js";
export { chainMarkdown } from "./src/report-leads.js";
export {
  digestSealedScanFiles,
  loadSealedContract,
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
export { decodePosixBytes };
import {
  normalizeCandidateBatch,
  type CandidateNormalizationInput,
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
  unicodeEscape,
} from "./src/helpers/json";
import { decodeUtf8 } from "./src/helpers/utf8";

const lazyCommands = new Map<string, (args: string[]) => Promise<number>>();

// Importing the bundled parser does not invoke its CLI adapter.
const entryPath = import.meta.url.startsWith("file:")
  ? fileURLToPath(import.meta.url)
  : import.meta.url;
lazyCommands.set("snapshot-sqlite", async (args) => {
  if (args.length !== 2) {
    console.error("Usage: snapshot-sqlite <source> <destination>");
    return args.includes("--help") ? 0 : 2;
  }
  const { snapshotSqlite } = await import("./src/helpers/snapshot-sqlite");
  await snapshotSqlite(args[0], args[1]);
  return 0;
});
lazyCommands.set("build-explorer", async (args) => {
  const { buildExplorerCommand } = await import("./src/helpers/build-explorer");
  return buildExplorerCommand(args, dirname(dirname(entryPath)));
});

const directHelp: Record<string, string> = {
  "workbench-cli": "Usage: workbench-cli < request.json",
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
  "read-external-versions": "Read a batch of current external source versions.",
  "store-checked-external-findings": "Store a batch under reviewed versions.",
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
  "get-scan-progress":
    "Usage: get-scan-progress\nReads stateDirectory and payload.scanId from JSON on stdin. Returns current progress.",
  "severity-classification":
    "Usage: severity-classification\nReads a JSON object from stdin with an absolute stateDirectory and payload describing the begin, save, or finish action.",
  "read-severity-classification":
    "Usage: read-severity-classification --scan-id <id>\nReads a JSON object from stdin with an absolute stateDirectory. Reads saved assessments without updating the database.",
};
const helperNames = new Set([...workbenchHelpers, ...Object.keys(directHelp)]);

function workbenchHelp(command: string) {
  if (Object.hasOwn(directHelp, command)) return directHelp[command];
  if (command === "database-info")
    return "Usage: database-info (reads a JSON absolute state-directory string from stdin)";
  if (!isCommand(command)) throw new Error(`Unknown command: ${command}`);
  const spec = commands[command];
  const required = spec.required.map(payloadKey);
  if (command === "save-artifact" || command === "save-scan-artifact")
    required.push("content (base64)");
  if (command === "register-cli-scan") required.push("registration (JSON)");
  if (command === "save-scan-comparison") required.push("matchesJson");
  const fields = required.length
    ? " Required payload fields include " + required.join(", ") + "."
    : "";
  return `Usage: ${command}\nReads a JSON object with stateDirectory and payload from stdin.${fields}`;
}

function reportError(error: unknown, fallback = 1) {
  console.error(
    escapeControls(error instanceof Error ? error.message : String(error)),
  );
  process.exitCode =
    error instanceof Error &&
    "exitCode" in error &&
    (error.exitCode === 2 || error.exitCode === 73 || error.exitCode === 75)
      ? error.exitCode
      : fallback;
}

const invokedPath = process.argv[1];
lazyCommands.set("collect-checkmarx", async (args) => {
  const modulePath = entryPath.endsWith(".ts")
    ? "./src/helpers/checkmarx/collect.ts"
    : "./collect-checkmarx.mjs";
  type Collector = typeof import("./src/helpers/checkmarx/collect");
  const module = (await import(modulePath)) as
    Collector | { default: Collector };
  const { collectCheckmarxCommand } =
    "default" in module ? module.default : module;
  return collectCheckmarxCommand(args);
});
if (
  invokedPath &&
  existsSync(invokedPath) &&
  realpathSync(invokedPath) === realpathSync(entryPath)
) {
  if (isMainThread) void runHelper().catch(reportError);
  else
    parentPort!.postMessage(
      normalizeCandidateBatch(workerData as CandidateNormalizationInput),
    );
}

async function runHelper(): Promise<void> {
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
  if (
    command === "generate-in-scope-files" ||
    command === "make-repo-scope-input" ||
    command === "make-hosted-repo-scope-input" ||
    command === "make-diff-rank-input"
  ) {
    process.exitCode = await withInventoryToolPaths(() =>
      inventoryCommand(command, args),
    );
  } else if (command === "resolve-security-md") {
    process.exitCode = await resolveSecurityMdCommand(args, posixHome);
  } else if (command === "normalize-candidates") {
    process.exitCode = normalizeCandidatesCommand(args, posixHome);
  } else if (command === "validate-patch-risk-assessment") {
    const { validatePatchRiskAssessmentCommand } =
      await import("./src/helpers/validate-patch-risk-assessment");
    process.exitCode = validatePatchRiskAssessmentCommand(args);
  } else if (command === "finalize-scan-contract") {
    const { finalizeScanCommand } = await import("./src/scan-finalization");
    // A closed diagnostic pipe must not invalidate a completed export.
    process.stderr.on("error", () => {});
    process.stdout.on("error", reportError);
    // The standalone finalizer historically returns 2 for rejected input.
    // Keep this mapping local to the helper so workbench failures retain their status.
    await finalizeScanCommand(args).catch((error: unknown) =>
      reportError(
        error,
        error instanceof SealedContractError || error instanceof SyntaxError
          ? 2
          : 1,
      ),
    );
  } else if (command === "validate-scan-contract") {
    process.exitCode = await validateScanContractCommand(args, posixHome);
  } else if (lazyCommand) {
    process.exitCode = await lazyCommand(args);
  } else if (command === "validate-tracking-source") {
    process.exitCode = await validateTrackingSourceCommand(args, posixHome);
  } else if (command === "copy-deep-review-input") {
    process.exitCode = deepReviewInputCommand(args, posixHome);
  } else if (command === "bind-repo-scopes") {
    process.exitCode = bindRepoScopesCommand(args, posixHome);
  } else if (helperNames.has(command)) {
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
      console.log(workbenchHelp(command));
      return;
    }
    // PowerShell can prefix piped input with a BOM; 5.1 can add two.
    const input = decodeUtf8(readFileSync(0)).replace(/^\uFEFF+/u, "");
    let result: unknown;
    if (command === "workbench-cli") {
      const { workbenchCli } = await import("./src/workbench/cli");
      result = await workbenchCli(JSON.parse(input));
    } else if (command === "database-info") {
      const { databaseInfo } = await import("./src/workbench/database");
      result = await databaseInfo(JSON.parse(input));
    } else {
      const { workbenchCommand } = await import("./src/workbench/commands");
      result = await workbenchCommand(
        command,
        input,
        values["scan-id"] as string | undefined,
      );
    }
    // Preparation commits before response serialization, as other workbench writes do.
    if (command === "local-dedupe") requireFiniteNumbers(result);
    if (result !== undefined) printWorkbenchResult(result);
  } else {
    console.error(
      `Usage: launch_codex_security_mcp[.cmd] --helper <generate-in-scope-files | make-repo-scope-input | make-diff-rank-input | resolve-security-md | normalize-candidates | validate-patch-risk-assessment | ${Array.from(lazyCommands.keys()).join(" | ")} | finalize-scan-contract | validate-scan-contract | validate-tracking-source | copy-deep-review-input | bind-repo-scopes | ${[...helperNames].join(" | ")}> [options]`,
    );
    process.exitCode = 2;
  }
}

function printWorkbenchResult(result: unknown) {
  console.log(
    stringifyJson(result, 0).replace(/[\p{Cc}\p{Cf}]/gu, unicodeEscape),
  );
}
export async function runWorkbenchCli(args: string[]) {
  try {
    const { runWorkbench } = await import("./src/workbench/cli");
    const result = await runWorkbench(args);
    if (result !== undefined) printWorkbenchResult(result);
  } catch (error) {
    reportError(error);
  }
}
