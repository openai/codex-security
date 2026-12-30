import { nodeErrorCode } from "./record.js";
import { workbenchArgs } from "./workbench-arguments.js";
import { randomUUID } from "node:crypto";
import { importTargetName } from "./contract-values.js";
import { lstat, mkdir, mkdtemp, realpath, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { contractHelper } from "./bundled-plugin.js";
import type { CodexSecurityConfig } from "./config.js";
import { loadContract } from "./contract.js";
import {
  CodexSecurityError,
  ScanInterruptedError,
  errorMessage,
} from "./errors.js";
import {
  bindImportedFindings,
  parseImportedFindings,
} from "./findings-import.js";
import { pathAncestors } from "./targets.js";
import { readCheckedFileBytes } from "./prompt-files.js";
import { ScanResult } from "./result.js";
import {
  recoverScanRegistration,
  type RegisteredScan,
} from "./saved-scan-bootstrap.js";
import { decodeScannerReport } from "./scanner-import.js";
import {
  cleanupSdkDirectory,
  codexSecurityStateDirectory,
  expandHome,
  pluginMetadata,
  prepareScanRegistrationOutput,
  preparePersistentOutputRoot,
  publishExclusive,
  registrationIds,
  requireOutputOutsideRepository,
  requirePrivateOutputDirectory,
  requireSecureOutputAncestry,
  requireWorkbenchCli,
  resolvePluginPath,
  runWorkbench,
  scanRegistrationArgs,
  validateOutputDir,
  writeScanDraft,
  type ProcessEnvironment,
  type WorkbenchCommandOptions,
} from "./runtime.js";
import { notify } from "./value.js";
import { VERSION } from "./version.js";

export interface ImportScanOptions {
  sourcePath: string;
  format: "csv" | "json";
  config?: CodexSecurityConfig;
  outputDir?: string;
  archiveExisting?: boolean;
  dryRun?: boolean;
  parentScanId?: string;
  signal?: AbortSignal;
}

export interface ImportScanPreview {
  dryRun: true;
  inputPath: string;
  format: "csv" | "json";
  findingCount: number;
}

export interface ImportScanDependencies {
  environment?: ProcessEnvironment;
  runWorkbench?: typeof runWorkbench;
  onWarning?: (warning: string) => void;
}

const IMPORT_DESCRIPTION =
  "Imported findings; no security analysis was performed. Coverage is unknown. Source locations describe the imported reports.";

async function readImportSource(
  inputPath: string,
  signal?: AbortSignal,
): Promise<Buffer> {
  signal?.throwIfAborted();
  const selected = await lstat(inputPath, { bigint: true });
  if (!selected.isFile()) {
    throw new CodexSecurityError("Import source must be a regular file.");
  }
  for (const parent of pathAncestors(dirname(inputPath))) {
    signal?.throwIfAborted();
    if ((await lstat(parent)).isSymbolicLink()) {
      throw new CodexSecurityError(
        "Import source must not traverse directory links. Use the direct filesystem path.",
      );
    }
  }
  const path = join(await realpath(dirname(inputPath)), basename(inputPath));
  return readCheckedFileBytes(
    path,
    selected,
    "Import source must remain the selected regular file.",
    signal,
  );
}

/** Save supplied findings through the normal scan completion and indexing flow. */
export async function importScan(
  options: ImportScanOptions,
  dependencies: ImportScanDependencies = {},
): Promise<ScanResult | ImportScanPreview> {
  const { signal } = options;
  const environment = dependencies.environment ?? process.env;
  const inputPath = resolve(expandHome(options.sourcePath, environment));
  const source = await readImportSource(inputPath, signal);
  const workspace = await mkdtemp(
    join(await realpath(tmpdir()), "codex-security-import-"),
  );
  const workbench = dependencies.runWorkbench ?? runWorkbench;
  const cleanup = (dir: string) =>
    cleanupSdkDirectory(dir).catch((error: unknown) => {
      const message = `Could not clean up after the Codex Security import: ${errorMessage(error)}`;
      notify(() => dependencies.onWarning?.(message));
    });
  let activeScan: RegisteredScan | undefined;
  let scanDir = "";
  try {
    const pluginRoot = await resolvePluginPath(
      options.config?.pluginPath,
      workspace,
      signal,
    );
    const findings = await parseImportedFindings(
      decodeScannerReport(source),
      options.format,
      pluginRoot,
    );
    const helper = await contractHelper();
    try {
      helper.parseCurrentFindings(
        findings.map((finding) => {
          // Import assigns new identities and retains source metadata as provenance.
          const { findingId, occurrenceId, fingerprints, writeup, ...content } =
            finding;
          return {
            ...content,
            provenance: { source: `${options.format}_import` },
          };
        }),
      );
    } catch (error) {
      throw new CodexSecurityError(
        `Imported findings do not match the current scan-draft finding contract: ${errorMessage(error)}`,
        { cause: error },
      );
    }
    signal?.throwIfAborted();
    const requestedOutput = await validateOutputDir(
      options.outputDir,
      options.archiveExisting,
    );
    if (options.dryRun) {
      return {
        dryRun: true,
        inputPath,
        format: options.format,
        findingCount: findings.length,
      };
    }
    const plugin = await pluginMetadata(pluginRoot);
    const stateDirectory = codexSecurityStateDirectory(environment);
    if (options.config?.pluginPath !== undefined)
      await requireWorkbenchCli({
        pluginRoot,
        environment,
        protectedRoot: [
          dirname(inputPath),
          join(stateDirectory, "imports"),
          requestedOutput ?? join(stateDirectory, "scans"),
        ],
        signal,
      });
    // A retained input directory is the scan target, independent of the caller's repository.
    const repository = await preparePersistentOutputRoot(
      stateDirectory,
      "imports",
      importTargetName(options.format, source),
    );
    requirePrivateOutputDirectory(await lstat(repository), repository);
    await requireSecureOutputAncestry(repository);
    const sourceName = `source.${options.format}`;
    const sourcePath = join(repository, sourceName);
    const writeSource = (path: string) =>
      writeFile(path, source, { flag: "wx", mode: 0o600, signal });
    // Keep partial writes out of the target that concurrent imports snapshot.
    const staging = await mkdtemp(join(dirname(repository), ".import-"));
    try {
      const temporary = join(staging, sourceName);
      await writeSource(temporary);
      signal?.throwIfAborted();
      await publishExclusive(temporary, sourcePath);
    } catch (error) {
      if (nodeErrorCode(error) !== "EEXIST") throw error;
      if (!(await readImportSource(sourcePath, signal)).equals(source)) {
        throw new CodexSecurityError("The retained import source has changed.");
      }
    } finally {
      await cleanup(staging);
    }
    const outputRoot =
      options.outputDir === undefined
        ? await preparePersistentOutputRoot(stateDirectory, "scans", "imports")
        : undefined;
    scanDir = await prepareScanRegistrationOutput(
      options.outputDir,
      "import",
      outputRoot,
      (path) => requireOutputOutsideRepository(repository, path),
      options.archiveExisting,
    );
    const workbenchOptions: WorkbenchCommandOptions = {
      protectedRoot: [repository, scanDir],
      pluginRoot,
      environment: { ...environment, CODEX_SECURITY_STATE_DIR: stateDirectory },
      signal,
      failureMessage: "Could not save the imported scan",
    };
    signal?.throwIfAborted();
    const requestedScanId = randomUUID();
    const receipt = await workbench(
      workbenchOptions,
      scanRegistrationArgs(repository, scanDir, options),
      JSON.stringify({
        scanId: requestedScanId,
        surface: "cli",
        packageVersion: VERSION,
        recipe: {
          repository,
          target: { kind: "repository", paths: [] },
          mode: "standard",
          pluginVersion: plugin.version,
          config: {},
          import: { format: options.format, sourcePath },
        },
      }),
    ).catch((error: unknown) => {
      activeScan = recoverScanRegistration(workbenchOptions, requestedScanId);
      throw error;
    });
    const { scanId, targetId } = registrationIds(receipt, scanDir, "import");
    activeScan = { id: scanId, options: workbenchOptions };
    signal?.throwIfAborted();
    const bound = bindImportedFindings(
      findings,
      options.format,
      scanId,
      targetId,
    );
    const sourceRef = `artifacts/import/${sourceName}`;
    const artifact = join(scanDir, sourceRef);
    await mkdir(dirname(artifact), { recursive: true, mode: 0o700 });
    await writeSource(artifact);
    const documents = {
      "scan-manifest.json": {
        scan: {
          target: { kind: "directory_snapshot" },
          scope: {
            summary: IMPORT_DESCRIPTION,
            runtimeStatus: "imported",
            limitations: [IMPORT_DESCRIPTION],
          },
          mode: "repository",
          reviewState: {
            surfaces: findings.length
              ? [
                  {
                    id: "import",
                    label: basename(inputPath),
                    disposition: "reported",
                    receiptRefs: [sourceRef],
                    notes: IMPORT_DESCRIPTION,
                  },
                ]
              : [],
            explicitExclusions: [],
            deferred: [],
          },
          extensions: {
            import: {
              format: options.format,
              sourceRef,
              findingCount: findings.length,
            },
          },
        },
      },
      "findings.json": { findings: bound },
    };
    await writeScanDraft(scanDir, documents, signal);
    await workbench(
      workbenchOptions,
      workbenchArgs("prepare-scan-completion", { scanId }),
    );
    // Finalization normally recovers partial output. An import must retain every supplied row.
    const contract = await loadContract(scanDir, {
      pluginRoot,
      expectedScanId: scanId,
      workbenchValidated: true,
      signal,
    });
    const expectedIds = new Set(bound.map((finding) => finding.findingId));
    if (
      contract.findings.findings.length !== findings.length ||
      contract.findings.findings.some(
        (finding) => !expectedIds.delete(finding.findingId),
      )
    ) {
      throw new CodexSecurityError(
        "Import finalization did not preserve every input finding; the scan was not completed.",
      );
    }
    await workbench(workbenchOptions, ["complete-scan", "--scan-id", scanId]);
    activeScan = undefined;
    return new ScanResult({
      ...contract,
      scanDir,
      threadId: "",
      turnResult: {
        status: "completed",
        imported: true,
        finalResponse: IMPORT_DESCRIPTION,
      },
    });
  } catch (error) {
    if (activeScan !== undefined) {
      await workbench({ ...activeScan.options, signal: undefined }, [
        "fail-scan",
        "--scan-id",
        activeScan.id,
        `--message=${errorMessage(error)}`,
      ]).catch(() => undefined);
    }
    if (signal?.aborted) {
      throw new ScanInterruptedError(
        "Codex Security import was interrupted.",
        scanDir,
        { cause: error },
      );
    }
    throw error;
  } finally {
    await cleanup(workspace);
  }
}
