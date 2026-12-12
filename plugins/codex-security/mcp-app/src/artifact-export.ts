import { lstat, readFile, realpath } from "node:fs/promises";
import { resolve } from "node:path";
import {
  ARTIFACT_EXPORT_FILENAMES,
  resolveArtifactFormat,
  type ArtifactExportArguments,
  type ArtifactProjection,
  type ExportFormat,
} from "./artifact-format";
import { checkTemplateOutput, writeExportFile } from "./artifact-output";
import { renderFindingsCsv, renderServiceNowAvit } from "./findings-csv";
import { findingsSarif } from "./findings-sarif";
import { primaryLocation } from "./contract-values";
import { sarifSourceHashes } from "./sarif-source";
import { loadSealedContract, readThreatModelExport } from "./sealed-contract";

async function readSealedFindingsExport(
  scanDirectory: string,
  signal: AbortSignal | undefined,
  findingsFormat: Exclude<ExportFormat, "md">,
  expectedManifestDigest?: string,
  schemaDirectory?: string,
) {
  const {
    findingsBytes,
    decimalFields,
    deferredReasons,
    contract,
    scanIdentity,
  } = await loadSealedContract(scanDirectory, {
    profile: "findings-export",
    findingsFormat,
    expectedManifestDigest,
    schemaDirectory,
    signal,
  });
  const { manifest, review } = contract;
  // Legacy SARIF lists each reason. Other legacy exports print the count.
  // For inline reviews a missing count can be supplied by saved history.
  const deferredCount = manifest.scan.coverageRef
    ? findingsFormat === "sarif"
      ? 0
      : (review.deferredCount ?? 0)
    : manifest.scan.review?.deferredCount;
  return {
    ...contract,
    scanIdentity: scanIdentity!,
    findingsBytes: findingsBytes!,
    decimalFields,
    deferredCount,
    deferredReasons,
  };
}

async function projectFindings(
  format: Exclude<ExportFormat, "md">,
  options: ArtifactExportArguments,
) {
  const { scanDir, sourceRoot, signal } = options;
  let root;
  if (sourceRoot !== undefined) {
    root = await realpath(sourceRoot, { encoding: "buffer" }).catch(
      () => undefined,
    );
    if (!root || !(await lstat(root).catch(() => undefined))?.isDirectory())
      throw new Error("source root: expected an existing directory");
  }
  const scan = await readSealedFindingsExport(
    scanDir,
    signal,
    format,
    options.expectedManifestDigest,
    options.schemaDirectory,
  );
  return {
    scanIdentity: scan.scanIdentity,
    ...(await renderFindings(scan, format, options, root)),
  };
}

async function renderFindings(
  scan: Awaited<ReturnType<typeof readSealedFindingsExport>>,
  format: Exclude<ExportFormat, "md">,
  { savedDeferredCount, avitTemplate, signal }: ArtifactExportArguments,
  root?: Buffer,
) {
  // SARIF carries review notifications inside the report.
  if (format === "sarif") {
    const hashes = root
      ? await sarifSourceHashes(
          root,
          scan.findings.findings.map(primaryLocation),
          signal,
        )
      : undefined;
    return {
      contents: findingsSarif(scan, savedDeferredCount, hashes),
      stderr: "",
    };
  }

  const count = scan.deferredCount ?? savedDeferredCount;
  const stderr = count
    ? `codex-security: warning: Deferred review items: ${count}\n`
    : "";
  if (format === "json") return { contents: scan.findingsBytes, stderr };
  const rows = scan.findings.findings;
  if (format === "csv")
    return { contents: renderFindingsCsv(rows, scan.mode), stderr };

  const path = avitTemplate!; // Required by resolveArtifactFormat.
  const template = await readFile(path, { signal }).catch((error: Error) => {
    signal?.throwIfAborted();
    throw new Error(`Could not read AVIT template ${path}: ${error.message}`, {
      cause: error,
    });
  });
  const avit = renderServiceNowAvit(rows, template, path);
  return { contents: avit.contents, stderr: stderr + avit.stderr };
}

export async function exportScanArtifact(
  request: Omit<ArtifactExportArguments, "format"> & { format: string },
): Promise<ArtifactProjection> {
  const { artifact = "findings", signal } = request;
  const format = resolveArtifactFormat(
    artifact,
    request.format,
    request.avitTemplate,
  );
  const options = { ...request, format };
  if (options.includeMetadata && (format !== "md" || options.output === "-"))
    throw new Error(
      "--export-metadata requires a threat-model export with --export-output",
    );
  if (options.sourceRoot !== undefined && format !== "sarif") {
    throw new Error("source-root is only supported for SARIF exports");
  }
  if (options.avitTemplate && options.output !== "-")
    await checkTemplateOutput(options.avitTemplate, options.output);
  const result =
    format === "md"
      ? await readThreatModelExport(
          options.scanDir,
          signal,
          options.expectedManifestDigest,
          undefined,
          options.schemaDirectory,
        )
      : await projectFindings(format, options);
  const { contents, scanIdentity } = result;
  const stderr = "stderr" in result ? result.stderr : "";
  signal?.throwIfAborted();
  if (options.output === "-") return { contents, stderr };
  await writeExportFile(
    options,
    ARTIFACT_EXPORT_FILENAMES[format],
    contents,
    scanIdentity,
    "unsealed" in result && result.unsealed,
  );
  const metadata =
    options.includeMetadata && "threatModel" in result
      ? JSON.stringify({
          path: resolve(options.output),
          provenance: result.provenance,
          threatModel: result.threatModel,
        })
      : undefined;
  return { stderr, metadata };
}
