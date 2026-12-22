import { lstat, readFile, realpath } from "node:fs/promises";
import { resolve } from "node:path";
import * as z from "zod/v4";
import {
  ARTIFACT_EXPORT_FILENAMES,
  resolveArtifactFormat,
  type ArtifactExportArguments,
  type ArtifactProjection,
  type ExportFormat,
} from "./artifact-format";
import { checkTemplateOutput, writeExportFile } from "./artifact-output";
import { renderFindingsCsv, renderServiceNowAvit } from "./findings-csv";
import { renderFindingsHtml } from "./findings-html";
import { findingsSarif } from "./findings-sarif";
import { loadSealedContract, readThreatModelExport } from "./sealed-contract";

async function projectFindings(
  format: Exclude<ExportFormat, "md">,
  options: ArtifactExportArguments,
) {
  const {
    scanDir,
    sourceRoot,
    signal,
    savedDeferredCount,
    avitTemplate,
    expectedManifestDigest,
    schemaDirectory,
  } = options;
  let root;
  if (sourceRoot !== undefined) {
    root = await realpath(sourceRoot, { encoding: "buffer" }).catch(
      () => undefined,
    );
    if (!root || !(await lstat(root).catch(() => undefined))?.isDirectory())
      throw new Error("source root: expected an existing directory");
  }
  const sealed = await loadSealedContract(scanDir, {
    profile: "findings-export",
    findingsFormat: format,
    expectedManifestDigest,
    schemaDirectory,
    signal,
  });
  const scanIdentity = sealed.scanIdentity!;
  if (format === "sarif")
    return {
      scanIdentity,
      contents: await findingsSarif(sealed, savedDeferredCount, root, signal),
      stderr: "",
    };
  const {
    manifest: { scan },
    review,
    findings,
    mode,
  } = sealed.contract;
  const count = scan.coverageRef
    ? review.deferredCount
    : (scan.review?.deferredCount ?? savedDeferredCount);
  const stderr = count
    ? `codex-security: warning: Deferred review items: ${count}\n`
    : "";
  if (format === "json")
    return { scanIdentity, contents: sealed.findingsBytes!, stderr };
  if (format === "html")
    return {
      scanIdentity,
      contents: renderFindingsHtml(
        scan,
        findings.findings,
        sealed.coverage!,
        count,
      ),
      stderr,
    };
  if (format === "csv")
    return {
      scanIdentity,
      contents: renderFindingsCsv(findings.findings, mode),
      stderr,
    };

  const path = avitTemplate!; // Required by resolveArtifactFormat.
  const template = await readFile(path, { signal }).catch((error: Error) => {
    signal?.throwIfAborted();
    throw new Error(`Could not read AVIT template ${path}: ${error.message}`, {
      cause: error,
    });
  });
  const avit = renderServiceNowAvit(findings.findings, template, path);
  return {
    scanIdentity,
    contents: avit.contents,
    stderr: stderr + avit.stderr,
  };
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
  let metadata: ArtifactProjection["metadata"];
  if (options.includeMetadata && "threatModel" in result) {
    const { provenance, threatModel } = result;
    if (!z.record(z.string(), z.json()).validate(provenance))
      throw new Error("Invalid threat model export provenance.");
    metadata = { path: resolve(options.output), provenance, threatModel };
  }
  await writeExportFile(
    options,
    ARTIFACT_EXPORT_FILENAMES[format],
    contents,
    scanIdentity,
    "unsealed" in result && result.unsealed,
  );
  return { stderr, metadata };
}
