/* Generated from plugin artifact-format.ts. Run `pnpm generate:models`. */
export const ARTIFACT_EXPORT_FILENAMES = {
  csv: "findings.csv",
  "servicenow-avit": "servicenow-avit.csv",
  json: "findings.json",
  sarif: "results.sarif",
  md: "threatmodel.md",
} as const;
export type ExportFormat = keyof typeof ARTIFACT_EXPORT_FILENAMES;
export type ExportArtifactKind = "findings" | "threat-model";

export interface ArtifactProjection {
  contents?: Buffer;
  stderr: string;
  metadata?: string;
}

export interface ArtifactExportArguments {
  scanDir: string;
  savedDeferredCount?: number;
  expectedManifestDigest?: string;
  /** @internal Plugin schema override for finalize-scan-contract. */
  schemaDirectory?: string;
  artifact?: ExportArtifactKind;
  format: ExportFormat;
  output: string;
  sourceRoot?: string;
  avitTemplate?: string;
  /** @deprecated Ignored by the Node.js exporter. */
  pythonPath?: string;
  signal?: AbortSignal;
  includeMetadata?: boolean;
  noClobber?: boolean;
}

export function resolveArtifactFormat(
  artifact: ExportArtifactKind,
  format?: string,
  avitTemplate?: string,
  Failure: new (message: string) => Error = Error,
): ExportFormat {
  const selected = format ?? (artifact === "threat-model" ? "md" : "sarif");
  if (artifact !== "threat-model" && artifact !== "findings")
    throw new Failure("--export-artifact must be findings or threat-model.");
  if (
    !Object.hasOwn(ARTIFACT_EXPORT_FILENAMES, selected) ||
    (artifact === "threat-model") !== (selected === "md")
  ) {
    throw new Failure(
      artifact === "threat-model"
        ? "Threat-model exports only support --export-format md."
        : "Findings exports support --export-format csv, json, sarif, or servicenow-avit.",
    );
  }
  if (selected === "servicenow-avit" && !avitTemplate) {
    throw new Failure(
      "--export-format servicenow-avit requires --avit-template.",
    );
  }
  if (selected !== "servicenow-avit" && avitTemplate !== undefined) {
    throw new Failure(
      "--avit-template is only supported with --export-format servicenow-avit.",
    );
  }
  return selected as ExportFormat;
}
