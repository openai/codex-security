import type { SeverityLevel } from "./models.js";

export const ARTIFACT_EXPORT_FILENAMES = {
  csv: "findings.csv",
  html: "findings.html",
  json: "findings.json",
  sarif: "results.sarif",
  md: "threatmodel.md",
  "servicenow-avit": "servicenow-avit.csv",
} as const;
export type ExportFormat = keyof typeof ARTIFACT_EXPORT_FILENAMES;
export type ExportArtifactKind = "findings" | "threat-model";

export const sarifSeverity: Record<
  SeverityLevel,
  { level: string; score: number }
> = {
  critical: { level: "error", score: 9.5 },
  high: { level: "error", score: 8 },
  medium: { level: "warning", score: 5 },
  low: { level: "note", score: 2 },
  informational: { level: "note", score: 0 },
};

type JsonValue =
  string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

export interface ArtifactProjection {
  contents?: Buffer;
  stderr: string;
  metadata?: {
    path: string;
    provenance: Record<string, JsonValue>;
    threatModel: Record<string, unknown>;
  };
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
        : "Findings exports support --export-format csv, html, json, sarif, or servicenow-avit.",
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
