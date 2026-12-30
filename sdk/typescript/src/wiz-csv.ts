import type { ExternalImportTarget } from "./external-import-contract.js";
import Papa from "papaparse";
import { scannerPrimaryUrl, text } from "./scanner-import.js";
import { validateExternalEvidence } from "./external-import-contract.js";
import type { ExternalFinding } from "./external-findings.js";

export const wizCsvFormat = "wiz-code-vulnerability-csv";
const requiredHeaders = [
  "ID",
  "Name",
  "DetailedName",
  "AssetID",
  "WizURL",
  "CloudPlatform",
  "CloudProviderURL",
];

/** Recognize the supported Wiz vulnerability CSV columns, retaining every cell. */
export function readWizCsv(
  contents: string,
): Record<string, string>[] | undefined {
  // Read arrays so duplicate headers cannot be silently renamed, and unknown
  // columns (including object-prototype names) remain ordinary source data.
  const parsed = Papa.parse<string[]>(contents, {
    delimiter: ",",
    skipEmptyLines: true,
  });
  const [headers, ...rows] = parsed.data;
  if (!headers || !requiredHeaders.every((name) => headers.includes(name)))
    return undefined;
  if (parsed.errors.length)
    throw new Error(`Invalid Wiz CSV: ${parsed.errors[0]!.message}`);
  if (new Set(headers).size !== headers.length)
    throw new Error("Wiz CSV contains duplicate column names.");
  return rows.map((cells, index) => {
    if (cells.length !== headers.length)
      throw new Error(`Wiz CSV row ${index + 2} has the wrong column count.`);
    return Object.fromEntries(headers.map((name, i) => [name, cells[i]!]));
  });
}

export function wizCsvFinding(
  row: Record<string, unknown>,
  sourceFindingId: string,
  target: ExternalImportTarget = "cloud",
): ExternalFinding {
  const name = text(row["Name"]);
  const packageName = text(row["DetailedName"]);
  if (!name || !packageName || !text(row["AssetID"]))
    throw new Error(
      "Wiz CSV finding requires Name, DetailedName, and AssetID.",
    );
  const path = text(text(row["LocationPath"])?.replace(/^\/+/, ""));
  const fixedVersion = text(row["FixedVersion"]);
  const severity = (
    text(row["Severity"]) ??
    text(row["VendorSeverity"]) ??
    text(row["CVSSSeverity"])
  )
    ?.trim()
    .toLowerCase();
  return {
    source_finding_id: sourceFindingId,
    evidence: validateExternalEvidence(
      {
        title: [packageName, text(row["Version"]), name]
          .filter(Boolean)
          .join(" "),
        description: text(row["Description"]),
        severity: severity === "none" ? "unknown" : severity,
        url: scannerPrimaryUrl(row["WizURL"], "Wiz"),
        advisory_ids: [name],
        packages: [
          {
            name: packageName,
            ecosystem: null,
            installed_version: text(row["Version"]),
            manifest_path: path,
            fixed_versions: fixedVersion ? [fixedVersion] : [],
          },
        ],
        locations: path ? [{ path }] : [],
        // A tree URL does not distinguish a slash-containing ref from a directory.
        branch: null,
        code_revision: null,
        source_scan_id: null,
        source_updated_at: null,
        image_digests: [],
        source_data: { format: wizCsvFormat, row },
      },
      target,
    ),
  };
}
