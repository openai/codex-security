export const csvRow: Record<string, string> = {
  ID: "csv-occurrence-1",
  WizURL: "https://app.wiz.io/vulnerability-findings/csv-occurrence-1",
  Name: "CVE-2026-0001",
  DetailedName: "example-package",
  AssetID: "synthetic-repository-branch",
  AssetName: "example/project/feature/parser",
  CloudPlatform: "GitHub",
  CloudProviderURL: "https://github.com/example/project/tree/feature/parser",
  Severity: "HIGH",
  VendorSeverity: "LOW",
  CVSSSeverity: "CRITICAL",
  Description: 'A quoted "description", with a comma.\r\nAnd another line.',
  LocationPath: "/package-lock.json",
  Version: "1.0.0",
  FixedVersion: "2.0.0",
  DetectionMethod: "Library",
  FindingStatus: "Resolved",
  LastDetected: "2026-01-02T03:04:05Z",
};

export function csvReport(
  rows: Record<string, string>[],
  headers = Object.keys(rows[0] ?? csvRow),
): string {
  const quote = (value: string) => '"' + value.replaceAll('"', '""') + '"';
  return [headers, ...rows.map((row) => headers.map((key) => row[key] ?? ""))]
    .map((cells) => cells.map(quote).join(","))
    .join("\r\n");
}
