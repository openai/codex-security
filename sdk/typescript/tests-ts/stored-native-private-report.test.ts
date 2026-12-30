import { expect, test } from "bun:test";
import { normalizeEndorFindings } from "../src/endor-findings.js";
import {
  selectPrivateReport,
  type PrivateImportContext,
} from "../src/private-finding-import.js";
import { normalizeWizJson } from "../src/wiz-findings.js";
import { endorFinding } from "./support/endor-import-fixtures.js";

const structured = "security.findings.v1";
const context = (formats: string[]): PrivateImportContext => ({
  object: "security.finding_import_context",
  context_version: "current",
  can_upload: true,
  can_create_import_jobs: true,
  can_read: true,
  formats,
  limits: { max_direct_file_bytes: 1_000_000, max_record_bytes: 100_000 },
});

test("native fallback respects both inbox limits, reviewed edits and the approved format", () => {
  const format = "endor.findings_json.v1";
  const raw = endorFinding();
  const selected = normalizeEndorFindings(raw).findings;
  const native = context([format]);
  const report = selectPrivateReport(selected, "endor", native);
  expect(report.format).toBe(format);

  const both = context([format, structured]);
  expect(selectPrivateReport(selected, "endor", both).format).toBe(structured);
  expect(selectPrivateReport(selected, "endor", both, format)).toEqual(report);
  const edited = structuredClone(selected);
  edited[0]!.evidence.title += " (reviewed)";
  for (const [limit, payload] of [
    ["max_record_bytes", raw],
    ["max_direct_file_bytes", { list: { objects: [raw] } }],
  ] as const) {
    const constrained = context([format, structured]);
    constrained.limits[limit] = Buffer.byteLength(JSON.stringify(payload));
    expect(selectPrivateReport(selected, "endor", constrained)).toEqual(report);
    expect(() =>
      selectPrivateReport(selected, "endor", constrained, structured),
    ).toThrow("limit");
    expect(() => selectPrivateReport(edited, "endor", constrained)).toThrow(
      "limit",
    );
    constrained.limits[limit]--;
    expect(() =>
      selectPrivateReport(selected, "endor", constrained, format),
    ).toThrow("limits");
  }
  expect(() => selectPrivateReport(edited, "endor", native)).toThrow(
    "represented exactly",
  );
});

test("Wiz can use a native array when the structured file is too large", () => {
  const raw = [
    {
      id: "wiz-id",
      name: "CVE-2099-0001",
      severity: "HIGH",
      detailedName: "lodash",
      vulnerableAsset: { id: "asset" },
    },
  ];
  const format = "wiz.vulnerability_json.v1";
  const inbox = context([structured, format]);
  inbox.limits.max_direct_file_bytes = Buffer.byteLength(JSON.stringify(raw));
  const selected = normalizeWizJson(raw, "cloud").findings;
  const report = selectPrivateReport(selected, "wiz", inbox);
  expect(report.format).toBe(format);
  expect(JSON.parse(report.bytes)).toEqual(raw);
});
