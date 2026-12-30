import { expect, test } from "bun:test";
import { normalizeEndorFindings } from "../src/endor-findings.js";
import {
  selectPrivateReport,
  type PrivateImportContext,
} from "../src/private-finding-import.js";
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
  const selected = normalizeEndorFindings(endorFinding()).findings;
  const native = context([format]);
  const report = selectPrivateReport(selected, "endor", native);
  expect(report.format).toBe(format);

  const both = context([format, structured]);
  expect(selectPrivateReport(selected, "endor", both).format).toBe(structured);
  expect(selectPrivateReport(selected, "endor", both, format)).toEqual(report);
  const edited = structuredClone(selected);
  edited[0]!.evidence.title += " (reviewed)";
  for (const limit of ["max_record_bytes", "max_direct_file_bytes"] as const) {
    const constrained = context([format, structured]);
    constrained.limits[limit] = Buffer.byteLength(report.bytes);
    expect(selectPrivateReport(selected, "endor", constrained)).toEqual(report);
    expect(() =>
      selectPrivateReport(selected, "endor", constrained, structured),
    ).toThrow("limit");
    expect(() => selectPrivateReport(edited, "endor", constrained)).toThrow(
      "limit",
    );
  }
  expect(() => selectPrivateReport(edited, "endor", native)).toThrow(
    "represented exactly",
  );
  native.limits.max_record_bytes = 1;
  expect(() => selectPrivateReport(selected, "endor", native)).toThrow(
    "limits",
  );
});
