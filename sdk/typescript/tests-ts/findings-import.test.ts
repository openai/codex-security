import { renderFindingsCsv } from "../../../plugins/codex-security/mcp-app/src/findings-csv.js";
import { expect, test } from "bun:test";
import {
  bindImportedFindings,
  parseImportedFindings,
} from "../src/findings-import.js";
import type { Finding } from "../src/models.js";
import { legacyFindings, PLUGIN_ROOT } from "./plugin-root.js";

function occurrenceId(index: number): string {
  return "occ_" + index.toString(16).padStart(24, "0");
}

function exportCsv(findings: Finding[], mode = "repository"): string {
  return renderFindingsCsv(findings, mode).toString();
}

const parseCsv = (source: string) =>
  parseImportedFindings(source, "csv", PLUGIN_ROOT);
const parseJson = (source: string) =>
  parseImportedFindings(source, "json", PLUGIN_ROOT);

test("only an empty export with the correct header can represent zero CSV findings", async () => {
  expect(await parseCsv(exportCsv([]))).toEqual([]);
  for (const invalid of ["", "title,summary\n"])
    await expect(parseCsv(invalid)).rejects.toThrow("export columns");
});

test.each([false, true])(
  "reads real exported rows beyond the newline detection sample (deep=%p)",
  async (deep) => {
    // The first quoted cell closes after Papa's 1 MiB sample and contains embedded CRs.
    const summary = "A\rB\rC\r" + "x".repeat(1024 * 1024);
    const [finding] = (await legacyFindings()).findings;
    const rows = [summary, "Following row."].map((text, index) => ({
      ...finding!,
      summary: text,
      occurrenceId: occurrenceId(index),
      extensions: { candidateId: index ? "second" : "\uFEFF" },
    }));
    const csv = exportCsv(rows, deep ? "deep_repository" : "repository");
    for (const newline of deep ? ["\r\n"] : ["\r\n", "\r", "\n"]) {
      const imported = await parseCsv(
        (deep ? "\uFEFF" : "") + csv.replaceAll("\r\n", newline),
      );
      expect(imported).toHaveLength(2);
      for (const [index, row] of rows.entries()) {
        expect(imported[index]).toMatchObject({
          findingId: row.findingId,
          occurrenceId: row.occurrenceId,
        });
        expect(imported[index]!.summary === row.summary).toBe(true);
        expect(imported[index]!.extensions?.["candidateId"]).toBe(
          deep ? row.extensions.candidateId : undefined,
        );
      }
    }
  },
);

test("auto-detects CR records following a CRLF header and skipped empty record", async () => {
  const [finding] = (await legacyFindings()).findings;
  const rows = [1, 2].map((index) => ({
    ...finding!,
    occurrenceId: occurrenceId(index),
  }));
  const [header, ...body] = exportCsv(rows).split("\r\n");
  const imported = await parseCsv(header + "\r\n\r" + body.join("\r"));
  expect(imported.map((item) => item.occurrenceId)).toEqual([
    occurrenceId(1),
    occurrenceId(2),
  ]);
  await expect(
    parseCsv(header + "\r\n" + body[0] + "\r\n" + body[0]),
  ).rejects.toThrow("CSV row 3 has a duplicate occurrence_id");
});

test("decodes the exporter's spreadsheet escapes without stripping literal apostrophes or whitespace", async () => {
  const [finding] = (await legacyFindings()).findings;
  const values = [
    "'--no-verify' skips hooks",
    "''=literal",
    "'Literal",
    "'=1+1",
    "  λ. \n",
    "\u0085=formula",
    "\u001c\u001d\u001e\u001f=formula",
    "\uFEFF=formula",
    "=formula",
    " +formula",
    "-option",
    "@owner",
    "\tTabbed",
    "\nNewline",
    "  ＝wide",
    " ＋wide",
    "－wide",
    "＠wide",
  ];
  const paths = [" ", "\u2028", "\uFEFF", "@source.ts"];
  const rows = values.map((value, index) => ({
    ...finding!,
    occurrenceId: occurrenceId(index),
    title: value,
    summary: "@summary",
    remediation: "\tremediation",
    locations: [{ path: paths[index % paths.length]!, startLine: 1 }],
  }));
  const imported = await parseCsv(exportCsv(rows));
  expect(imported.map((item) => item.title)).toEqual(values);
  expect(imported[0]).toMatchObject({
    summary: "@summary",
    remediation: "\tremediation",
  });
  expect(
    imported.slice(0, paths.length).map((item) => item.locations[0]!.path),
  ).toEqual(paths);
});

// External sources may quote and reorder columns.
function csvSource(fields: Record<string, string> = {}): string {
  const row = {
    finding_id: "csf_000000000000000000000001",
    occurrence_id: occurrenceId(1),
    title: "Synthetic finding",
    summary: "Reported summary",
    severity: "high",
    confidence: "high",
    status: "open",
    close_reason: "",
    note: "",
    remediation: "Validate the input.",
    path: "source.ts",
    start_line: "1",
    end_line: "",
    ...fields,
  };
  return (
    [Object.keys(row), Object.values(row)]
      .map((cells) =>
        cells.map((cell) => `"${cell.replaceAll('"', '""')}"`).join(","),
      )
      .join("\r\n") + "\r\n"
  );
}

test.each([
  [{ finding_id: "finding-1" }, "has an invalid finding_id"],
  [{ title: "" }, "requires title"],
  [{ title: " \t\r\n" }, "requires title"],
  [{ summary: "\u0085" }, "requires summary"],
  [{ remediation: "\u001c\u001d\u001e\u001f" }, "requires remediation"],
  [{ severity: "urgent" }, "has an invalid severity"],
  [
    { status: "closed", close_reason: "deferred" },
    "has an invalid close_reason",
  ],
  [
    { status: "closed", close_reason: "false_positive", note: "" },
    "requires a note for its close_reason",
  ],
  [{ start_line: "45", end_line: "44" }, "has end_line before start_line"],
] as const)("reports the invalid CSV cell in %j", async (fields, message) => {
  await expect(parseCsv(csvSource(fields))).rejects.toThrow(
    `CSV row 2 ${message}`,
  );
});

test.each([
  "",
  "./",
  "../escape.py",
  "a/../source",
  "/source",
  "C:source",
  "dir\\source",
  "\t",
  "\0",
])("rejects unsafe path %j", async (path) => {
  await expect(parseCsv(csvSource({ path }))).rejects.toThrow(
    "CSV row 2 has an invalid path",
  );
});

test.each([
  [" \t\r\n\u00A0", undefined],
  ["  ordinary λ  ", "  ordinary λ  "],
  [" \t\uFEFF \t", " \t\uFEFF \t"],
  ["\u0085", "\u0085"],
  ["\u001c\u001d\u001e\u001f", "\u001c\u001d\u001e\u001f"],
  ["'\u0085=formula", "\u0085=formula"],
  ["'\uFEFF=formula", "'\uFEFF=formula"],
] as const)(
  "preserves literal candidate and note %j under quoted and reordered headers",
  async (value, expected) => {
    const imported = await parseCsv(
      csvSource({
        note: value,
        candidate_id: value,
        status: "closed",
        close_reason: expected ? "false_positive" : "already_fixed",
      }),
    );
    const [row] = bindImportedFindings(imported, "csv", "scan", "target");
    expect(row!.extensions?.["candidateId"]).toBe(expected);
    const summary = row!.validation!.summary;
    if (expected === undefined) expect(summary).not.toContain("Source note:");
    else expect(summary).toEndWith("Source note: " + expected);
  },
);

test.each(["false_positive", "wont_fix"])(
  "requires a substantive note for %s",
  async (close_reason) => {
    await expect(
      parseCsv(
        csvSource({ note: " \t\u00A0", status: "closed", close_reason }),
      ),
    ).rejects.toThrow("CSV row 2 requires a note for its close_reason");
  },
);

test("accepts full findings documents with a byte order mark and empty service payloads", async () => {
  const document = await legacyFindings();
  expect(await parseJson("\uFEFF" + JSON.stringify(document))).toEqual(
    document.findings,
  );
  expect(await parseJson('{"findings":[]}')).toEqual([]);
});

test("binds separate occurrences from the service and treats the original report path as provenance", async () => {
  const finding = (await legacyFindings()).findings[0]!;
  finding.writeup = { reportPath: "findings/source-report/source-report.md" };
  finding.extensions = {
    candidateId: "ISSUE-42",
    import: { sourceSystem: "synthetic" },
  };
  const findings = [finding, { ...finding, occurrenceId: occurrenceId(2) }];
  const parsed = await parseJson(JSON.stringify({ findings }));
  const bound = bindImportedFindings(parsed, "json", "scan", "dataset");
  expect(bound).toHaveLength(2);
  expect(bound[0]!.findingId).not.toEqual(bound[1]!.findingId);
  expect(bound[0]!.occurrenceId).not.toEqual(bound[1]!.occurrenceId);
  expect(bound[0]).toMatchObject({
    ruleId: "import.json",
    identity: { anchor: finding.occurrenceId },
    title: finding.title,
    summary: finding.summary,
    locations: finding.locations,
    provenance: { source: "json_import" },
    extensions: {
      candidateId: "ISSUE-42",
      import: {
        format: "json",
        sourceFindingId: finding.findingId,
        sourceOccurrenceId: finding.occurrenceId,
        sourceRuleId: finding.ruleId,
        sourceIdentity: finding.identity,
        sourceFingerprints: finding.fingerprints,
        sourceProvenance: finding.provenance,
        sourceWriteup: finding.writeup,
        previousImport: { sourceSystem: "synthetic" },
      },
    },
  });
  expect(bound[0]).not.toHaveProperty("writeup");

  expect(parsed).toEqual(findings);
});

test("rejects incompatible metadata, noncanonical shapes and repeated JSON occurrences", async () => {
  const document = await legacyFindings();
  const [finding] = document.findings;
  for (const payload of [
    { ...document, schemaVersion: "2.0" },
    { findings: [{ title: "Incomplete" }] },
    { findings: [{ ...finding, severity: { level: "urgent" } }] },
  ])
    await expect(parseJson(JSON.stringify(payload))).rejects.toThrow(
      "findings schema",
    );
  await expect(parseJson("[]")).rejects.toThrow(
    "must contain a findings document",
  );
  await expect(
    parseJson(JSON.stringify({ findings: [finding, finding] })),
  ).rejects.toThrow("duplicate occurrenceId");
});

test("rejects escaped duplicate source rules before importing findings", async () => {
  const duplicate = String.raw`{"findings":[{"ruleId":"first","rule\u0049d":"other"}]}`;
  await expect(parseJson(duplicate)).rejects.toThrow(
    'Duplicate JSON key "ruleId"',
  );
});

test("reports the malformed JSON diagnostic with the original syntax error", async () => {
  const error = await parseJson('{"findings": [],}').catch((e: Error) => e);
  expect(error).toBeInstanceOf(Error);
  const { name, cause, message } = error as Error;
  expect(name).toBe("CodexSecurityError");
  expect(cause).toBeInstanceOf(SyntaxError);
  expect(message).toContain((cause as Error).message);
});

test("import rejects numbers that the seal cannot represent, including nested extensions", async () => {
  const document = await legacyFindings();
  const findings = [
    { ...document.findings[0], extensions: { externalId: "9007199254740993" } },
  ];
  const raw = JSON.stringify({ ...document, findings });
  expect(await parseImportedFindings(raw, "json", PLUGIN_ROOT)).toHaveLength(1);
  for (const value of ["9007199254740993", "1e400"])
    await expect(
      parseImportedFindings(
        raw.replace('"9007199254740993"', value),
        "json",
        PLUGIN_ROOT,
      ),
    ).rejects.toThrow(/safe integer|finite JSON numbers/u);
});
