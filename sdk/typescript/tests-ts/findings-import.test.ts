import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, test } from "bun:test";
import {
  bindImportedFindings,
  parseImportedFindings,
} from "../src/findings-import.js";
import type { Finding, FindingsDocument } from "../src/models.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { PYTHON } from "./support/security-policy.js";

async function sourceDocument(): Promise<FindingsDocument> {
  return JSON.parse(
    await readFile(
      join(PLUGIN_ROOT, "examples", "legacy-completed-scan", "findings.json"),
      "utf8",
    ),
  );
}

function occurrenceId(index: number): string {
  return "occ_" + index.toString(16).padStart(24, "0");
}

function exportCsv(findings: Finding[], coverage = {}): string {
  return execFileSync(
    PYTHON,
    [
      "-c",
      "import json, sys; sys.path.insert(0, sys.argv[1]); from finalize_scan_contract import build_csv_projection; sys.stdout.buffer.write(build_csv_projection(json.load(sys.stdin.buffer), json.loads(sys.argv[2])))",
      join(PLUGIN_ROOT, "scripts"),
      JSON.stringify(coverage),
    ],
    {
      cwd: join(PLUGIN_ROOT, "scripts"),
      input: JSON.stringify({ findings }),
      encoding: "utf8",
      maxBuffer: 2 * 1024 * 1024,
    },
  );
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
    const [finding] = (await sourceDocument()).findings;
    const rows = [summary, "Following row."].map((text, index) => ({
      ...finding!,
      summary: text,
      occurrenceId: occurrenceId(index),
      extensions: { candidateId: index ? "second" : "\uFEFF" },
    }));
    const csv = exportCsv(rows, deep ? { mode: "deep_repository" } : {});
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
  const [finding] = (await sourceDocument()).findings;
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
  ).rejects.toThrow("duplicate occurrence_id");
});

test("decodes the Python exporter's spreadsheet escapes without stripping literal apostrophes or whitespace", async () => {
  const [finding] = (await sourceDocument()).findings;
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
  ["title", " \t\r\n"],
  ["summary", "\u0085"],
  ["remediation", "\u001c\u001d\u001e\u001f"],
])("requires more than canonical whitespace in %s", async (field, value) => {
  await expect(parseCsv(csvSource({ [field]: value }))).rejects.toThrow(
    "requires " + field,
  );
});

test.each([
  "",
  "./",
  "a/../source",
  "/source",
  "C:source",
  "dir\\source",
  "\t",
  "\0",
])("rejects unsafe path %j", async (path) => {
  await expect(parseCsv(csvSource({ path }))).rejects.toThrow(
    "has an invalid path",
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

test("binds a CSV candidate ID independently of its closure note", async () => {
  const imported = await parseCsv(
    csvSource({
      candidate_id: "candidate-1",
      note: "Covered by an existing guard.",
      status: "closed",
      close_reason: "false_positive",
    }),
  );
  const [row] = bindImportedFindings(imported, "csv", "scan", "target");
  expect(row!.extensions?.["candidateId"]).toBe("candidate-1");
  expect(row!.validation!.summary).toEndWith(
    "Source note: Covered by an existing guard.",
  );
});

test.each(["false_positive", "wont_fix"])(
  "requires a substantive note for %s",
  async (close_reason) => {
    await expect(
      parseCsv(
        csvSource({ note: " \t\u00A0", status: "closed", close_reason }),
      ),
    ).rejects.toThrow("requires a note for its close_reason");
  },
);

test("accepts full findings documents with a byte order mark and empty service payloads", async () => {
  const document = await sourceDocument();
  expect(await parseJson("\uFEFF" + JSON.stringify(document))).toEqual(
    document.findings,
  );
  expect(await parseJson('{"findings":[]}')).toEqual([]);
});

test("binds separate occurrences from the service and treats the original report path as provenance", async () => {
  const finding = (await sourceDocument()).findings[0]!;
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
    ruleId: finding.ruleId,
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
  const document = await sourceDocument();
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

test("reports the malformed JSON diagnostic with the original syntax error", async () => {
  const error = await parseJson('{"findings": [],}').catch((e: Error) => e);
  expect(error).toBeInstanceOf(Error);
  const { name, cause, message } = error as Error;
  expect(name).toBe("CodexSecurityError");
  expect(cause).toBeInstanceOf(SyntaxError);
  expect(message).toContain((cause as Error).message);
});

test("import rejects numbers that the seal cannot represent, including nested extensions", async () => {
  const document = await sourceDocument();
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

test("distinct imported rules stay separate on JSON replay and CSV conversion", async () => {
  const original = (await sourceDocument()).findings[0]!;
  const findings = [
    original,
    {
      ...original,
      ruleId: "second.rule",
      occurrenceId: occurrenceId(2),
      findingId: "csf_000000000000000000000002",
      severity: { level: "low" as const },
    },
  ];
  for (const format of ["json", "csv"] as const) {
    const imported =
      format === "csv" ? await parseCsv(exportCsv(findings)) : findings;
    const bound = bindImportedFindings(imported, format, "first", "dataset");
    const rules = bound.map((row) => row.ruleId);
    expect(new Set(rules).size).toBe(2);
    const replay = await parseJson(JSON.stringify({ findings: bound }));
    expect(
      bindImportedFindings(replay, "json", "second", "dataset").map(
        (row) => row.ruleId,
      ),
    ).toEqual(rules);
  }
});

test("preview rejects ambiguous and lossy JSON, including nested extension values", async () => {
  const finding = (await sourceDocument()).findings[0]!;
  const document = JSON.stringify({
    findings: [{ ...finding, extensions: { value: "TOKEN" } }],
  });
  const extension = (token: string) =>
    parseJson(document.replace('"TOKEN"', token));
  for (const token of [
    '"\\ud800"',
    '{"\\udfff":1}',
    "1e-999",
    "1.0000000000000001",
    '{"level":"high","l\\u0065vel":"low"}',
  ])
    await expect(extension(token)).rejects.toThrow("Findings JSON");
  await expect(
    parseJson(document.slice(0, -1) + ',"findings":[]}'),
  ).rejects.toThrow("Duplicate JSON key");
  const accepted = await extension(
    '["\\ud83d\\ude00",9007199254740991,1e-80,0.4200]',
  );
  expect(accepted[0]!.extensions!["value"]).toEqual([
    "😀",
    Number.MAX_SAFE_INTEGER,
    1e-80,
    0.42,
  ]);
});
