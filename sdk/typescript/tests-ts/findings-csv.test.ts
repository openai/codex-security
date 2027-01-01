import { expect, test } from "bun:test";
import { hash } from "node:crypto";
import { EOL } from "node:os";
import Papa from "papaparse";
import { readFileSync } from "node:fs";
import {
  renderFindingsCsv,
  renderServiceNowAvit,
} from "../../../plugins/codex-security/mcp-app/src/findings-csv.js";
import type { Finding, FindingsDocument } from "../src/models.js";

const fixture = readFileSync(
  new URL(
    "../../../plugins/codex-security/examples/legacy-completed-scan/findings.json",
    import.meta.url,
  ),
  "utf8",
);
const finding = () => (JSON.parse(fixture) as FindingsDocument).findings[0]!;

// Lock the original export bytes, including record endings and spreadsheet escaping.
test.each(["repository", "deep_repository", "scoped_path"])(
  "CSV preserves export bytes in %s mode",
  (mode) => {
    const base = finding();
    base.locations.push({
      role: "root_control",
      path: "src,control.ts",
      startLine: 9,
    });
    const rows = [
      "'plain",
      "\x85＋Σ",
      '\r\n"x",y',
      "\uFEFF",
      "\x1c＠x",
      " ordinary ",
    ].map((candidateId, i) => ({
      ...base,
      title: candidateId,
      summary: "\tquoted\rvalue",
      provenance: { ...base.provenance, candidateId: i ? "\uFEFF" : "first" },
      extensions: { candidateId, reportId: i === 3 ? "" : "report" },
    }));
    const contents = renderFindingsCsv(rows, mode);
    expect(hash("sha256", contents)).toBe(
      mode === "repository"
        ? "39f30345806dda36ec5aaaaf30cb85581ddc7b6655902305d476e790a48b6a67"
        : "f1fddbada4e3466f59e8029c594fb9dd9a9a8103f37740f3a2697784df3fb54b",
    );
  },
);

test("empty exports retain headers and scoped ledger IDs alone are not deep", () => {
  expect(renderFindingsCsv([], "deep_repository").toString()).toContain(
    ",candidate_id,",
  );
  for (const source of ["extensions", "provenance"] as const) {
    const row = finding();
    row.extensions = {};
    row[source]!.candidateId = "scoped-id";
    expect(renderFindingsCsv([row], "scoped_path").toString()).toContain(
      ",scoped-id,",
    );
  }
  const row = finding();
  row.extensions = { ledgerRowId: "ledger" };
  expect(renderFindingsCsv([row], "scoped_path").toString()).not.toContain(
    ",candidate_id,",
  );
  expect(renderFindingsCsv([row], "deep_repository").toString()).toContain(
    ",ledger,",
  );
});

const example = readFileSync(
  new URL("../../../examples/servicenow-avit-template.csv", import.meta.url),
  "utf8",
);
const [header, defaults] = example.trimEnd().split(/\r?\n/u) as [
  string,
  string,
];

test("AVIT preserves template columns, embedded newlines, code points and missing-step warnings", () => {
  const path = "app.csv";
  const template = Buffer.from(
    "\uFEFF\r\n" +
      header.replace("Assigned to", " AßIGNED TO ") +
      ",Extra,Literal,Blank\r\n , , \n" +
      defaults
        .replace("Invoice Desk", "😀".repeat(255))
        .replace("test,,,", "test,stale steps,,") +
      ',"hello,\r\n""world""",3" x 5",',
  );
  const first = finding(),
    second = finding();
  first.taxonomy.cwe = ["=bad", "CWE-" + "9".repeat(252), "cwe-7"];
  second.taxonomy.cwe = [];
  second.severity.level = "informational";
  second.locations.push({
    role: "root_control",
    path: "queue.ts",
    startLine: 6,
  });
  second.summary = "🌙".repeat(1200);
  second.attackPath = { steps: ["\u0085", "=open", "😀".repeat(1200)] };
  // Historical attacks can record a single step, including literal line endings.
  const legacy = {
    ...finding(),
    attackPath: { steps: "🧭".repeat(998) + "\r\n" },
  } as unknown as Finding;
  const rows = [second, legacy, first];

  const full = renderServiceNowAvit(rows, template, path);
  expect(hash("sha256", full.contents)).toBe(
    "23503edda651630a2fd91ea06826f25f62363ad21cc97b9292a1f68c1186cc9a",
  );
  expect(full.stderr).toBe(
    "Review Steps to reproduce before uploading. Populated steps describe the recorded attack path. Rows with no recorded steps or summary: 1." +
      EOL,
  );
  const empty = renderServiceNowAvit([], template, path);
  expect(hash("sha256", empty.contents)).toBe(
    "e6892ed62efe3e37045ce8f6b15f292c03669aabcadbdc6d4adb2ec2aba2d732",
  );
  expect(empty.stderr).toBe("");
});

test("ServiceNow keeps both CVE pairs when the first explanation fills the field", () => {
  const f = finding();
  f.summary = "x".repeat(1000);
  const alert = { report: "alerts.sarif", run: 0, result: 0 };
  f.provenance["lead"] = {
    ...alert,
    ruleId: "CVE-2099-1000",
    chain: [{ ...alert, result: 1, ruleId: "CVE-2099-2000" }],
    cveIds: ["CVE-2099-1000", "CVE-2099-2000"],
    chainDescription: "The leaked key signs the archive manifest. ".repeat(25),
  };
  // Older scans stored the CVE IDs in the citations and the explanation in summary.
  f.provenance["corroboratingLeads"] = [
    {
      ...alert,
      result: 2,
      ruleId: "CVE-2099-3000",
      chain: [{ ...alert, result: 3, ruleId: "CVE-2099-4000" }],
      summary: "The importer reads the overwritten file.",
    },
  ];
  const { contents, stderr } = renderServiceNowAvit(
    [f],
    Buffer.from(example),
    "template.csv",
  );
  const {
    data: [row],
  } = Papa.parse<Record<string, string>>(contents.toString(), { header: true });
  expect(row?.["Technical details"]).toContain("CVE-2099-1000 → CVE-2099-2000");
  expect(row?.["Technical details"]).toContain("CVE-2099-3000 → CVE-2099-4000");
  expect(row?.["Technical details"]).toContain(
    "The leaked key signs the archive manifest.",
  );
  expect(stderr).toContain("full scan report");
});

test("AVIT explains the reproduction with the summary when no steps are recorded", () => {
  const summary = "=Submit another tenant's item ID.";
  const findings = [
    { summary },
    { summary, steps: [" "] },
    { summary, steps: ["Open the form.", "Submit it."] },
    { summary: "x".repeat(1200) },
    { summary: " " },
  ].map((attackPath) => ({ ...finding(), attackPath }));
  const { contents, stderr } = renderServiceNowAvit(
    findings,
    Buffer.from(example),
    "template.csv",
  );
  const { data } = Papa.parse<Record<string, string>>(contents.toString(), {
    header: true,
    skipEmptyLines: true,
  });
  expect(data.map((row) => row["Steps to reproduce"])).toEqual([
    `'${summary}`,
    `'${summary}`,
    "Open the form.\nSubmit it.",
    "x".repeat(997) + "...",
    "",
  ]);
  expect(stderr).toContain("Rows with no recorded steps or summary: 1.");
});

test("AVIT maps each finding independently while preserving the application row", () => {
  const columns =
    header.replace(
      /Risk rating|CWE category|Vulnerability ID|Steps to reproduce|Technical details/g,
      (field) => field.toUpperCase(),
    ) + ",Release";
  const application = defaults
    .replace("Invoice Desk", "Billing")
    .replace("Requester,,,", "Requester,stale,,");
  // User-defined columns can exceed the old CSV reader's 128 KiB limit.
  const release = "v1, beta " + "x".repeat(131_073);
  const template = Buffer.from(
    "\uFEFF" + columns + "\r\n\r\n" + application + `,"${release}"\r\n  \r\n`,
  );
  const first = finding(),
    second = finding();
  first.locations = [
    { role: "root_control", path: "src/report.ts", startLine: 7, endLine: 13 },
  ];
  first.taxonomy.cwe = ["=bad", "CWE-" + "9".repeat(252), "cwe-22"];
  second.locations = [
    { role: "root_control", path: "src/queue.ts", startLine: 8 },
  ];
  second.findingId = "csf_" + "a".repeat(24);
  second.taxonomy.cwe = [];
  second.severity.level = "informational";
  second.summary = "x".repeat(1200);
  second.title = 'Input",=1+1\r\n=2+2';
  second.attackPath = { steps: ["  =SUM(1,2)", "Inspect the result."] };
  const result = renderServiceNowAvit([first, second], template, "app.csv");
  const { data, meta, errors } = Papa.parse<Record<string, string>>(
    result.contents.toString(),
    { header: true, skipEmptyLines: true },
  );
  expect(errors).toEqual([]);
  expect(meta.fields).toEqual(columns.split(","));
  expect(data).toHaveLength(2);
  for (const row of data)
    expect(row).toMatchObject({ Application: "Billing", Release: release });
  expect(data[0]).toMatchObject({
    "CWE CATEGORY": "CWE-22",
    "VULNERABILITY ID": "",
    "STEPS TO REPRODUCE": "",
  });
  expect(data[1]).toMatchObject({
    "CWE CATEGORY": "",
    "VULNERABILITY ID": second.findingId,
    "RISK RATING": "None",
    "STEPS TO REPRODUCE": "'  =SUM(1,2)\nInspect the result.",
  });
  expect(data[0]!["TECHNICAL DETAILS"]!.split("\n")[0]).toBe(
    first.findingId + " | src/report.ts:7-13",
  );
  expect(data[1]!["TECHNICAL DETAILS"]).toStartWith(
    `${second.findingId} | src/queue.ts:8\n${second.title}\n`,
  );
  expect(data[1]!["TECHNICAL DETAILS"]).toHaveLength(1000);
});

test.each([
  ["missing row", header + "\n", "one application row"],
  ["extra row", example + "\rsecond", "one application row"],
  [
    "missing field",
    header.replace("Risk rating", "Priority") + "\n" + defaults,
    "missing column 'Risk rating'",
  ],
  [
    "duplicate field",
    header + ", Assigned To \n" + defaults + ",tester",
    "duplicate column names",
  ],
  [
    "blank value",
    example.replace("Invoice Desk", " "),
    "at most 255 characters",
  ],
  [
    "application value exceeding 128 KiB",
    example.replace("Invoice Desk", "x".repeat(131_073)),
    "at most 255 characters",
  ],
  [
    "long value",
    example.replace("Invoice Desk", "😀".repeat(256)),
    "at most 255 characters",
  ],
  [
    "unterminated quoted field",
    header + '\n"unfinished',
    "unexpected end of data",
  ],
  ["trailing text after quote", header + '\n"value" ', "expected after"],
])("rejects an AVIT template with %s", (_name, template, message) => {
  expect(() =>
    renderServiceNowAvit([], Buffer.from(template), "app.csv"),
  ).toThrow(message);
});

test("AVIT templates must decode as UTF-8", () => {
  expect(() => renderServiceNowAvit([], Buffer.from([255]), "app.csv")).toThrow(
    "Could not read AVIT template app.csv",
  );
});
