import { afterEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  renderFindingsCsv,
  renderServiceNowAvit,
} from "../src/findings-csv.js";
import type { Finding, FindingsDocument } from "../src/models.js";
import { useTestPython } from "./support/python.js";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";

const plugin = fileURLToPath(
  new URL("../../../plugins/codex-security/", import.meta.url),
);
const python = useTestPython();
const roots = createTemporaryDirectoriesSync();
afterEach(roots.cleanup);

function finding(): Finding {
  const path = join(plugin, "examples/legacy-completed-scan/findings.json");
  return (JSON.parse(readFileSync(path, "utf8")) as FindingsDocument)
    .findings[0]!;
}

function reference(findings: Finding[], mode: string, template = "") {
  const program = `
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import finalize_scan_contract as f
rows = json.load(sys.stdin.buffer)
if sys.argv[3]:
    data = f.servicenow_avit.render(Path(sys.argv[3]), map(f._avit_fields, rows))
else:
    data = f.build_csv_projection({"findings": rows}, {"mode": sys.argv[2]})
sys.stdout.buffer.write(data)
`;
  const result = spawnSync(
    python()!,
    [
      "-I",
      "-X",
      "utf8",
      "-B",
      "-c",
      program,
      join(plugin, "scripts"),
      mode,
      template,
    ],
    { input: JSON.stringify(findings) },
  );
  if (result.error) throw result.error;
  expect(result.status, result.stderr.toString()).toBe(0);
  return { contents: result.stdout, stderr: result.stderr.toString() };
}

test.each(["repository", "deep_repository", "scoped_path"])(
  "CSV bytes match Python in %s mode",
  (mode) => {
    const base = finding();
    base.provenance["lead"] = {
      report: "input.sarif",
      run: 0,
      result: 3,
      ruleId: "CVE-2099-1234",
    };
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
    expect(renderFindingsCsv(rows, mode)).toEqual(
      reference(rows, mode).contents,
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
    const csv = renderFindingsCsv([row], "scoped_path");
    expect(csv).toEqual(reference([row], "scoped_path").contents);
    expect(csv.toString()).toContain(",scoped-id,");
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

test("AVIT preserves template columns, embedded newlines, code points and Python warnings", () => {
  const path = join(roots.create("csv-export-"), "app.csv");
  const template = Buffer.from(
    "\uFEFF\r\n" +
      header.replace("Assigned to", " AßIGNED TO ") +
      ",Extra,Literal,Blank\r\n , , \n" +
      defaults
        .replace("Invoice Desk", "😀".repeat(255))
        .replace("test,,,", "test,stale steps,,") +
      ',"hello,\r\n""world""",3" x 5",',
  );
  writeFileSync(path, template);
  const first = finding(),
    second = finding();
  first.provenance["lead"] = { report: "input.sarif", run: 0, result: 3 };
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

  expect(renderServiceNowAvit(rows, template, path)).toEqual(
    reference(rows, "", path),
  );
  expect(renderServiceNowAvit([], template, path)).toEqual(
    reference([], "", path),
  );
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
  [
    "oversized field",
    header + "\n" + "x".repeat(131073),
    "field larger than field limit",
  ],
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
