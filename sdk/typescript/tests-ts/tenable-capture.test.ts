import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import Papa from "papaparse";
import { runNodePython } from "./support/python-probe.js";
import { useTestPython } from "./support/python.js";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";

const cli = join(import.meta.dir, "../../../examples/tenable-one/capture.py");
const python = useTestPython();
const temporary = createTemporaryDirectoriesSync(true);
afterEach(temporary.cleanup);

const url = "https://example.org/example/repo";
const asset = {
  asset_id: "6e51b7ca-7ca3-48d0-990f-65a86af6b9c8",
  asset_name: "example/repo",
  asset_class: "CODE_REPOSITORY",
};
const otherId = "3b1febad-1a8a-414a-8302-20cff925f4af";
const device = { ...asset, asset_id: otherId, asset_class: "DEVICE" };
const finding = {
  asset_id: asset.asset_id,
  finding_id: "Demo:0001",
  finding_name: "Example finding",
  severity: "HIGH",
  state: "ACTIVE",
};
const chunk = csv(finding);
const locations = ["--path-column", "src", "--line-column", "pos"];
const output = "selection.json";
const prefix = "tenable 測試 ";
const selection = ["--asset-id", asset.asset_id, "--repository-url", url];

function csv(...rows: Record<string, string>[]) {
  return Papa.unparse(rows) + "\r\n";
}

function capture(
  chunks: string[],
  expected: object[] | string,
  {
    flags = [] as string[],
    assets = [device, asset],
    directory = temporary.create(prefix),
  } = {},
) {
  function write(name: string, text: string) {
    const path = join(directory, name);
    writeFileSync(path, text);
    return path;
  }
  const inventory = write("assets.csv", csv(...assets));
  const files = chunks.map((data, index) => write(`chunk ${index}.csv`, data));
  const path = join(directory, output);
  const bytes = () => (existsSync(path) ? readFileSync(path) : undefined);
  const previous = bytes();
  const inputs = ["-X", "utf8", cli, "--assets", inventory, ...selection];
  const args = [...inputs, "--output", path, "--findings", ...files, ...flags];
  const result = runNodePython(python()!, args);
  if (result.error) throw result.error;
  if (typeof expected === "string") {
    expect(result.status, result.stderr).toBe(1);
    expect(result.stderr).toStartWith("capture.py: ");
    expect(result.stderr).toContain(expected);
    expect(bytes()).toStrictEqual(previous);
    return;
  }
  expect(result.status, result.stderr).toBe(0);
  expect(JSON.parse(readFileSync(path, "utf8"))).toStrictEqual({
    format: "tenable-one-code-repository/v1",
    asset,
    repository_url: url,
    findings: expected,
  });
}

test("selects fields and preserves case-sensitive IDs across chunks", () => {
  const path = "lib/example.py";
  const line = Number.MAX_SAFE_INTEGER;
  const base = {
    ...finding,
    description: "x".repeat(131072) + ' "two lines",\nand a comma.',
    solution: "Use the existing guard.",
  };
  const pathOnly = { ...base, finding_id: "demo:0001" };
  const unlocated = { ...base, finding_id: "another" };
  const blank = { ...base, finding_id: "blank" };
  const first = csv({ ...base, src: path, pos: String(line) });
  const second = csv(
    { ...pathOnly, src: "other.py", pos: "0" },
    { ...unlocated, src: "", pos: "0" },
    { ...blank, src: "", pos: "" },
  );
  const expected = [
    { ...base, code_file_path: path, code_line_number: line },
    { ...pathOnly, code_file_path: "other.py" },
    unlocated,
    blank,
  ];
  capture([first, second], expected, { flags: locations });
});

test("maps default vendor headers and omits unmapped locations", () => {
  const { finding_name, severity, ...fields } = finding;
  const vendor = {
    ...fields,
    finding_detection_name: finding_name,
    finding_severity: severity,
    finding_solution: "Fix",
    finding_description: "Details",
    code_file_path: "ignored.py",
    code_line_number: "9",
    other: "ignored",
  };
  const expected = { ...finding, solution: "Fix", description: "Details" };
  capture([csv(vendor)], [expected]);
});

test("saves a header-only export and rejects overwriting it", () => {
  const directory = temporary.create(prefix);
  const header =
    "asset_id,finding_id,finding_detection_name,finding_severity,state\n";
  capture([header], [], { directory });
  capture([chunk], output, { directory });
});

test("rejects mixed assets, duplicate IDs and inconsistent or missing headers", () => {
  const mixed = csv({ ...finding, asset_id: otherId });
  const duplicate = csv({ ...finding, finding_name: "Conflicting title" });
  const { state: _, ...missing } = finding;
  const reversed = Object.fromEntries(Object.entries(finding).reverse());
  const flags = ["--path-column", "not_exported"];
  capture([chunk, mixed], "different or missing asset_id");
  capture([chunk, duplicate], "duplicate finding_id");
  capture([chunk, csv(reversed)], "column names or order differ");
  capture([chunk, csv(missing)], "missing CSV columns: state");
  capture([chunk], "missing CSV columns: not_exported", { flags });
});

test("requires exactly one matching code repository", () => {
  const assets = [{ ...asset, asset_class: "DEVICE" }];
  capture([chunk], "asset ID was not found", { assets: [device] });
  capture([chunk], "multiple inventory rows", { assets: [asset, asset] });
  capture([chunk], "must have asset_class CODE_REPOSITORY", { assets });
});

test("rejects invalid locations before publishing", () => {
  for (const [src, pos, message] of [
    ["", "7", "requires a mapped repository path"],
    ["a.py", "9007199254740992", "exceeds the maximum exact line number"],
    ["a.py", "-1", "must be a nonnegative integer"],
    ["a.py", "3.5", "must be a nonnegative integer"],
  ] as const) {
    capture([csv({ ...finding, src, pos })], message, { flags: locations });
  }
});
