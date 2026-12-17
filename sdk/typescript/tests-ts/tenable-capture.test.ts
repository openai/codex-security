import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import Papa from "papaparse";
import { asset, repositoryUrl, row, selection } from "./support/tenable.js";
import { runNodePython } from "./support/python-probe.js";
import { useTestPython } from "./support/python.js";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";

const cli = join(import.meta.dir, "../../../examples/tenable-one/capture.py");
const python = useTestPython();
const temporary = createTemporaryDirectoriesSync(true);
afterEach(temporary.cleanup);

const otherId = "10000000-0000-4000-8000-000000000002";
const device = { ...asset, asset_id: otherId, asset_class: "DEVICE" };
const finding = { ...row, finding_id: "Demo:0001", severity: "HIGH" };
const chunk = csv(finding);
const locations = ["--path-column", "src", "--line-column", "pos"];
const output = "selection.json";
const prefix = "tenable 測試 ";
const identity = [
  "--asset-id",
  asset.asset_id,
  "--repository-url",
  repositoryUrl,
];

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
  const args = [
    "--assets",
    inventory,
    ...identity,
    "--findings",
    ...files,
    ...flags,
  ];
  const result = runNodePython(python()!, [
    "-X",
    "utf8",
    cli,
    ...args,
    "--output",
    path,
  ]);
  if (result.error) throw result.error;
  if (process.platform === "linux") {
    const nativePath = join(directory, "node-" + output);
    const native = spawnSync(
      "node",
      [
        "--experimental-strip-types",
        cli.replace(/py$/u, "mts"),
        ...args,
        "--output",
        nativePath,
      ],
      { encoding: "utf8" },
    );
    expect(native.status, native.stderr).toBe(result.status);
    if (typeof expected === "string") expect(native.stderr).toContain(expected);
    expect(
      existsSync(nativePath) ? readFileSync(nativePath) : undefined,
    ).toStrictEqual(bytes());
    if (native.status === 0)
      expect(statSync(nativePath).mode & 0o777).toBe(0o600);
  }
  if (typeof expected === "string") {
    expect(result.status, result.stderr).toBe(1);
    expect(result.stderr).toStartWith("capture.py: ");
    expect(result.stderr).toContain(expected);
    expect(bytes()).toStrictEqual(previous);
    return;
  }
  expect(result.status, result.stderr).toBe(0);
  expect(JSON.parse(readFileSync(path, "utf8"))).toStrictEqual({
    ...selection,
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

test("accepts a UTF-8 BOM and mixed line endings", () => {
  capture(["\uFEFF" + chunk.replace("\r\n", "\r\n\n")], [finding]);
});

test("repeating --findings retains earlier chunks in order", () => {
  const directory = temporary.create(prefix);
  const path = join(directory, "last.csv");
  const last = { ...finding, finding_id: "Demo:0002" };
  writeFileSync(path, csv(last));
  capture([chunk], [finding, last], { directory, flags: ["--findings", path] });
});

test.each([
  ["row width", chunk + "truncated\n"],
  ["unexpected end of data", chunk + '"unterminated'],
  ["expected after", chunk + '"closed"more'],
  ["duplicate or empty CSV column", chunk.replace("state", "state,state")],
])("rejects malformed CSV: %s", (message, data) => capture([data], message));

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

const { state: _, ...missing } = finding;
const reversed = Object.fromEntries(Object.entries(finding).reverse());
const mixed = csv({ ...finding, asset_id: otherId });
const duplicate = csv({ ...finding, finding_name: "Conflicting title" });
const flags = ["--path-column", "not_exported"];
const assets = [{ ...asset, asset_class: "DEVICE" }];
test.each([
  ["different or missing asset_id", [chunk, mixed], {}],
  ["duplicate finding_id", [chunk, duplicate], {}],
  ["column names or order differ", [chunk, csv(reversed)], {}],
  ["missing CSV columns: state", [chunk, csv(missing)], {}],
  ["missing CSV columns: not_exported", [chunk], { flags }],
  ["asset ID was not found", [chunk], { assets: [device] }],
  ["multiple inventory rows", [chunk], { assets: [asset, asset] }],
  ["must have asset_class CODE_REPOSITORY", [chunk], { assets }],
])("rejects a capture: %s", (message, chunks, options) => {
  capture(chunks, message, options);
});

test.each([
  ["", "7", "requires a mapped repository path"],
  ["a.py", "9007199254740992", "exceeds the maximum exact line number"],
  ["a.py", "-1", "must be a nonnegative integer"],
  ["a.py", "3.5", "must be a nonnegative integer"],
])("rejects location %s:%s before publishing", (src, pos, message) => {
  capture([csv({ ...finding, src, pos })], message, { flags: locations });
});
