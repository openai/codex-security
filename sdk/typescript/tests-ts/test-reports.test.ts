import {
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { compareTestReports } from "../scripts/test-report-comparison.mts";
import { bashCommand, runCommand } from "./support/shell.js";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";
import { workflow } from "./support/workflow.js";

const directories = createTemporaryDirectoriesSync();
let root: string;
beforeEach(() => {
  root = directories.create("junit reports ");
});
afterEach(directories.cleanup);

function xml(file: string, contents: string) {
  const path = join(root, file);
  writeFileSync(path, contents);
  return path;
}

function report(file: string, cases: string[], time = 1.25) {
  return xml(
    file,
    `<testsuites tests="${cases.length}" time="${time}"><testsuite>${cases.join("")}</testsuite></testsuites>`,
  );
}

function testcase(name: string, status = "", assertions?: string) {
  const count = assertions === undefined ? "" : ` assertions="${assertions}"`;
  return `<testcase file="tests-ts/example.test.ts" classname="example" name="${name}"${count}>${status}</testcase>`;
}

function compare(...paths: string[]) {
  const logs: string[] = [];
  const errors: string[] = [];
  const status = compareTestReports(paths, {
    log: (line) => logs.push(line),
    error: (line) => errors.push(line),
  });
  return { status, summary: logs.join("\n"), errors };
}

describe("layout comparison workflow", () => {
  const { jobs } = workflow("test-quality");
  const { target } = jobs["runner"]!.strategy!.matrix as {
    target: { os: string; mode: string; shard: number; count: number }[];
  };
  const script = jobs["compare"]!.steps!.find(
    (step) => step.name === "Compare inventories and outcomes",
  )!.run!;
  const linux = "reports/runner-ubuntu-latest";
  const windows = "reports/runner-windows-latest";

  beforeEach(() => {
    mkdirSync(join(root, "reports"));
    mkdirSync(join(root, "sdk/typescript"), { recursive: true });
    symlinkSync(
      join(import.meta.dirname, "../scripts"),
      join(root, "sdk/typescript/scripts"),
      "junction",
    );
    for (const { os, mode, shard } of target) {
      // Each baseline shard splits into two expanded reports.
      const indices =
        mode === "baseline" ? [2 * shard - 1, 2 * shard] : [shard];
      report(
        `reports/runner-${os}-${mode}-${shard}.xml`,
        indices.map((index) => testcase(`${os} case ${index}`)),
      );
    }
  });

  async function run() {
    const result = await runCommand(
      bashCommand(),
      ["-e", "-o", "pipefail", "-c", script],
      {
        cwd: root,
        env: { ...process.env, GITHUB_STEP_SUMMARY: "summary.md" },
      },
    );
    const summary = readFileSync(join(root, "summary.md"), "utf8");
    const matches =
      summary.match(/Identical test inventory and outcomes/gu)?.length ?? 0;
    return { ...result, summary, matches };
  }

  test("compares all three complete OS inventories", async () => {
    const reports = new Set<string>();
    for (const { os, mode, shard, count } of target) {
      reports.add(`${os}-${mode}-${shard}`);
      const baseline = os === "windows-latest" ? 7 : 3;
      expect(count).toBe(mode === "baseline" ? baseline : 2 * baseline);
    }
    expect(reports.size).toBe(target.length);
    const result = await run();
    expect(result.status, result.stderr).toBe(0);
    expect(result.matches).toBe(3);
    for (const report of reports)
      expect(result.summary).toContain(`runner-${report}.xml`);
  });

  test("keeps later OS results when the first inventory loses a test", async () => {
    report(`${linux}-baseline-1.xml`, [testcase("ubuntu-latest case 1")]);
    const result = await run();
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(
      "Extra (1): tests-ts/example.test.ts > example > ubuntu-latest case 2",
    );
    expect(result.matches).toBe(2);
  });

  test("rejects mismatched shard indexes even when counts and inventories agree", async () => {
    for (const [mode, index] of [
      ["baseline", 7],
      ["expanded", 14],
    ] as const) {
      renameSync(
        join(root, `${windows}-${mode}-${index}.xml`),
        join(root, `${windows}-${mode}-${index + 1}.xml`),
      );
    }
    const result = await run();
    expect(result.status).toBe(1);
    expect(result.matches).toBe(3);
    expect(result.stderr).toContain(
      `Missing shard report: ${windows}-baseline-7.xml`,
    );
    expect(result.stderr).toContain(
      `Missing shard report: ${windows}-expanded-14.xml`,
    );
  });

  test("rejects extra files even when both inventories gain the same case", async () => {
    for (const suffix of ["baseline-4", "expanded-7"])
      report(`${linux}-${suffix}.xml`, [testcase("extra")]);
    const result = await run();
    expect(result.status).toBe(1);
    expect(result.matches).toBe(3);
    expect(result.stderr).toContain(
      "Expected 3 reports for ubuntu-latest/baseline, found 4",
    );
    expect(result.stderr).toContain(
      "Expected 6 reports for ubuntu-latest/expanded, found 7",
    );
  });

  test("rejects incomplete layouts even when both lose the same cases", async () => {
    for (const suffix of ["baseline-3", "expanded-5", "expanded-6"])
      rmSync(join(root, `${linux}-${suffix}.xml`));
    const result = await run();
    expect(result.status).toBe(1);
    expect(result.matches).toBe(3);
    expect(result.stderr).toContain(
      `Missing shard report: ${linux}-expanded-6.xml`,
    );
  });
});

describe("JUnit inventory comparison", () => {
  test("counts repeated parameterized outcomes across different shard layouts", () => {
    const two = testcase("same", "", "2");
    const five = testcase("same", "", "5");
    const skipped = testcase("same", "<skipped/>", "5");
    const baseline = [
      report("base1", [two, five, five], 2),
      report("base2", [skipped], 4),
    ];
    const candidate = [
      report("part1", [five], 3),
      report("part2", [skipped, two], 1),
      report("part3", [testcase("same", "", "05")], 1),
    ];
    const match = compare(...baseline, "--", ...candidate);
    expect(match.status, match.errors.join("\n")).toBe(0);
    expect(match.summary).toContain("| part2 | 2 | 1 | 1.00 |");
    expect(match.summary).toContain(
      "Baseline shards: slowest 4.00s; combined test time: 6.00s",
    );
    expect(match.summary).toContain(
      "Slowest candidate: 3.00s; combined test time: 5.00s",
    );

    // All identities still exist. The multiplicity of the five-assertion case changes.
    for (const [replacement, outcome] of [
      [two, "passed > assertions=2"],
      [skipped, "skipped > assertions=5"],
    ] as const) {
      report("part1", [replacement]);
      const result = compare(...baseline, "--", ...candidate);
      expect(result.status).toBe(1);
      expect(result.errors).toEqual([
        "Missing (1): tests-ts/example.test.ts > example > same > passed > assertions=5",
        `Extra (1): tests-ts/example.test.ts > example > same > ${outcome}`,
      ]);
    }
  });

  test("distinguishes Bun TODO results from skipped tests", () => {
    const todo = report("base", [
      testcase("partial", '<skipped message="TODO"/>', "0"),
    ]);
    const skipped = report("part", [testcase("partial", "<skipped/>", "0")]);

    expect(compare(todo, todo).summary).toContain("| base | 1 | 1 | 1.25 |");
    const result = compare(todo, skipped);
    expect(result.status).toBe(1);
    expect(result.errors).toEqual([
      "Missing (1): tests-ts/example.test.ts > example > partial > todo > assertions=0",
      "Extra (1): tests-ts/example.test.ts > example > partial > skipped > assertions=0",
    ]);
  });

  test("reports absent and explicit zero assertion counts in byte order", () => {
    const result = compare(
      report("base", [testcase("é", "", "0"), testcase("z", "", "0")]),
      report("part", [testcase("é"), testcase("z")]),
    );
    expect(result.status).toBe(1);
    expect(result.errors).toEqual([
      "Missing (1): tests-ts/example.test.ts > example > z > passed > assertions=0",
      "Missing (1): tests-ts/example.test.ts > example > é > passed > assertions=0",
      "Extra (1): tests-ts/example.test.ts > example > z > passed",
      "Extra (1): tests-ts/example.test.ts > example > é > passed",
    ]);
  });

  test("normalizes file paths and entities and ignores markup outside direct status children", () => {
    const base = report("base", [testcase("a &amp; &quot; &apos; &lt; &gt;")]);
    const file = xml(
      "portable",
      String.raw`<testsuite xmlns:other="urn:example">
      <!-- <testcase><failure/></testcase> -->
      <system-out><![CDATA[<testcase><failure/></testcase>]]></system-out>
      <testcase file="./tests-ts\example.test.ts" classname="example" name="&#97; &#38; &#x22; &#39; &#60; &#62;">
        <properties><failure/></properties><other:error/>
      </testcase>
    </testsuite>`,
    );
    const result = compare(base, file);
    expect(result.status, result.errors.join("\n")).toBe(0);
    expect(result.summary).toContain("| portable | 1 | 0 | 0.00 |");
  });

  test("reads literal paths and counts the same report twice if supplied twice", () => {
    const cases = [testcase("selected")];
    const base = report("base", cases);
    const literal = report("shard [ab].xml", cases);
    report("shard a.xml", [testcase("unrelated")]);
    expect(compare(base, literal).status).toBe(0);
    const duplicate = compare(base, literal, literal);
    expect(duplicate.status).toBe(1);
    expect(duplicate.errors).toEqual([
      "Extra (1): tests-ts/example.test.ts > example > selected > passed",
    ]);
    const pattern = join(root, "shard *.xml");
    expect(compare(base, pattern).errors.join("\n")).toContain(pattern);
  });

  test("reports available baseline timings when a group is empty", () => {
    const file = report("shard", [testcase("present")]);
    expect(compare("--", file)).toMatchObject({
      status: 1,
      errors: ["No baseline reports supplied"],
    });
    const result = compare(file, "--");
    expect(result).toMatchObject({
      status: 1,
      errors: ["No candidate reports supplied"],
    });
    expect(result.summary).toContain("| shard | 1 | 0 | 1.25 |");
  });

  test("errors override skipped status in either order and later timings are still reported", () => {
    const skipped = testcase("mixed", "<skipped/>");
    const last = report("last", [testcase("passed")]);
    const base = report("base", [skipped, skipped, testcase("passed")]);
    const bad = report("part", [
      testcase("mixed", "<error/><skipped/>"),
      testcase("mixed", "<skipped/><error/>"),
    ]);
    const result = compare(base, bad, last);
    expect(result.status).toBe(1);
    expect(result.errors).toContain(
      "Extra (2): tests-ts/example.test.ts > example > mixed > failed",
    );
    expect(result.summary).toContain("| last | 1 | 0 | 1.25 |");
  });

  test.each([
    "<testsuite><testcase><failure/></testcase></testsuite>",
    '<testsuites failures="1"><testcase/></testsuites>',
    '<testsuites><testsuite errors="1"><testcase/></testsuite></testsuites>',
  ])("matching failed reports cannot qualify a layout: %s", (contents) => {
    const file = xml("failed", contents);
    const result = compare(file, file);
    expect(result.status).toBe(1);
    expect(result.errors).toContain(`${file}: test run failed`);
  });

  test.each([
    "<testsuite><testcase></testsuite>",
    "<testsuite><testcase/></testsuite><extra/>",
    "<testsuite/>",
    '<testsuite tests="2"><testcase/></testsuite>',
    '<testsuite tests="1.0"><testcase/></testsuite>',
    '<testsuite failures="invalid"><testcase/></testsuite>',
    '<testsuite time="1oops"><testcase/></testsuite>',
  ])("rejects an invalid report after a valid shard: %s", (contents) => {
    const first = report("part1", [testcase("kept")]);
    const file = xml("invalid", contents);
    expect(compare(first, file, "--", first, file).status).toBe(1);
  });
});
