import { expect, test } from "bun:test";
import { cp, readFile, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { updateTestTimings } from "../scripts/update-test-timings.mts";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { runCommand } from "./support/shell.js";

test("refreshes one platform from all supplied reports and preserves the snapshot on failure", async () => {
  const previous = {
    "untouched.test.ts": { darwin: 3 },
    "skipped.test.ts": { linux: 8, win32: 7 },
    "names&paths.test.ts": { darwin: 20, linux: 9, win32: 4 },
  };
  const reports = [
    String.raw`<testsuites failures="0"><testsuite>
      <testcase file="C:\tests-ts\names&amp;paths.test.ts" time="2" />
      <testcase file="tests-ts/names&amp;paths.test.ts" time="4" />
      <testcase file="tests-ts/names&amp;paths.test.ts" time="12"><skipped /></testcase>
      <testcase file="tests-ts/skipped.test.ts" time="0"><skipped /></testcase>
      <testcase file="tests-ts/not-run.test.ts"><skipped /></testcase>
      <testcase file="tests-ts/quick.test.ts" time="0" />
    </testsuite></testsuites>`,
    '<testcase file="names&amp;paths.test.ts" time="100.4"/>',
    '<testcase file="names&amp;paths.test.ts"><skipped/></testcase>',
  ];
  const windows = updateTestTimings(previous, "win32", reports);
  expect(previous["names&paths.test.ts"].win32).toBe(4);
  reports.push(
    '<testsuite><testcase file="names&amp;paths.test.ts" time="1"/><testcase file="added.test.ts" time="0.24"/></testsuite>',
  );

  await using fixture = await scopedTemporaryDirectory("sdk-timings-");
  const path = (file: string) => join(fixture.path, file);
  const script = "update-test-timings.mts";
  const sdk = join(import.meta.dir, "..");
  for (const name of [script, "is-main.mjs"])
    await cp(join(sdk, "scripts", name), join(path("scripts"), name));
  await symlink(path("scripts"), path("current"), "junction");
  await symlink(join(sdk, "node_modules"), path("node_modules"), "junction");
  const snapshot = join(path("scripts"), "test-timings.json");
  await writeFile(snapshot, JSON.stringify(windows));
  const files = reports.map((_, index) => path(`${index}.xml`));
  for (const [index, text] of reports.entries())
    await writeFile(files[index]!, text);
  const entry = join(path("current"), script);
  const run = (...args: string[]) =>
    runCommand("node", ["--experimental-strip-types", entry, ...args]);
  const { status, stderr } = await run("linux", ...files);
  expect(status, stderr).toBe(0);
  const updated = await readFile(snapshot, "utf8");
  const expected = {
    "added.test.ts": { linux: 0.2 },
    "names&paths.test.ts": { darwin: 20, linux: 6, win32: 53.2 },
    "quick.test.ts": { win32: 0.1, linux: 0.1 },
    "skipped.test.ts": { linux: 8, win32: 7 },
    "untouched.test.ts": { darwin: 3 },
  };
  expect(Object.entries(JSON.parse(updated))).toEqual(Object.entries(expected));
  await writeFile(
    files[1]!,
    '<testsuites errors="1"><testcase file="a.test.ts"/></testsuites>',
  );
  const failed = await run("darwin", ...files);
  expect(failed.stderr).toContain("Use successful JUnit reports");
  expect(failed.status).not.toBe(0);
  expect(await readFile(snapshot, "utf8")).toBe(updated);
});

test.each([
  [
    '<testsuite failures="1"><testcase file="a"/></testsuite>',
    "successful JUnit",
  ],
  ['<testcase file="a"><failure/></testcase>', "successful JUnit"],
  ['<testcase file="a"><error/></testcase>', "successful JUnit"],
  ['<testcase file="a" time="NaN"/>', "nonnegative duration"],
  ['<testcase file="a" time="-1"/>', "nonnegative duration"],
  ['<testcase time="1"/>', "needs a file"],
  ["<testsuite/>", "no test cases"],
  ['<testsuite><testcase file="a"/>', undefined],
] as const)("rejects unusable timing input %s", (report, reason) => {
  const previous = { a: { linux: 5 } };
  const first = '<testcase file="a" time="10"/>';
  expect(() => updateTestTimings(previous, "linux", [first, report])).toThrow(
    reason,
  );
  expect(previous).toEqual({ a: { linux: 5 } });
});
