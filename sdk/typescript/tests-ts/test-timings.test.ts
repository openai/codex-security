import { expect, test } from "bun:test";
import { cp, readFile, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { updateTestTimings } from "../scripts/update-test-timings.mts";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { runCommand } from "./support/shell.js";

test("refreshes platform medians through a linked checkout and keeps the snapshot on failure", async () => {
  await using fixture = await scopedTemporaryDirectory("sdk-timings-");
  const path = (file: string) => join(fixture.path, file);
  const sdk = join(import.meta.dir, "..");
  const script = "update-test-timings.mts";
  for (const name of [script, "is-main.mjs"])
    await cp(join(sdk, "scripts", name), join(path("scripts"), name));
  await symlink(join(sdk, "node_modules"), path("node_modules"), "junction");
  await symlink(path("scripts"), path("current"), "junction");
  const snapshot = join(path("scripts"), "test-timings.json");
  const previous = {
    "untouched.test.ts": { darwin: 3 },
    "skipped.test.ts": { linux: 8 },
    "names&paths.test.ts": { win32: 4, linux: 9 },
  };
  await writeFile(snapshot, JSON.stringify(previous));
  const reports = [
    String.raw`<testsuites><testsuite>
      <testcase file="C:\tests-ts\names&amp;paths.test.ts" time="2" />
      <testcase file="tests-ts/names&amp;paths.test.ts" time="4" />
      <testcase file="names&amp;paths.test.ts" time="12"><skipped/></testcase>
      <testcase file="even.test.ts" time="0.16"/>
      <testcase file="quick.test.ts" time="0"/>
    </testsuite></testsuites>`,
    '<testsuite><testcase file="names&amp;paths.test.ts" time="100"/><testcase file="even.test.ts" time="0.5"/></testsuite>',
    '<testcase file="names&amp;paths.test.ts" time="1"/>',
    '<testsuite><testcase file="skipped.test.ts"><skipped/></testcase><testcase file="absent.test.ts"><skipped/></testcase></testsuite>',
  ];
  const files = reports.map((_, index) => path(`${index}.xml`));
  for (const [index, text] of reports.entries())
    await writeFile(files[index]!, text);
  const entry = join(path("current"), script);
  const run = () =>
    runCommand("node", [
      "--experimental-strip-types",
      entry,
      "linux",
      ...files,
    ]);
  const { status, stderr } = await run();
  expect(status, stderr).toBe(0);
  const updated = await readFile(snapshot, "utf8");
  expect(Object.entries(JSON.parse(updated))).toEqual([
    ["even.test.ts", { linux: 0.3 }],
    ["names&paths.test.ts", { win32: 4, linux: 6 }],
    ["quick.test.ts", { linux: 0.1 }],
    ["skipped.test.ts", { linux: 8 }],
    ["untouched.test.ts", { darwin: 3 }],
  ]);
  await writeFile(
    files[1]!,
    '<testsuite errors="1"><testcase file="a"/></testsuite>',
  );
  expect((await run()).status).not.toBe(0);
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
  expect(() => updateTestTimings({}, "linux", [report])).toThrow(reason);
});
