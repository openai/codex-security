import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { test } from "node:test";
import report from "./require_native_report.mts";

test("an incomplete native event stream fails the gate", async () => {
  await assert.rejects(
    Readable.from(report(Readable.from([]))).toArray(),
    /Incomplete native platform test report/,
  );
});

test("native platform tests must run and pass without skips", (t) => {
  const cwd = mkdtempSync(join(tmpdir(), "native-report-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const reporter = new URL(
    import.meta.url.replace(
      "test_require_native_report.",
      "require_native_report.",
    ),
  );
  const env = { ...process.env };
  delete env["NODE_TEST_CONTEXT"];
  for (const [body, expected] of [
    ["", /No native platform tests ran/],
    ["test('ok',()=>{});test.skip('other',()=>{});", /must run without skips/],
    ["test.todo('later');", /must run without skips/],
    [
      "test('fails',()=>{throw Error('expected failure')});",
      /expected failure/,
    ],
    ["test('ok',()=>{});", null],
  ] as const) {
    writeFileSync(
      join(cwd, "native.mjs"),
      "import {test} from 'node:test';" + body,
    );
    writeFileSync(
      join(cwd, "native.xml"),
      "<testsuite><testcase/></testsuite>",
    );
    const result = spawnSync(
      process.execPath,
      [
        "--experimental-strip-types",
        "--test",
        "--test-reporter=" + reporter.href,
        "--test-reporter-destination=stdout",
        "--test-reporter=junit",
        "--test-reporter-destination=native.xml",
        "native.mjs",
      ],
      { cwd, env, encoding: "utf8" },
    );
    const output = result.stdout + result.stderr;
    if (expected) {
      assert.notEqual(result.status, 0, output);
      assert.match(output, expected);
    } else assert.equal(result.status, 0, output);
  }
});
