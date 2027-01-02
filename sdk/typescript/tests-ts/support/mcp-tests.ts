import { expect } from "bun:test";
import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const tests = new URL(
  "../../../../plugins/codex-security/mcp-app/tests/",
  import.meta.url,
);

export async function runMcpTests(
  file: string,
  timeout: number,
  group?: string,
) {
  const { stderr } = await promisify(execFile)(
    "node",
    [
      "--experimental-strip-types",
      "--test-reporter=tap",
      "--test-reporter-destination=stderr",
      ...(group ? ["--test-name-pattern", "^" + group] : []),
      fileURLToPath(new URL(file, tests)),
    ],
    { timeout },
  );
  if (group) {
    expect(stderr, file).toMatch(
      new RegExp("^ok [0-9]+ - " + group + "\\r?$", "m"),
    );
  } else {
    expect(stderr, file).toMatch(/^# pass [1-9]\d*\r?$/m);
    expect(stderr, file).toMatch(/^# skipped 0\r?$/m);
  }
}
