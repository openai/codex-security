import { spawn } from "node:child_process";
import { mkdir, readdir } from "node:fs/promises";
import { bunTestTimeout } from "./bun-test-timeout.mts";
import { partitionTests } from "./test-shards.mts";
import timings from "./test-timings.json" with { type: "json" };

const selection = /^([1-9]\d*)\/([1-9]\d*)$/.exec(process.argv[2] ?? "");
const shard = Number(selection?.[1]);
const count = Number(selection?.[2]);
if (!Number.isSafeInteger(count) || shard > count) {
  throw new Error(
    "Usage: node --experimental-strip-types scripts/run-ci-tests.mts <shard>/<count> [bun test options]",
  );
}
const root = new URL("../", import.meta.url);
const entries = await readdir(new URL("tests-ts/", root), {
  withFileTypes: true,
});
const tests = [];
for (const entry of entries) {
  if (entry.isDirectory() || entry.name === "windows-machine-policy.test.ts")
    continue;
  if (entry.name.endsWith(".test.ts")) tests.push(entry.name);
}
const selected = partitionTests(tests, count, timings, process.platform)[
  shard - 1
]!;
if (selected.length === 0) {
  throw new Error(`Test shard ${shard}/${count} is empty.`);
}
console.log(`Test shard ${shard}/${count}: ${selected.join(" ")}`);
await mkdir(new URL("reports/", root), { recursive: true }).catch(() => {
  // Bun warns about report write failures without changing the test result.
});
const testArguments = [
  "test",
  "--timeout",
  process.platform === "win32" ? "120000" : "30000",
  "--reporter=junit",
  `--reporter-outfile=reports/junit-${shard}.xml`,
  ...process.argv.slice(3),
  ...selected.map((file) => `./tests-ts/${file}`),
];
const child = spawn("bun", testArguments, {
  cwd: root,
  env: {
    ...process.env,
    CODEX_SECURITY_TEST_TIMEOUT_MS: bunTestTimeout(testArguments),
  },
  stdio: "inherit",
  windowsHide: true,
});
child.once("error", console.error);
child.once("close", (code) => {
  process.exitCode = code ?? 1;
});
