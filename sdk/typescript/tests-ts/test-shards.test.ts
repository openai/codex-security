import { copyFile, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { delimiter, dirname, join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { bunTestTimeout } from "../scripts/bun-test-timeout.mts";
import { partitionTests, type TestTimings } from "../scripts/test-shards.mts";
import { runCommand } from "./support/shell.js";
import { createTemporaryDirectories } from "./support/temporary-directories.js";

const node = Bun.which("node")!;
const directories = createTemporaryDirectories(true);
afterEach(directories.cleanup);
const defaultTimeoutMs = process.platform === "win32" ? "120000" : "30000";

async function runner(timings: TestTimings = {}) {
  const root = join(await directories.create("sdk-shard-"), "sdk/typescript");
  await mkdir(join(root, "scripts"), { recursive: true });
  await mkdir(join(root, "tests-ts"));
  for (const name of [
    "run-ci-tests.mts",
    "test-shards.mts",
    "bun-test-timeout.mts",
  ]) {
    await copyFile(
      new URL(`../scripts/${name}`, import.meta.url),
      join(root, "scripts", name),
    );
  }
  await writeFile(
    join(root, "scripts", "test-timings.json"),
    JSON.stringify(timings),
  );
  const file = (name: string) => join(root, "tests-ts", name);
  const run = (
    selection: string,
    options: string[] = [],
    environment: NodeJS.ProcessEnv = {},
  ) =>
    runCommand(
      node,
      [
        "--experimental-strip-types",
        join(root, "scripts", "run-ci-tests.mts"),
        selection,
        ...options,
      ],
      {
        timeout: 30_000,
        env: {
          ...process.env,
          PATH: `${dirname(process.execPath)}${delimiter}${process.env["PATH"] ?? ""}`,
          ...environment,
        },
      },
    );
  return { root, file, run };
}

test("balances by platform, estimating unknown files from the remaining history", () => {
  const files = ["d", "b", "a", "c", "new"];
  const timings = {
    a: { linux: 10, win32: 1, darwin: 0.4 },
    b: { linux: 8, win32: 1, darwin: 0.1 },
    c: { linux: 1, win32: 10, darwin: 0.4 },
    d: { linux: 1, win32: 8, darwin: 0.3 },
    deleted: { linux: 1000, win32: 1000 },
  };
  // The new file takes 5 seconds in the estimate, so it can share the
  // 8-second file's shard, leaving both small files with the 10-second file.
  expect(partitionTests(files, 2, timings, "linux")).toEqual([
    ["a", "c", "d"],
    ["b", "new"],
  ]);
  expect(partitionTests(files, 2, timings, "win32")).toEqual([
    ["a", "b", "c"],
    ["d", "new"],
  ]);
  // Summing in discovery order can make the mean slightly greater than d's
  // duration. Every job must break the tie with the new file the same way.
  expect(partitionTests(files, 2, timings, "darwin")).toEqual([
    ["a", "b", "d"],
    ["c", "new"],
  ]);
  expect(partitionTests(files, 2, { a: { linux: 10 } }, "darwin")).toEqual([
    ["a", "c", "new"],
    ["b", "d"],
  ]);
  expect(files).toEqual(["d", "b", "a", "c", "new"]);
});

test.each([{ seconds: [0, 0, 0, 0, 0] }, { seconds: [1, 0.9, 0.2, 0.2, 0.2] }])(
  "balances file counts when measured and estimated durations tie ($seconds)",
  ({ seconds }) => {
    const timings = Object.fromEntries(
      seconds.map((linux, index) => [String(index), { linux }]),
    );
    const files = [...Object.keys(timings), "new"];
    const shards = partitionTests(files, 2, timings, "linux");
    expect(shards.map((shard) => shard.length)).toEqual([3, 3]);
  },
);

test.each([0.001, 1e307])(
  "uses the supplied duration outside the snapshot range (%s)",
  (unit) => {
    const timings = {
      a: { linux: 3 * unit },
      b: { linux: 4 * unit },
      c: { linux: 5 * unit },
    };
    expect(partitionTests(["a", "b", "c"], 2, timings, "linux")).toEqual([
      ["c"],
      ["a", "b"],
    ]);
  },
);

test("executes discovered files once across shards and records the selected timeout in JUnit", async () => {
  const { root, file, run } = await runner({
    "slow.test.ts": { [process.platform]: 100 },
    "fast.test.ts": { [process.platform]: 1 },
    "deleted.test.ts": { [process.platform]: 1000 },
  });
  for (const name of ["slow.test.ts", "fast.test.ts", "new.test.ts"]) {
    await writeFile(
      file(name),
      `
import {test} from "bun:test";
test("${name} timeout=" + process.env.CODEX_SECURITY_TEST_TIMEOUT_MS, () => {});
`,
    );
  }
  await writeFile(
    file("windows-machine-policy.test.ts"),
    'throw new Error("Machine policy test must run separately");',
  );
  for (const [shard, options, expected] of [
    [1, [], [`slow.test.ts timeout=${defaultTimeoutMs}`]],
    [
      2,
      ["--config", "--timeout=7000"],
      ["fast.test.ts timeout=7000", "new.test.ts timeout=7000"],
    ],
  ] as const) {
    const result = await run(`${shard}/2`, [...options], {
      CODEX_SECURITY_TEST_TIMEOUT_MS: "1",
    });
    expect(result.status, result.stderr).toBe(0);
    const report = await readFile(
      join(root, `reports/junit-${shard}.xml`),
      "utf8",
    );
    expect(
      Array.from(
        report.matchAll(/<testcase [^>]*?\bname="([^"]+)"/gu),
        ([, name]) => name,
      ).sort(),
    ).toEqual([...expected]);
    expect(report).not.toContain("<skipped");
  }
});

test("keeps worker tests assigned when Linux runs their MCP suite separately", async () => {
  const { root, file, run } = await runner();
  const worker = "deep-scan-worker-shutdown.test.ts";
  await copyFile(new URL(worker, import.meta.url), file(worker));
  const mcpApp = join(root, "../../plugins/codex-security/mcp-app");
  const executor = join(mcpApp, "tests/test_deep_scan_executor.ts");
  const executed = join(root, "worker-ran");
  await mkdir(dirname(executor), { recursive: true });
  await writeFile(join(mcpApp, "package.json"), '{"type":"module"}');
  await writeFile(
    executor,
    `import { writeFileSync } from "node:fs";
import { test } from "node:test";
test("Deep worker lifecycle", () => writeFileSync(${JSON.stringify(executed)}, "ran"));`,
  );
  for (const separate of [false, true]) {
    await rm(executed, { force: true });
    const result = await run("1/2", ["-t", "Deep worker lifecycle"], {
      CODEX_SECURITY_TEST_MCP_WORKERS_SEPARATE: String(separate),
    });
    expect(result.status, result.stderr).toBe(0);
    expect(await Bun.file(executed).exists()).toBe(
      !separate || process.platform !== "linux",
    );
  }
  const empty = await run("2/2");
  expect(empty.status).toBe(1);
  expect(empty.stderr).toContain("Test shard 2/2 is empty.");
});

test("preserves a failing process exit after all assertions pass in the fourteenth shard", async () => {
  const { file, run } = await runner();
  for (let index = 0; index < 13; index++)
    await writeFile(file(`earlier-${index}.test.ts`), "");
  await writeFile(
    file("probe.test.ts"),
    `
import {afterAll,test} from "bun:test";
test("completed assertion",()=>console.log("completed before exit"));
afterAll(()=>process.exit(7));
`,
  );
  const result = await run("14/14");
  expect(result.stdout).toContain("completed before exit");
  expect(result.status, result.stderr).toBe(7);
});

test.each([
  ["5000", ["--timeout", "9000", "--timeout=5000"]],
  ["5000", ["--timeout=9000", "--timeout", "5000"]],
  [defaultTimeoutMs, ["--", "--timeout", "5000"]],
  [defaultTimeoutMs, ["--grep", "--timeout=5000"]],
  [defaultTimeoutMs, ["--test-name-pattern", "--timeout=5000"]],
  ["7000", ["--timeout", "7000", "-t", "--timeout=5000"]],
  [defaultTimeoutMs, ["--coverage-dir", "--timeout=5000"]],
  [defaultTimeoutMs, ["--timings", "--timeout=5000"]],
  [defaultTimeoutMs, ["--title", "--timeout=5000"]],
  ["7000", ["--config", "--timeout=7000"]],
  ["7000", ["-c", "--timeout=7000"]],
  ["7000", ["--bail", "--timeout=7000"]],
] as const)("uses timeout %s when Bun receives %p", (expected, options) => {
  expect(
    bunTestTimeout([
      "test",
      "--timeout",
      defaultTimeoutMs,
      ...options,
      "./tests-ts/probe.test.ts",
    ]),
  ).toBe(expected);
});

test("a blocked report path cannot change the test result", async () => {
  const { root, file, run } = await runner();
  const reports = join(root, "reports");
  await writeFile(reports, "blocker");
  await writeFile(
    file("probe.test.ts"),
    `
import {test, expect} from "bun:test";
test("timeout --timeout=5000", () => {
  expect(process.env.CODEX_SECURITY_TEST_TIMEOUT_MS).toBe("${defaultTimeoutMs}");
});
test("failing case",()=>{ throw new Error("deliberate test failure"); });
`,
  );
  const pass = await run("1/1", ["-t", "--timeout=5000"]);
  expect(pass.status, pass.stderr).toBe(0);
  expect(pass.stderr).toContain("(pass) timeout --timeout=5000");
  expect(pass.stderr).toContain("JUnitReportFailed");
  const fail = await run("1/1");
  expect(fail.status).toBe(1);
  expect(fail.stderr).toContain("deliberate test failure");
  expect(await readFile(reports, "utf8")).toBe("blocker");
  await rm(reports);
  const reported = await run("1/1");
  expect(reported.status).toBe(1);
  expect(await readFile(join(reports, "junit-1.xml"), "utf8")).toContain(
    "<failure ",
  );
});

test("preserves the configured timeout in isolated test subprocesses", async () => {
  const directory = await directories.create("codex-security-test-timeout-");
  const fixture = join(directory, "isolated.test.ts");
  const helper = new URL("./support/test-subprocess.ts", import.meta.url).href;
  await writeFile(
    fixture,
    `import { test } from "bun:test";
import { runTestInSubprocess } from ${JSON.stringify(helper)};
test("isolated timeout", async () => {
  if (runTestInSubprocess(import.meta.path, "isolated timeout")) return;
  await Bun.sleep(1_000);
});
`,
  );

  const { status, stderr } = await runCommand(
    process.execPath,
    ["test", "--timeout", "30000", fixture],
    {
      env: { ...process.env, CODEX_SECURITY_TEST_TIMEOUT_MS: "100" },
      timeout: 30000,
    },
  );
  expect(status, stderr).toBe(1);
  expect(stderr).toContain("this test timed out after 100ms");
});

function runMcpShard(root: string, shard: number, count: number) {
  return runCommand(
    node,
    [
      "--experimental-strip-types",
      join(import.meta.dir, "../scripts/run-mcp-test-shard.mts"),
      String(shard),
      String(count),
    ],
    { cwd: root, timeout: 30_000 },
  );
}

test("MCP shards run each literal test filename once and propagate failures", async () => {
  const root = await directories.create("mcp-shard-");
  await mkdir(join(root, "tests"));
  const files = ["test_route_[ab].ts", "test_route_a.ts", "test_route_b.ts"];
  for (const file of files) {
    await writeFile(
      join(root, "tests", file),
      `
import {appendFileSync} from "node:fs";
import {test} from "node:test";
test("${file}", () => {
  appendFileSync("executed.txt", "${file}\\n");
  if (import.meta.filename.includes("[ab]")) throw new Error("intentional test failure");
});
`,
    );
  }
  const first = await runMcpShard(root, 1, 2);
  const second = await runMcpShard(root, 2, 2);
  expect([first.status, second.status].sort()).toEqual([0, 1]);
  const log = await readFile(join(root, "executed.txt"), "utf8");
  expect(log.trim().split("\n").sort()).toEqual(files);
});

test.skipIf(process.platform !== "linux")(
  "terminating an MCP shard stops its active file worker",
  async () => {
    const root = await directories.create("mcp-shard-cancel-");
    const pid = Bun.file(join(root, "worker.pid"));
    const stopped = Bun.file(join(root, "stopped"));
    try {
      await mkdir(join(root, "tests"));
      await writeFile(
        join(root, "tests/test_cancel.ts"),
        `
        import { writeFileSync } from "node:fs";
        import { test } from "node:test";
        import { setTimeout } from "node:timers/promises";
        test("cancel the runner once this worker is ready", async () => {
          process.once("SIGTERM", () => {
            writeFileSync("stopped", "SIGTERM");
            process.exit(0);
          });
          writeFileSync("worker.pid", String(process.pid));
          process.kill(process.ppid, "SIGTERM");
          await setTimeout(20_000);
        });
      `,
      );
      const { status } = await runMcpShard(root, 1, 1);
      expect(await stopped.text()).toBe("SIGTERM");
      expect(status).not.toBe(0);
    } finally {
      if (!(await stopped.exists()) && (await pid.exists())) {
        try {
          process.kill(Number(await pid.text()), "SIGKILL");
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error;
        }
      }
    }
  },
);

test("streams diagnostics before a blocked shard finishes and preserves large output", async () => {
  const { root } = await runner();
  const release = join(root, "release");
  const marker = "synthetic shard is waiting";
  const large = "synthetic-large-diagnostic-".repeat(12_000);
  await writeFile(
    join(root, "tests-ts", "probe.test.ts"),
    `
import { existsSync } from "node:fs";
import { test } from "bun:test";
test("synthetic blocked shard", async () => {
  console.error(${JSON.stringify(marker)});
  while (!existsSync(${JSON.stringify(release)})) await Bun.sleep(10);
  console.error(${JSON.stringify(large)});
});
`,
  );
  const child = Bun.spawn({
    cmd: [
      node!,
      "--experimental-strip-types",
      join(root, "scripts", "run-ci-tests.mts"),
      "1/1",
    ],
    env: {
      ...process.env,
      PATH: `${dirname(process.execPath)}${delimiter}${process.env["PATH"] ?? ""}`,
    },
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
    timeout: 30_000,
    windowsHide: true,
  });
  const output = new Response(child.stdout).text();
  const observed = Promise.withResolvers<void>();
  let stderr = "";
  const reading = (async () => {
    const reader = child.stderr.getReader();
    const decoder = new TextDecoder();
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      stderr += decoder.decode(chunk.value, { stream: true });
      if (stderr.includes(marker)) observed.resolve();
    }
  })();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      observed.promise,
      new Promise((_, reject) => {
        timer = setTimeout(
          () =>
            reject(
              new Error("Shard diagnostics were not relayed while running"),
            ),
          10_000,
        );
      }),
    ]);
    expect(child.exitCode).toBeNull();
    await writeFile(release, "continue");
    expect(await child.exited).toBe(0);
    await reading;
    expect(stderr).toContain(large);
    expect(
      await readFile(join(root, "reports", "junit-1.xml"), "utf8"),
    ).toContain("synthetic blocked shard");
  } finally {
    clearTimeout(timer);
    await writeFile(release, "cleanup");
    await child.exited;
    await Promise.all([reading, output]);
    await rm(root, { recursive: true, force: true });
  }
});

test.each([false, true])(
  "keeps the shard result after stderr disconnects, failure=%p",
  async (fail) => {
    const { root } = await runner();
    await writeFile(
      join(root, "tests-ts", "probe.test.ts"),
      `import { test, expect } from "bun:test";
test("synthetic disconnected diagnostic consumer", () => {
  console.error("synthetic diagnostic".repeat(10000));
  expect(true).toBe(${!fail});
});`,
    );
    const child = Bun.spawn({
      cmd: [
        node!,
        "--experimental-strip-types",
        join(root, "scripts", "run-ci-tests.mts"),
        "1/1",
      ],
      env: {
        ...process.env,
        PATH: `${dirname(process.execPath)}${delimiter}${process.env["PATH"] ?? ""}`,
      },
      stdin: "ignore",
      stdout: "ignore",
      stderr: "pipe",
      timeout: 30000,
      windowsHide: true,
    });
    try {
      await child.stderr.cancel();
      expect(await child.exited).toBe(fail ? 1 : 0);
      expect(
        await readFile(join(root, "reports", "junit-1.xml"), "utf8"),
      ).toContain("synthetic disconnected diagnostic consumer");
    } finally {
      await child.exited;
      await rm(root, { recursive: true, force: true });
    }
  },
);
