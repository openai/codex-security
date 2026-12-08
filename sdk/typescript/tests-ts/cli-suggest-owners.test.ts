import { readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, mock, test } from "bun:test";
import { main } from "../src/cli.js";
import { dependencies, FakeSignals } from "./cli-fixtures.js";
import { git, initGitFixture } from "./git-fixture.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { createCliTest } from "./support/cli-run.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures("owner-cli-");
afterEach(cleanup);
const exported = join(
  PLUGIN_ROOT,
  "examples",
  "legacy-completed-scan",
  "findings.json",
);

async function run(args: string[], deps = dependencies()) {
  const { stdout, stderr, runCli } = createCliTest(main);
  const code = await runCli(["suggest-owners", ...args, "--json"], deps);
  return { code, stdout: stdout.text(), stderr: stderr.text() };
}

test("resolves exported findings against the selected Git checkout and reports lookup failures per finding", async () => {
  const directory = await temporaryDirectory();
  const input = join(directory, "findings.json");
  const repository = join(directory, "source repo");
  const environment = {
    CODEX_HOME: join(directory, "config"),
    PATH: process.env["PATH"],
  };
  const report = JSON.parse(await readFile(exported, "utf8"));
  const [finding] = report.findings;
  const other = {
    findingId: finding.findingId,
    occurrenceId: "occ_000000000000000000000002",
  };
  report.findings.push({
    ...finding,
    ...other,
    locations: [{ ...finding.locations[0], path: "lost.py" }],
  });
  const bytes = JSON.stringify(report);
  await writeFile(input, bytes);
  initGitFixture(repository, {
    "src/extract.py": "# extractor",
    "lost.py": "",
    CODEOWNERS: "/src/ @example/maintainers @reviewer",
  });
  const revision = git(repository, "rev-parse", "HEAD");
  const identified = {
    findingId: finding.findingId,
    occurrenceId: finding.occurrenceId,
    status: "identified",
    suggestions: [
      { owner: { handle: "example/maintainers" } },
      { owner: { handle: "reviewer" } },
    ],
    owner: { kind: "group", provider: "github", handle: "example/maintainers" },
    evidence: [
      {
        kind: "codeowners",
        path: "CODEOWNERS",
        commit: revision,
        matchedPath: "src/extract.py",
      },
    ],
  };
  const result = await run(
    [
      "findings.json",
      "--source-root",
      "source repo",
      "--model",
      "selected-model",
      "--effort",
      "high",
    ],
    dependencies({ currentDirectory: directory, environment }),
  );
  expect(result.code, result.stderr).toBe(0);
  expect(JSON.parse(result.stdout)).toMatchObject({
    revision,
    model: "selected-model",
    reasoningEffort: "high",
    results: [identified, { ...other, status: "abstained", owner: null }],
  });

  const blob = git(repository, "rev-parse", "HEAD:lost.py");
  await rm(
    join(repository, ".git", "objects", blob.slice(0, 2), blob.slice(2)),
  );
  const partial = await run(
    [input],
    dependencies({ currentDirectory: repository, environment }),
  );
  expect(partial.code, partial.stderr).toBe(2);
  expect(JSON.parse(partial.stdout)).toMatchObject({
    revision,
    results: [identified, { ...other, status: "error", owner: null }],
  });
  expect(await readFile(input, "utf8")).toBe(bytes);
});

test("rejects malformed finding input and extra paths before model execution", async () => {
  const directory = await temporaryDirectory();
  await writeFile(
    join(directory, "invalid.json"),
    '{"findings":[{"title":"Incomplete"}]}',
  );
  const deps = dependencies({ currentDirectory: directory });
  const lookup = mock(async () => {
    throw new Error("lookup");
  });
  deps.suggestOwners = lookup;
  for (const args of [["invalid.json"], [exported, "extra"]]) {
    expect((await run(args, deps)).code).toBe(2);
  }
  expect(lookup).not.toHaveBeenCalled();
});

test.each([
  ["SIGINT", 130],
  ["SIGTERM", 143],
  [null, 2],
] as const)(
  "cleans up after a failed owner lookup (%s)",
  async (signal, code) => {
    const signals = new FakeSignals();
    const deps = dependencies({ signals, currentDirectory: PLUGIN_ROOT });
    let reason: unknown;
    deps.suggestOwners = async (_repo, _findings, options, surface) => {
      expect(surface).toBe("cli");
      expect(options?.environment).toBe(deps.environment);
      if (signal) signals.emit(signal);
      reason = options?.signal?.reason;
      throw new Error("Owner lookup failed.");
    };
    const result = await run([exported], deps);
    expect(result.code).toBe(code);
    expect(reason).toBe(signal ?? undefined);
    expect(result.stderr).toContain(
      signal ? "Owner suggestions canceled." : "Owner lookup failed.",
    );
    expect(signals.listeners.get("SIGINT")?.size).toBe(0);
    expect(signals.listeners.get("SIGTERM")?.size).toBe(0);
  },
);
