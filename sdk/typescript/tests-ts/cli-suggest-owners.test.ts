import { readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, mock, test } from "bun:test";
import { dependencies, FakeSignals } from "./cli-fixtures.js";
import { git, initGitFixture } from "./git-fixture.js";
import {
  LEGACY_FINDINGS_PATH,
  legacyFindings,
  PLUGIN_ROOT,
} from "./plugin-root.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { expectCliExit } from "./support/cli-expect.js";

const temporaryDirectory = useTestDirectory(afterEach, "owner-cli-");

function run(expectedExit: number, args: string[], deps = dependencies()) {
  return expectCliExit(
    expectedExit,
    ["suggest-owners", ...args, "--json"],
    deps,
  );
}

test("resolves exported findings against the selected Git checkout and reports lookup failures per finding", async () => {
  const directory = await temporaryDirectory();
  const input = join(directory, "findings.json");
  const repository = join(directory, "source repo");
  const environment = {
    CODEX_HOME: join(directory, "config"),
    PATH: process.env["PATH"],
  };
  const report = await legacyFindings();
  const finding = report.findings[0]!;
  const other = {
    findingId: finding.findingId,
    occurrenceId: "occ_000000000000000000000002",
  };
  report.findings.push({
    ...finding,
    ...other,
    locations: [
      { ...finding.locations[0]!, path: "lost.py" },
      { ...finding.locations[0]!, path: "missing\u009d.py" },
    ],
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
    0,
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
  expect(result.stdout).toContain("missing\\u009d.py");
  expect(result.stdout).not.toContain("\u009d");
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
    2,
    [input],
    dependencies({ currentDirectory: repository, environment }),
  );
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
  for (const args of [["invalid.json"], [LEGACY_FINDINGS_PATH, "extra"]]) {
    await run(2, args, deps);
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
    const result = await run(code, [LEGACY_FINDINGS_PATH], deps);
    expect(reason).toBe(signal ?? undefined);
    expect(result.stderr).toContain(
      signal ? "Owner suggestions canceled." : "Owner lookup failed.",
    );
    expect(signals.listeners.get("SIGINT")?.size).toBe(0);
    expect(signals.listeners.get("SIGTERM")?.size).toBe(0);
  },
);
