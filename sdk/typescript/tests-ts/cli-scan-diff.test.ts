import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { main } from "../src/cli.js";
import type { JsonObject } from "../src/config.js";
import { diffScanFindings } from "../src/scan-diff.js";
import { dependencies } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";
import { rejecting, throwing } from "./support/errors.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const fixtures = createApiTestFixtures("scan-diff-");
afterEach(fixtures.cleanup);

const before = {
  scanId: "before",
  findings: [
    { findingId: "stable", title: "Original title", occurrenceId: "one" },
    { findingId: "earlier", title: "Earlier finding", occurrenceId: "gone" },
  ],
};
const after = {
  scanId: "after",
  findings: [
    { findingId: "stable", title: "Rewritten title", occurrenceId: "two" },
    { findingId: "later", title: "Later finding", occurrenceId: "new" },
  ],
};

async function detached(scan: typeof before) {
  const directory = await fixtures.temporaryDirectory();
  const path = join(directory, "findings.json");
  await writeFile(path, JSON.stringify(scan));
  return { directory, path };
}

async function runDiff(
  args: string[],
  onWorkbench: (args: readonly string[]) => JsonObject = throwing(
    "unexpected workbench call",
  ),
) {
  const cli = createCliTest(main, { stdout: true });
  const deps = dependencies({
    currentDirectory: import.meta.dir,
    onWorkbench,
    onMatch: rejecting("unexpected model call"),
  });
  deps.createSecurity = throwing("unexpected Codex initialization");
  const status = await cli.runCli(["scans", "diff", ...args], deps);
  return { status, text: cli.stdout.text(), error: cli.stderr.text() };
}

test("rejects a directory without a sealed manifest", async () => {
  const a = await detached(before);
  const b = await detached(after);
  const result = await runDiff([a.path, b.directory, "--json"]);
  expect(result.status).toBe(2);
  expect(result.error).toContain("scan-manifest.json");
});

test("compares detached files without consulting the workbench", async () => {
  const a = await detached(before);
  const b = await detached(after);
  const result = await runDiff([a.path, b.path, "--json"]);
  expect(result.status, result.error).toBe(0);
  expect(JSON.parse(result.text)).toEqual({
    ...diffScanFindings(before, after),
    completionVerified: false,
  });
});

test("shows each status and warns about unverified completion in the terminal", async () => {
  const a = await detached(before);
  const b = await detached(after);
  const result = await runDiff([a.path, b.path]);
  expect(result.status, result.error).toBe(0);
  for (const message of [
    "SCAN DIFF",
    "findingId",
    "completion is unverified",
    "1 after only",
    "1 before only",
    "1 both",
    "stable",
    "Earlier finding",
    "Later finding",
    "Rewritten title",
  ])
    expect(result.text).toContain(message);
  expect(result.text).not.toContain("undefined");
});

function catalog(scanId: string, fields: JsonObject = {}) {
  return {
    scan: {
      ...(scanId === before.scanId ? before : after),
      progress: { status: "complete" },
      sealManifestDigest: "sha256:" + "a".repeat(64),
      ...fields,
    },
  };
}

test.each([false, true])(
  "compares catalog records through a reused scan directory (paged=%s)",
  async (paged) => {
    const { directory } = await detached(before);
    const calls: string[] = [];
    const result = await runDiff(
      ["before", "after", "--json"],
      ([command, , id]) => {
        calls.push(command!);
        if (command === "list-findings")
          return { findingsPage: { findings: after.findings } };
        return catalog(id!, {
          scanDir: directory,
          ...(paged &&
            id === "after" && { findingsTruncated: true, findings: [] }),
        });
      },
    );
    expect(result.status, result.error).toBe(0);
    expect(calls).toEqual([
      "get-scan",
      "get-scan",
      ...(paged ? ["list-findings"] : []),
    ]);
    expect(JSON.parse(result.text)).toEqual({
      ...diffScanFindings(before, after),
      completionVerified: true,
    });
  },
);

test("rejects catalog scans from different targets", async () => {
  const result = await runDiff(["before", "after", "--json"], (args) =>
    catalog(args[2]!, { contract: { target: { targetId: args[2]! } } }),
  );
  expect(result.status).toBe(2);
  expect(result.error).toContain("same target");
});

test("rejects an incomplete catalog scan", async () => {
  const result = await runDiff(["before", "after"], (args) =>
    catalog(args[2]!, { progress: { status: "running" } }),
  );
  expect(result.status).toBe(2);
  expect(result.error).toContain("Scan before is not complete.");
});

test("keeps legacy catalog records without a seal readable but unverified", async () => {
  const result = await runDiff(["before", "after", "--json"], (args) =>
    catalog(args[2]!, { sealManifestDigest: null }),
  );
  expect(result.status, result.error).toBe(0);
  expect(JSON.parse(result.text).completionVerified).toBe(false);
});
