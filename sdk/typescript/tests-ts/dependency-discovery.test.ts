import { afterEach, expect, test } from "bun:test";
import { buildDependencyPackets } from "../src/dependency-discovery.js";
import { readDependencyTarget } from "../src/exploitability/source-identity.js";
import { git } from "./git-fixture.js";
import {
  report,
  repositoryReport,
  reviewed,
  unresolved,
} from "./support/dependency-report-fixtures.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures();
afterEach(cleanup);

async function checkout() {
  const repo = await temporaryDirectory();
  git(repo, "init", "-q");
  git(repo, "commit", "--allow-empty", "-qm", "fixture");
  const target = (await readDependencyTarget(repo))!;
  return { repo, target };
}

test("only reviewed open callers and unresolved questions enter investigation packets", async () => {
  const { repo, target } = await checkout();
  const open = repositoryReport({
    ...report(
      [reviewed(1), reviewed(2, { verdict: "ruled_out" })],
      [unresolved(3), unresolved(4, { kind: "dismissed" })],
    ),
    target,
  });
  const excluded = repositoryReport({
    ...report([reviewed(5, { verdict: "ruled_out" })]),
    cve: "CVE-2099-44002",
    target,
  });
  const unreviewed = repositoryReport({
    ...report([]),
    cve: "CVE-2099-44003",
    target,
  });
  unreviewed.vulnerabilities[0]!.result!.review.status = "not_reviewed";
  const exploitability = {
    schemaVersion: 1,
    kind: "exploitability_batch",
    status: "blocked",
    target,
    checks: [
      open,
      excluded,
      unreviewed,
      { ...open, status: "blocked", vulnerabilities: [] },
    ].map((entry, index) => ({
      subject: "CVE-2099-4400" + (index + 1),
      report: entry,
      purls: [],
    })),
    pending: [{ subject: "CVE-2099-44005", purls: [] }],
    skippedComponents: ["unversioned"],
  };
  const { packets, coverage } = await buildDependencyPackets(
    { exploitability },
    repo,
  );
  expect(coverage).toMatchObject({
    ruledOut: 1,
    ruledOutCallers: 1,
    blocked: 1,
    unreviewed: 1,
    pending: 1,
    skippedComponents: ["unversioned"],
  });
  expect(packets).toHaveLength(1);
  expect(packets[0]).toMatchObject({
    verdict: "unknown",
    source: { advisoryId: "CVE-2099-44001" },
  });
  expect(packets[0]!.callers.map((use) => use.location)).toEqual(["Handler 1"]);
  expect(packets[0]!.unresolved.map((lead) => lead.location)).toEqual([
    "Parser 3",
  ]);
  expect(JSON.stringify(packets)).not.toMatch(
    /Handler 2|Parser 4|Handler 5|audit/,
  );
});

test("accepts a pinned single check and rejects a foreign or stale report before inference", async () => {
  const { repo, target } = await checkout();
  const exploitability = repositoryReport({ ...report([]), target });
  const open = await buildDependencyPackets({ exploitability }, repo);
  expect(open.packets[0]?.verdict).toBe("unknown");
  await expect(
    buildDependencyPackets(
      {
        exploitability: {
          ...exploitability,
          target: { ...target, repository: "foreign" },
        },
      },
      repo,
    ),
  ).rejects.toThrow(/revision/);
  await expect(
    buildDependencyPackets({ exploitability: { vulnerabilities: [] } }, repo),
  ).rejects.toThrow(/check/);
  git(repo, "commit", "--allow-empty", "-qm", "changed");
  await expect(
    buildDependencyPackets({ exploitability }, repo),
  ).rejects.toThrow(/revision/);
});
