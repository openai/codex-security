import { expect, test } from "bun:test";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { prepareNormalizedLocalImport } from "../src/external-findings-local.js";
import {
  normalizeSonarFindings,
  readSonarFindings,
} from "../src/sonar-findings.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { localReportFixture } from "./external-findings-local-helpers.js";

const project = "team:application";
const repository = "https://vcs.example.test/team/application";
const primary = { key: project + ":primary", path: "src/app.ts" };
const secondary = { key: project + ":secondary", path: "src/source.ts" };
const rule = { key: "example:S1", name: "Untrusted input reaches a sink" };

function issue(key = "issue-1") {
  return {
    key,
    project,
    component: primary.key,
    rule: rule.key,
    message: "Check the source of this input.",
    issueStatus: "OPEN",
    type: "VULNERABILITY",
    impacts: [
      { softwareQuality: "RELIABILITY", severity: "BLOCKER" },
      { softwareQuality: "SECURITY", severity: "HIGH" },
    ],
    textRange: { startLine: 7, endLine: 9, startOffset: 4, endOffset: 20 },
    flows: [
      {
        locations: [
          {
            component: secondary.key,
            msg: "Input originates here.",
            textRange: { startLine: 2, endLine: 2 },
          },
        ],
      },
    ],
    updateDate: "2026-10-30T12:05:00.990+0200",
  };
}

function page(
  issues: Record<string, unknown>[],
  pageIndex = 1,
  pageSize = 10,
  total = issues.length,
) {
  return {
    paging: { pageIndex, pageSize, total },
    issues,
    components: [primary, secondary, { key: "unrelated", path: "other.ts" }],
    rules: [rule],
  };
}

function capture(pages: unknown[]) {
  return {
    format: "sonar-issues/v1",
    server: "https://sonar.example.test/service/",
    organization: "test-org",
    project,
    branch: "release/v1",
    repositoryUrl: repository,
    projectBase: "",
    pages,
  };
}

test("reads a saved Sonar capture and keeps per-issue primary and cross-file evidence", async () => {
  await using tmp = await scopedTemporaryDirectory("sonar-evidence-");
  const finding = issue("key+1");
  const input = {
    ...capture([page([finding])]),
    projectBase: "packages/backend",
  };
  const path = join(tmp.path, "capture.json");
  await writeFile(path, JSON.stringify(input));
  const result = await readSonarFindings(path, "", "local");
  expect(result.excluded).toEqual([]);
  expect(result.findings).toHaveLength(1);
  const imported = result.findings[0]!;
  expect(imported.source_finding_id).toBe(finding.key);
  expect(imported.evidence).toMatchObject({
    title: rule.name,
    description: finding.message,
    severity: "high",
    locations: [{ path: "packages/backend/src/app.ts", line: 7 }],
    branch: "release/v1",
    source_updated_at: 1793354700,
    details: {
      kind: "sast",
      source_status: "OPEN",
      repository: { url: repository },
      rule: { id: rule.key },
      code: { end_line: 9 },
    },
    source_data: {
      projectBase: "packages/backend",
      issue: finding,
      components: [primary, secondary],
      rule,
      project,
      organization: "test-org",
    },
  });
  const link = new URL(imported.evidence.url!);
  expect(link.origin + link.pathname).toBe(
    "https://sonar.example.test/service/project/issues",
  );
  expect(Object.fromEntries(link.searchParams)).toEqual({
    id: project,
    branch: "release/v1",
    open: finding.key,
    issues: finding.key,
  });
});

test("excludes impossible Sonar update dates before applying the timezone offset", () => {
  const { updateDate: creationDate, ...created } = issue("created");
  const input = page([
    { ...issue("overflow"), updateDate: "2026-02-30T12:05:00.990+0200" },
    { ...issue("leap"), updateDate: "2024-02-29T23:30:00-0100" },
    { ...issue("non-leap"), updateDate: "2026-02-29T00:30:00+01:00" },
    { ...issue("east"), updateDate: "2024-02-29T00:30:00+01:00" },
    { ...issue("malformed"), updateDate: "2026/02/30" },
    { ...created, creationDate },
  ]);
  const { excluded, findings } = normalizeSonarFindings(input, repository);
  expect(excluded).toMatchObject([
    { position: 1, source_finding_id: "overflow" },
    { position: 3, source_finding_id: "non-leap" },
    { position: 5, source_finding_id: "malformed" },
  ]);
  expect(findings.map(({ evidence }) => evidence.source_updated_at)).toEqual([
    Date.parse("2024-03-01T00:30:00Z") / 1000,
    Date.parse("2024-02-28T23:30:00Z") / 1000,
    null,
  ]);
  expect(findings[2]?.evidence.source_data).toMatchObject({
    issue: { creationDate },
  });
});

test("reads complete native pages, keeping stable IDs and distinguishing security from quality", () => {
  const current = {
    ...issue(),
    issueStatus: "FIXED",
    impacts: [{ softwareQuality: "SECURITY", severity: "UNRATED" }],
  };
  const classic = {
    ...issue("classic"),
    type: "VULNERABILITY",
    severity: "CRITICAL",
    impacts: undefined,
    issueStatus: undefined,
    status: "CONFIRMED",
  };
  const unrelated = {
    ...issue("other"),
    type: "CODE_SMELL",
    impacts: [{ softwareQuality: "MAINTAINABILITY", severity: "HIGH" }],
  };
  const input = [page([unrelated], 2, 2, 3), page([current, classic], 1, 2, 3)];
  const parsed = normalizeSonarFindings(input, repository);
  expect(parsed.read).toBe(3);
  expect(parsed.excluded).toMatchObject([
    { position: 3, source_finding_id: "other" },
  ]);
  expect(parsed.findings.map((item) => item.source_finding_id)).toEqual([
    "issue-1",
    "classic",
  ]);
  expect(parsed.findings[1]!.evidence).toMatchObject({
    severity: "high",
    url: null,
    details: { source_status: "CONFIRMED" },
  });
  expect(parsed.findings[0]?.evidence).toMatchObject({
    severity: "unknown",
    source_data: { issue: current },
    details: { source_status: "FIXED" },
  });
  expect(() => normalizeSonarFindings(input, "")).toThrow(
    "source-repository-url",
  );
});

test("rejects missing, overlapping, or changed pages before importing any records", () => {
  const one = page([issue("one")], 1, 1, 2);
  const two = page([issue("two")], 2, 1, 2);
  for (const pages of [
    [one],
    [one, one],
    [one, page([], 2, 1, 2)],
    [one, { ...two, paging: { ...two.paging, total: 3 } }],
    [one, { ...two, paging: { ...two.paging, pageSize: 2 } }],
  ])
    expect(() => normalizeSonarFindings(capture(pages), repository)).toThrow(
      "every Sonar",
    );
  expect(() =>
    normalizeSonarFindings(
      capture([one, { ...two, issues: one.issues }]),
      repository,
    ),
  ).toThrow("overlap");
  expect(() =>
    normalizeSonarFindings(
      {
        ...capture([page([issue()]), page([issue("unread")])]),
        queryPageCounts: [1],
      },
      repository,
    ),
  ).toThrow("query page counts");
  const empty = normalizeSonarFindings(capture([page([])]), "");
  expect(empty).toMatchObject({
    read: 0,
    findings: [],
    report: { project, repositoryUrl: repository },
  });
});

test("validates the repository binding and native project or ref before attributing evidence", () => {
  const mixed = page([
    issue("main"),
    { ...issue("feature"), branch: "feature" },
  ]);
  expect(() => normalizeSonarFindings(mixed, repository)).toThrow(
    "without a ref",
  );
  expect(() =>
    normalizeSonarFindings(capture([page([issue()])]), repository + "-other"),
  ).toThrow("does not match");
  for (const field of [
    { project: "other" },
    { organization: "other" },
    { branch: "other" },
    { pullRequest: "2" },
  ]) {
    expect(() =>
      normalizeSonarFindings(
        capture([page([{ ...issue(), ...field }])]),
        repository,
      ),
    ).toThrow(/conflicting|mixes/);
  }
  const pr = {
    ...capture([page([{ ...issue(), pullRequest: "23" }])]),
    branch: undefined,
    pullRequest: "23",
  };
  expect(() => normalizeSonarFindings({ ...pr, branch: "main" }, "")).toThrow(
    "branch or a pull request",
  );
  for (const server of [
    "https://user:token@sonar.example.test",
    "file:///sonar",
    "https://sonar.example.test/?token=example",
    "https://sonar.example.test/#token",
  ])
    expect(() => normalizeSonarFindings({ ...pr, server }, "")).toThrow(
      "Sonar server URL",
    );
  const evidence = normalizeSonarFindings(pr, "").findings[0]!.evidence;
  expect(new URL(evidence.url!).searchParams.get("pullRequest")).toBe("23");
  expect(evidence.source_data?.["pullRequest"]).toBe("23");
  expect(evidence.branch).toBeNull();
});

test("normalized local imports verify both report and issue bindings against the checkout and projections", async () => {
  const foreign = repository + "-other";
  await using fixture = await localReportFixture(
    "sonar.json",
    { provider: "sonar", sourceKey: project },
    { remote: foreign },
  );
  const prepare = fixture.prepareNormalized;
  const { report, ...rows } = normalizeSonarFindings(
    capture([page([issue()])]),
    repository,
    "local",
  );
  const finding = rows.findings[0]!;
  delete finding.evidence.details;
  await expect(prepare(rows)).rejects.toThrow(
    "does not match a configured remote",
  );
  const reportOnly = { report, read: 0, excluded: [], findings: [] };
  await expect(prepare(reportOnly)).rejects.toThrow(
    "does not match a configured remote",
  );
  fixture.git("remote", "add", "upstream", repository);
  expect((await prepare(rows)).matchesRepositoryRemote).toBe(true);
  await expect(
    prepareNormalizedLocalImport(
      rows,
      { repository: fixture.repository, sourceKey: project, provider: "wiz" },
      { environment: fixture.environment },
    ),
  ).rejects.toThrow("requires the sonar provider");
  const id = finding.source_finding_id;
  finding.source_finding_id = "different-issue";
  await expect(prepare(rows)).rejects.toThrow("retained Sonar issue key");
  finding.source_finding_id = id;
  finding.evidence.branch = "unrelated";
  await expect(prepare(rows)).rejects.toThrow("retained Sonar branch");
  finding.evidence.branch = "release/v1";
  const alternate = structuredClone(finding);
  alternate.source_finding_id = "other-key";
  const native = alternate.evidence.source_data!;
  native["project"] = "another-project";
  native["issue"] = { key: "other-key", project: "another-project" };
  await expect(
    prepare({ ...rows, report, read: 2, findings: [finding, alternate] }),
  ).rejects.toThrow("conflicting project");
  finding.evidence.details = { kind: "sast", repository: { url: foreign } };
  await expect(prepare(rows)).rejects.toThrow("retained Sonar repository");
});

test("a mixed PR selection requires the ref on each issue or its shared report", async () => {
  await using f = await localReportFixture(
    "sonar.json",
    { provider: "sonar", sourceKey: project },
    { remote: repository },
  );
  const plain = normalizeSonarFindings(page([issue()]), repository);
  const pr = normalizeSonarFindings(
    page([{ ...issue("pr"), pullRequest: "23" }]),
    repository,
  );
  const selection = {
    ...plain,
    read: 2,
    findings: [...pr.findings, ...plain.findings],
  };
  await expect(f.prepareNormalized(selection)).rejects.toThrow("without a ref");
  const reviewed = await f.prepareNormalized({
    ...selection,
    report: pr.report,
  });
  expect((await reviewed.import()).counts.created).toBe(2);
});

test("verified source paths must be repository-relative before projecting an issue range", () => {
  const raw = page([{ ...issue(), textRange: undefined, line: 2 }]);
  const monorepo = capture([raw]);
  const evidence = (input: unknown) =>
    normalizeSonarFindings(input, repository).findings[0]!.evidence;
  expect(evidence(monorepo).locations).toEqual([
    { path: primary.path, line: 2 },
  ]);
  for (const projectBase of ["../outside", "/absolute", "C:/absolute"])
    expect(() => evidence({ ...monorepo, projectBase })).toThrow(
      "repository-relative projectBase",
    );
  const outside = { ...primary, path: "../outside/app.ts" };
  const escaped = capture([{ ...raw, components: [outside, secondary] }]);
  for (const [input, component] of [
    [raw, primary],
    [{ ...monorepo, projectBase: undefined }, primary],
    [escaped, outside],
  ] as const) {
    const row = evidence(input);
    expect(row.locations).toEqual([]);
    expect(row.source_data?.["components"]).toEqual([component, secondary]);
  }
});
