import {
  createPublicationFixture,
  options,
} from "./support/publication-fixture.js";
import { expect, test } from "bun:test";
import { localReportFixture } from "./external-findings-local-helpers.js";
import { prepareNormalizedExternalPublication } from "../src/external-findings-publish.js";
import { normalizeSnykIssues } from "../src/snyk-rest-findings.js";
import {
  snykIssue,
  snykLocalFixture,
  snykProject,
  snykOptions,
  snykRestFixture,
} from "./support/snyk-rest-fixtures.js";

const cloudFixture = createPublicationFixture();
const repository = snykOptions.sourceRepositoryUrl;
const other = "https://github.com/example/another";
const otherId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

const selected = { ...options, provider: "snyk" } as const;
const wizLocal = () =>
  localReportFixture(
    "wiz.json",
    { provider: "wiz", sourceKey: "reader" },
    { remote: repository },
  );

test("a generic Snyk reader can import findings with an SSH repository URL", async () => {
  const target = { repository: snykOptions.sourceRepositoryUrl };
  const report = {
    read: 1,
    findings: [
      {
        source_finding_id: "reader-id",
        evidence: {
          title: "Reader finding",
          severity: "high" as const,
          source_data: {
            format: "snyk-findings-export/v1",
            collection: { target },
          },
        },
      },
    ],
    excluded: [],
    sourceRepositoryUrl: "git@github.com:example/repository.git",
  };
  await using fixture = await snykLocalFixture({
    remote: snykOptions.sourceRepositoryUrl,
  });
  const prepare = () => fixture.prepareNormalized(report);
  expect((await (await prepare()).import()).counts.created).toBe(1);
  fixture.git("remote", "set-url", "origin", other);
  await expect(prepare()).rejects.toThrow("configured remote");
  target.repository = other;
  await expect(prepare()).rejects.toThrow("Snyk reader's repository");
});

test("an empty normalized Snyk report stops before Cloud credentials", async () => {
  const empty = normalizeSnykIssues(
    snykRestFixture("open-source", { issues: [] }),
  );
  const credentials = async () => {
    throw new Error("Unexpected credential lookup");
  };
  await expect(
    prepareNormalizedExternalPublication(empty, selected, {
      environment: {},
      credentials,
    }),
  ).rejects.toThrow("No supported findings");
});

test("a saved Snyk origin cannot establish that a private host uses GitHub path aliases", async () => {
  const source = "https://scm.example.invalid/Org/repo";
  const alias = "https://scm.example.invalid/org/REPO.git";
  const { data: project } = snykProject("npm", source);
  project.attributes.origin = "github-enterprise";
  const read = () =>
    normalizeSnykIssues(
      snykRestFixture("open-source", { project, sourceRepositoryUrl: source }),
    );
  await using fixture = await snykLocalFixture({ remote: alias });
  const prepare = (url?: string) =>
    fixture.prepareNormalized(read(), {
      sourceRepositories: url ? [{ url, platform: "github" }] : [],
    });
  await expect(prepare()).rejects.toThrow("configured remote");
  await expect(
    prepare("https://scm.example.invalid/other/project"),
  ).rejects.toThrow("original Snyk project");
  expect((await prepare(source)).preview.findings).toHaveLength(1);

  fixture.git("remote", "set-url", "origin", source);
  project.relationships.target.data.attributes.url = alias;
  await expect(prepare()).rejects.toThrow("original Snyk project");
});

test("Wiz imports unrelated records with partial Snyk issue fields", async () => {
  const issue = snykIssue("code");
  const { organization, scan_item } = issue.relationships;
  const projectJson = snykRestFixture("code").projectJson;
  const findings = [
    { ...issue, id: "ticket-42" },
    { ...issue, relationships: { organization } },
    { ...issue, relationships: { scan_item } },
    { ...issue, attributes: { ...issue.attributes, type: "ticket" } },
  ].map((issue, i) => ({
    source_finding_id: `snyk-rest:ticket-${i}`,
    evidence: {
      title: "Wiz finding",
      severity: "medium" as const,
      source_data: {
        snykRestIssueKey: "ticket-42",
        projectJson,
        apiVersion: "2026-03-25",
        issue,
        issueJson: JSON.stringify(issue),
      },
    },
  }));
  const input = { read: findings.length, findings, excluded: [] };
  await using local = await wizLocal();
  expect(
    (await (await local.prepareNormalized(input)).import()).counts.created,
  ).toBe(4);
  const cloud = await cloudFixture({}, repository);
  expect(
    (await (await cloud.prepareNormalized(input)).publish()).verified,
  ).toBe(4);
});

test("retagged original Snyk records remain scoped without a matching source ID or format", async () => {
  const { findings } = normalizeSnykIssues(snykRestFixture());
  const row = findings[0]!;
  const source = row.evidence.source_data!;
  const issue = JSON.parse(String(source["issueJson"]));
  const project = JSON.parse(String(source["projectJson"]));
  const target = project.relationships.target.data;
  const scope = { ...snykOptions, apiVersion: source["apiVersion"] };
  const projected = { read: 1, findings, excluded: [] };
  await using local = await wizLocal();
  const cloud = await cloudFixture({}, repository);
  const reject = async () => {
    await expect(cloud.prepareNormalized(projected)).rejects.toThrow(
      "requires the snyk provider",
    );
    await expect(local.prepareNormalized(projected)).rejects.toThrow(
      /Snyk|snyk/,
    );
  };
  await expect(local.prepareNormalized(projected)).rejects.toThrow(
    "snyk provider",
  );
  row.evidence.source_data = {}; // Only the reserved occurrence ID remains.
  await reject();
  row.source_finding_id = "wiz-reader-row";
  for (const data of [
    { issueJson: source["issueJson"] },
    { issue, issueJson: "{" },
    { ...scope, projectJson: source["projectJson"] },
    { ...scope, targetJson: JSON.stringify(target) },
    { ...scope, project },
    { ...scope, target },
  ]) {
    row.evidence.source_data = { ...data, format: "reader/v1" };
    await reject();
  }
  expect(cloud.posts).toBeEmpty();
});

test("SDK import honors inherited source and report claims even when row markers are absent", async () => {
  const report = normalizeSnykIssues(snykRestFixture());
  const { snykRestContext, sourceRepositoryUrl, ...fields } = JSON.parse(
    JSON.stringify(report),
  );
  const claims = { sourceRepositoryUrl, snykRestContext };
  const input = Object.assign(Object.create(claims), fields);
  await using f = await snykLocalFixture({ remote: repository });
  expect((await f.prepareNormalized(input)).preview.findings).toHaveLength(1);
  claims.sourceRepositoryUrl = other;
  await expect(f.prepareNormalized(input)).rejects.toThrow(
    "original Snyk project",
  );
  claims.sourceRepositoryUrl = repository;
  const row = input.findings[0];
  row.source_finding_id = "reader";
  delete row.evidence.source_data;
  const cloud = await cloudFixture({}, repository);
  await expect(cloud.prepareNormalized(input)).rejects.toThrow(
    "requires the snyk provider",
  );
  for (const format of [undefined, "other/v1"]) {
    snykRestContext.format = format;
    await expect(cloud.prepareNormalized(input, selected)).rejects.toThrow(
      "versioned Snyk REST report context",
    );
    await expect(f.prepareNormalized(input)).rejects.toThrow(
      "snyk-rest-issues/v2",
    );
  }
});

test("selected Snyk issues have distinct IDs and share one monitor even on the same Git URL", async () => {
  const { data: project } = snykProject("npm", "");
  const integrationId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
  const target = {
    ...project.relationships.target.data,
    attributes: { url: repository },
    relationships: {
      integration: {
        data: {
          type: "integration",
          id: integrationId,
          attributes: { integration_type: "github-cloud-app" },
        },
      },
    },
  };
  const issue = snykIssue();
  issue.id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  const snapshot = () =>
    snykRestFixture("open-source", { project, target, issues: [issue] });
  const capture = snapshot();
  const report = normalizeSnykIssues(capture);
  await using f = await snykLocalFixture({
    remote: report.sourceRepositoryUrl,
  });
  const original = report.findings[0]!;
  issue.attributes.key = "other-issue-key";
  issue.id = issue.id.toUpperCase();
  const rekeyed = normalizeSnykIssues(snapshot()).findings[0]!;
  expect(rekeyed.source_finding_id).not.toBe(original.source_finding_id);
  await expect(
    f.prepareNormalized({ ...report, read: 2, findings: [original, rekeyed] }),
  ).rejects.toThrow("overlapping issue IDs");
  expect(await f.read()).toBeEmpty();
  issue.id = otherId;
  const peer = snapshot();
  const sibling = normalizeSnykIssues(peer).findings[0]!;
  const selected = { ...report, read: 2, findings: [original, sibling] };
  expect(
    (await (await f.prepareNormalized(selected)).import()).counts.created,
  ).toBe(2);
  expect(
    (await (await f.prepareNormalized(selected)).import()).counts.unchanged,
  ).toBe(2);
  const stored = await f.read();
  expect(stored.map((row) => row.sourceFindingId).sort()).toEqual(
    [original.source_finding_id, sibling.source_finding_id].sort(),
  );
  const { projectJson, targetJson } = original.evidence.source_data!;
  for (const row of stored)
    expect(row.evidence.source_data).toMatchObject({ projectJson, targetJson });
  sibling.evidence.source_data!["apiVersion"] = "unsupported";
  await expect(f.prepareNormalized(selected)).rejects.toThrow("API version");

  const replace = (old: string, replacement = otherId) =>
    JSON.parse(
      JSON.stringify(peer).replaceAll(old, replacement),
    ) as typeof peer;
  for (const foreign of [
    replace(capture.organizationId),
    replace(capture.projectId),
    replace(target.id),
    replace(integrationId),
    replace("github-cloud-app", "github-server-app"),
    snykRestFixture("code"),
    { ...capture, apiOrigin: "https://api.au.snyk.io" },
  ]) {
    const findings = normalizeSnykIssues(foreign).findings;
    await expect(f.prepareNormalized({ ...report, findings })).rejects.toThrow(
      "Snyk project scope",
    );
  }
  const foreign = normalizeSnykIssues(replace(capture.projectId));
  await expect(
    f.prepareNormalized({
      read: 2,
      findings: [original, ...foreign.findings],
      excluded: [],
    }),
  ).rejects.toThrow("Snyk project scope");
  expect(await f.read()).toEqual(stored);
});

test("an issue-only projection inherits the report's project and cannot replace the saved key or target", async () => {
  const report = normalizeSnykIssues(snykRestFixture());
  const row = report.findings[0]!;
  const original = row.evidence.source_data!;
  const issueJson = String(original["issueJson"]);
  const project = JSON.parse(String(original["projectJson"]));
  const target = project.relationships.target.data;
  delete project.relationships;
  const foreign = snykIssue("open-source", otherId);
  await using fixture = await snykLocalFixture({ remote: repository });
  const prepare = () => fixture.prepareNormalized(report);
  row.evidence.source_data = { issueJson };
  expect((await (await prepare()).import()).counts.created).toBe(1);
  const [stored] = await fixture.read();
  expect(stored!.evidence.source_data).toEqual(original);
  for (const [data, error] of [
    [undefined, "Original Snyk REST issue"],
    [{}, "Snyk original issue"],
    [
      { issueJson: issueJson.replace("opaque-issue-key", "another-issue-key") },
      "normalized finding ID",
    ],
    [{ issueJson, snykRestIssueKey: "other" }, "retained Snyk issue key"],
    [{ issueJson: JSON.stringify(foreign) }, "selected project"],
    [{ issueJson, projectId: otherId }, "different project"],
    [
      { issueJson, projectJson: JSON.stringify(project) },
      "missing the report's native target",
    ],
    [{ ...original, target }, "current collector"],
    [{ ...original, project }, "current collector"],
  ] as const) {
    row.evidence.source_data = data;
    await expect(prepare()).rejects.toThrow(error);
  }
  expect(await fixture.read()).toEqual([stored!]);

  const listed = {
    read: 1,
    excluded: [],
    findings: [
      {
        source_finding_id: stored!.sourceFindingId,
        evidence: stored!.evidence,
      },
    ],
  };
  delete listed.findings[0]!.evidence.source_data!["format"];
  const replay = () => fixture.prepareNormalized(listed);
  expect((await (await replay()).import()).counts.unchanged).toBe(1);
  fixture.git("remote", "set-url", "origin", other);
  await expect(replay()).rejects.toThrow("configured remote");
});
