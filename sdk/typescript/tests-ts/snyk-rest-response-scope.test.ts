import { expect, test } from "bun:test";
import { normalizeSnykIssues } from "../src/snyk-rest-findings.js";
import {
  snykTransport,
  snykIssue,
  snykLocalFixture,
  snykOptions,
  snykProject,
  snykRestFixture,
} from "./support/snyk-rest-fixtures.js";

const repository = snykOptions.sourceRepositoryUrl;
const otherId = "99999999-9999-4999-8999-999999999999";
const integration = {
  type: "integration",
  id: "88888888-8888-4888-8888-888888888888",
};
const expanded = (integration_type: string) => ({
  ...integration,
  attributes: { integration_type },
});

const capture = (...responses: unknown[]) =>
  snykTransport(...responses).collect();

test("project and target JSON formatting preserves exact native numbers and text", () => {
  const project = snykProject("npm", "").data;
  const target = {
    ...project.relationships.target.data,
    attributes: { url: snykOptions.sourceRepositoryUrl },
  };
  const report = snykRestFixture();
  const source = (members: string) => {
    const json = (resource: object) =>
      `{${members},${JSON.stringify(resource).slice(1)}`;
    return normalizeSnykIssues({
      ...report,
      projectJson: json(project),
      targetJson: json(target),
    }).findings[0]!.evidence.source_data!;
  };
  const token = "9007199254740993";
  const original = source(`"amount":${token},"label":"${token}"`);
  expect(
    source(`
 "label": "${token}", "amount": ${token}e0`),
  ).toEqual(original);
  for (const field of ["projectJson", "targetJson"]) {
    expect(original[field]).toContain(`"amount":${token}`);
    expect(original[field]).toContain(`"label":"${token}"`);
  }
});

test("a fetched integration must match the projected target and its linked deployment", async () => {
  const project = snykProject();
  const link = project.data.relationships.target.data;
  const linked = { ...integration };
  Object.assign(link, {
    attributes: undefined,
    relationships: { integration: { data: linked } },
  });
  const target = (data: object) => ({
    ...link,
    attributes: { url: repository },
    relationships: { integration: { data } },
  });
  const resolved = target(expanded("github"));
  const api = snykTransport(
    project,
    { data: resolved },
    { data: [snykIssue()] },
  );
  const saved = await api.collect();
  const url = api.calls[1]!;
  expect(url.pathname).toBe(
    `/rest/orgs/${snykOptions.organizationId}/targets/${link.id}`,
  );
  expect(JSON.parse(saved.targetJson)).toEqual(resolved);
  const read = (data: unknown) =>
    normalizeSnykIssues({
      ...saved,
      projectJson: JSON.stringify(project.data),
      targetJson: JSON.stringify(data),
    });
  expect(read(target(integration)).findings).toHaveLength(1);
  for (const [data, reason] of [
    [null, "Snyk target resource"],
    [{ ...resolved, id: otherId }, "selected project's target"],
    [target({ ...integration, attributes: {} }), "Snyk integration type"],
    [target(expanded("gitlab")), "project's github origin"],
    [target({ ...integration, id: otherId }), "different integration"],
  ] as const) {
    expect(() => read(data)).toThrow(reason);
  }
  Object.assign(linked, expanded("github-cloud-app"));
  const conflicting = target(expanded("github-server-app"));
  await expect(capture(project, { data: conflicting })).rejects.toThrow(
    "target linkage",
  );
});

test("a CLI target can omit its integration while an SCM target must identify it", async () => {
  const project = snykProject();
  Object.assign(project.data.relationships.target.data, {
    relationships: { integration: { data: null } },
  });
  await expect(capture(project)).rejects.toThrow("integration linkage");
  project.data.attributes.origin = "cli";
  expect((await capture(project, { data: [] })).complete).toBe(true);
  const http = "http://git.example.test/project";
  project.data.relationships.target.data.attributes.url = http;
  const api = snykTransport(project);
  await expect(
    api.collect({ ...snykOptions, sourceRepositoryUrl: http }),
  ).rejects.toThrow("CLI HTTP target URL");
});

test("expanded integrations verify resource type, nullable UUID, and SCM deployment", () => {
  const project = snykProject();
  const target = project.data.relationships.target.data;
  const original = expanded("github");
  for (const [identity, error, origin = "github"] of [
    [{ type: "project" }, "integration resource"],
    [{ id: "invalid" }, "integration ID"],
    [{ id: undefined }, "integration ID"],
    [{ id: null, attributes: undefined }, "integration ID"],
    [{ id: null }, undefined],
    [
      expanded("bitbucket-cloud"),
      "project's bitbucket-server",
      "bitbucket-server",
    ],
    [
      expanded("bitbucket-server"),
      "project's bitbucket-connect-app",
      "bitbucket-connect-app",
    ],
    [expanded("bitbucket-connect-app"), undefined, "bitbucket-cloud"],
    [
      expanded("github-server-app"),
      "project's github-cloud-app",
      "github-cloud-app",
    ],
    [expanded("github-cloud-app"), undefined, "github-enterprise"],
    [expanded("github-server-app"), undefined, "github-enterprise"],
  ] as const) {
    project.data.attributes.origin = origin;
    Object.assign(target, {
      relationships: { integration: { data: { ...original, ...identity } } },
    });
    const saved = snykRestFixture("open-source", { project: project.data });
    if (error) {
      expect(() => normalizeSnykIssues(saved)).toThrow(error);
    } else {
      expect(normalizeSnykIssues(saved).findings).toHaveLength(1);
    }
  }
});

test("both the partial target and its fetched details must belong to the project organization", async () => {
  const project = snykProject("npm", "");
  const link = project.data.relationships.target.data;
  const foreign = {
    organization: {
      data: { type: "org", id: "99999999-9999-4999-8999-999999999999" },
    },
  };
  const target = {
    ...link,
    attributes: { url: snykOptions.sourceRepositoryUrl },
    relationships: foreign,
  };
  await expect(capture(project, { data: target })).rejects.toThrow(
    "selected organization",
  );
  Object.assign(link, { relationships: foreign });
  await expect(capture(project)).rejects.toThrow("selected organization");
});

test("a targetless project uses its explicit mapping and rejects unrelated assets", async () => {
  const { data } = snykProject();
  const { organization, target } = data.relationships;
  data.attributes.origin = "api";
  const resource = {
    ...data,
    relationships: { organization, target: { data: null } },
  };
  const saved = await capture({ data: resource }, { data: [snykIssue()] });
  expect(saved.targetJson).toBe("null");
  expect(normalizeSnykIssues(saved)).toMatchObject({
    sourceRepositoryUrl: snykOptions.sourceRepositoryUrl,
    findings: [{ evidence: { packages: [{ manifest_path: null }] } }],
  });
  expect(() =>
    normalizeSnykIssues({ ...saved, targetJson: JSON.stringify(target.data) }),
  ).toThrow("Unexpected separate Snyk target");
  organization.data.id = "99999999-9999-4999-8999-999999999999";
  await expect(capture({ data: resource })).rejects.toThrow(
    "selected organization",
  );
});

test("direct SDK projections can edit display fields but must retain an importable native Snyk issue", async () => {
  const captured = snykRestFixture();
  const normalized = normalizeSnykIssues(captured);
  const row = normalized.findings[0]!;
  const retained = row.evidence.source_data!;
  const original = String(retained["issueJson"]);
  await using fixture = await snykLocalFixture({
    remote: snykOptions.sourceRepositoryUrl,
  });
  await (await fixture.prepareNormalized(normalized)).import();
  const stored = await fixture.read();
  const prepare = () => fixture.prepareNormalized(normalized);
  row.evidence.title = "Reader projection";
  for (const [field, value, error] of [
    ["status", "absent", "source status"],
    ["ignored", null, "ignored flag"],
    ["updated_at", "2026-01-01", "updated_at"],
    ["effective_severity_level", null, "effective severity"],
    ["title", "", "issue title"],
    ["coordinates", {}, "coordinates"],
  ] as const) {
    const issue = JSON.parse(original);
    issue.attributes[field] = value;
    retained["issueJson"] = JSON.stringify(issue);
    await expect(prepare()).rejects.toThrow(error);
  }
  retained["issueJson"] = original;
  row.evidence.locations = [{ path: "../outside.ts" }];
  await expect(prepare()).rejects.toThrow("repository-relative paths");
  expect(await fixture.read()).toEqual(stored);
  row.evidence.locations = [{ path: "src/reader.ts" }];
  retained["readerNote"] = "preserved";
  expect((await (await prepare()).import()).counts.updated).toBe(1);
  const [updated] = await fixture.read();
  expect(updated).toMatchObject({
    id: stored[0]!.id,
    version: 2,
    evidence: {
      title: "Reader projection",
      locations: [{ path: "src/reader.ts" }],
      source_data: {
        readerNote: "preserved",
        format: "snyk-rest-issues/v2",
        snykRestIssueKey: "opaque-issue-key",
      },
    },
  });
  for (const field of ["projectJson", "issueJson"]) {
    const entries = Object.entries(JSON.parse(String(retained[field])));
    retained[field] = JSON.stringify(
      Object.fromEntries(entries.reverse()),
      null,
      2,
    );
  }
  retained["targetJson"] = " null\n";
  delete retained["format"];
  delete retained["snykRestIssueKey"];
  expect((await (await prepare()).import()).counts.unchanged).toBe(1);
  expect(await fixture.read()).toEqual([updated!]);
});

test("a selected Snyk row retains the target URL supplied by its report", async () => {
  const project = snykProject("npm", "");
  const target = project.data.relationships.target.data;
  const read = (url: string | null) =>
    normalizeSnykIssues(
      snykRestFixture("open-source", {
        project: project.data,
        target: { ...target, attributes: { url } },
      }),
    );
  const url = repository;
  const report = read(url);
  const withoutUrl = read(null);
  await using f = await snykLocalFixture({ remote: url });
  await f.prepareNormalized(withoutUrl);
  await (await f.prepareNormalized(report)).import();
  const stored = await f.read();
  await expect(
    f.prepareNormalized({ ...report, findings: withoutUrl.findings }),
  ).rejects.toThrow("missing the report's native target");
  expect(await f.read()).toEqual(stored);
});
