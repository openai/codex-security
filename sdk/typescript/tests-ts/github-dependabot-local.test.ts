import { expect, test } from "bun:test";
import { normalizeGitHubDependabotAlerts } from "../src/github-dependabot-findings.js";
import { localReportFixture } from "./external-findings-local-helpers.js";
import { githubDependabotAlert } from "./support/github-dependabot-fixtures.js";

function dependabotFixture(remote?: string, sourceKey = "alerts") {
  return localReportFixture(
    "dependabot.json.gz",
    { provider: "github", sourceKey },
    { remote },
  );
}

test("two Dependabot alerts for one advisory retain separate repository histories", async () => {
  await using fixture = await dependabotFixture(
    "git@github.com:example/project.git",
    "github.com/example/project/dependabot",
  );
  const prepare = async (findings: unknown[]) => {
    await fixture.writeJson(findings, "gzip");
    return fixture.prepare();
  };
  const importCounts = async (alerts: unknown[]) => {
    const prepared = await prepare(alerts);
    return (await prepared.import()).counts;
  };
  const first = { ...githubDependabotAlert(1), source: "extra" };
  const second = githubDependabotAlert(2);
  const saved = await prepare([first, second]);
  expect((await saved.import()).counts.created).toBe(2);
  expect((await importCounts([second, first])).unchanged).toBe(2);
  const fixed = {
    ...first,
    state: "fixed",
    fixed_at: "2026-01-03T00:00:00Z",
  };
  expect((await importCounts([fixed])).updated).toBe(1);
  expect(await importCounts([])).toEqual({
    created: 0,
    updated: 0,
    unchanged: 0,
  });
  const records = await fixture.read();
  expect(records.map((record) => record.version).sort()).toEqual([1, 2]);
  expect(
    records.every(({ assessment }) => assessment.state === "not_assessed"),
  ).toBe(true);
  const other = {
    ...githubDependabotAlert(3, "example/other"),
    source: "extra",
  };
  await expect(prepare([other])).rejects.toThrow(/configured remote/);
  const altered = structuredClone(saved.preview);
  altered.findings[0]!.evidence.details = {
    kind: "sast",
    repository: { url: "https://github.com/example/other" },
  };
  await expect(fixture.prepareNormalized(altered)).rejects.toThrow(
    /original Dependabot alert/i,
  );
  const relabeled = structuredClone(saved.preview);
  relabeled.findings.splice(1);
  relabeled.findings[0]!.source_finding_id =
    saved.preview.findings[1]!.source_finding_id;
  await expect(fixture.prepareNormalized(relabeled)).rejects.toThrow(
    /occurrence|source finding|identity|alert ID/i,
  );
  const foreign = normalizeGitHubDependabotAlerts(other, "local");
  await expect(fixture.prepareNormalized(foreign)).rejects.toThrow(
    /configured remote/,
  );
  expect(await fixture.read()).toEqual(records);
});

test("normalized local imports bind projected Dependabot occurrences to a single repository", async () => {
  await using fixture = await dependabotFixture();
  const first = normalizeGitHubDependabotAlerts(
    githubDependabotAlert(1),
    "local",
  );
  const second = normalizeGitHubDependabotAlerts(
    githubDependabotAlert(2, "example/other"),
    "local",
  );
  delete first.findings[0]!.evidence.source_data;
  await expect(
    fixture.prepareNormalized({
      ...first,
      read: 2,
      findings: [...first.findings, ...second.findings],
    }),
  ).rejects.toThrow(/one GitHub host and repository/);
  first.findings[0]!.source_finding_id = second.findings[0]!.source_finding_id;
  await expect(fixture.prepareNormalized(first)).rejects.toThrow(
    /source finding ID/,
  );
});

test("replaying normalized Dependabot evidence keeps the caller's stored ID", async () => {
  await using fixture = await dependabotFixture(
    "https://github.com/example/project",
  );
  const alert = githubDependabotAlert();
  const selection = normalizeGitHubDependabotAlerts(alert, "local");
  const finding = selection.findings[0]!;
  finding.source_finding_id = "alert-1";
  finding.evidence.url = alert.url;
  const importCounts = async () => {
    const prepared = await fixture.prepareNormalized(selection);
    return (await prepared.import()).counts;
  };
  expect((await importCounts()).created).toBe(1);
  finding.evidence.source_data = {
    security_vulnerability: alert.security_vulnerability,
  };
  expect((await importCounts()).updated).toBe(1);
  expect((await importCounts()).unchanged).toBe(1);
  expect((await fixture.read()).map((row) => row.sourceFindingId)).toEqual([
    "alert-1",
  ]);
});

test("binds offline HTTP Enterprise alert URLs without changing the repository scheme", async () => {
  const repository = "git.example.test/example/project";
  await using fixture = await dependabotFixture(`http://${repository}`);
  const alert = githubDependabotAlert(1, "example/project", "git.example.test");
  const http = {
    ...alert,
    html_url: alert.html_url.replace("https:", "http:"),
    url: alert.url.replace("https:", "http:"),
  };
  const normalized = normalizeGitHubDependabotAlerts(http, "local");
  expect(
    (await fixture.prepareNormalized(normalized)).preview.findings[0]!.evidence
      .url,
  ).toBe(http.html_url);
  delete normalized.findings[0]!.evidence.source_data;
  normalized.findings[0]!.evidence.url = alert.html_url;
  await expect(fixture.prepareNormalized(normalized)).rejects.toThrow(
    /does not match a configured remote/,
  );
  expect(() =>
    normalizeGitHubDependabotAlerts({ ...http, url: alert.url }, "local"),
  ).toThrow(/API url and html_url/);
});
