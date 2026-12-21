import { expect, test } from "bun:test";
import { normalizeGitHubDependabotAlerts as normalize } from "../src/github-dependabot-findings.js";
import { localReportFixture } from "./external-findings-local-helpers.js";
import { githubDependabotAlert as alert } from "./support/github-dependabot-fixtures.js";

function checkout(remote = "git@github.com:example/project.git") {
  return localReportFixture(
    "alerts",
    { provider: "github", sourceKey: "alerts" },
    { remote },
  );
}

test("two Dependabot occurrences for one GHSA retain independent histories through a move", async () => {
  await using f = await checkout();
  const first = { ...alert(1), source: "extra" };
  const second = alert(2);
  const save = async (rows: unknown[]) => {
    await f.writeJson(rows);
    return (await (await f.prepare()).import()).counts;
  };
  expect((await save([first, second])).created).toBe(2);
  first.dependency.manifest_path = "moved/package-lock.json";
  first.state = "fixed";
  expect(await save([second, first])).toEqual({
    created: 0,
    updated: 1,
    unchanged: 1,
  });
  await f.writeJson([alert(3, "example/other")]);
  await expect(f.prepare()).rejects.toThrow("configured remote");
  const rows = (await f.read()).sort((a, b) =>
    a.sourceFindingId.localeCompare(b.sourceFindingId),
  );
  expect(rows).toMatchObject([
    {
      sourceFindingId: "github.com/example/project/dependabot/1",
      version: 2,
      evidence: { source_data: first },
      assessment: { state: "not_assessed" },
    },
    {
      sourceFindingId: "github.com/example/project/dependabot/2",
      version: 1,
      evidence: { source_data: second },
    },
  ]);
});

test("normalized Dependabot occurrences bind native and projected rows to the same checkout", async () => {
  await using f = await checkout("git@github.com:example/kit.git");
  const first = normalize(alert(1, "example/kit"), "local");
  const other = normalize(alert(1, "example/other"), "local").findings[0]!;
  const row = first.findings[0]!;
  const replay = () => f.prepareNormalized(first);
  const repository = { url: "https://github.com/example/other" };
  row.evidence.details = { kind: "sast", repository };
  await expect(replay()).rejects.toThrow("original Dependabot alert");
  f.git("remote", "remove", "origin");
  repository.url = "https://github.com/example/Kit";
  await expect(replay()).rejects.toThrow("original Dependabot alert");
  repository.url = "https://github.com/Example/Kit.git/";
  expect((await replay()).preview.findings).toHaveLength(1);
  delete row.evidence.details;
  row.evidence.url = other.evidence.url + "#summary";
  await expect(replay()).rejects.toThrow("alert URL");
  row.evidence.url = alert(1, "example/%6bit").html_url;
  expect((await replay()).preview.findings).toHaveLength(1);
  delete row.evidence.source_data;
  await expect(
    f.prepareNormalized({ ...first, read: 2, findings: [row, other] }),
  ).rejects.toThrow("one GitHub host and repository");
  row.source_finding_id = other.source_finding_id;
  await expect(replay()).rejects.toThrow("source finding ID");
});

test("replaying a partial HTTP Enterprise alert preserves its historical opaque ID and scheme", async () => {
  await using f = await checkout("http://git.example.test/example/project");
  const native = alert(1, "example/project", "git.example.test");
  const url = native.url.replace("https:", "http:");
  const html_url = native.html_url.replace("https:", "http:");
  expect(() => normalize({ ...native, html_url }, "local")).toThrow(
    "API url and html_url",
  );
  const rows = normalize({ ...native, url, html_url }, "local");
  const row = rows.findings[0]!;
  row.source_finding_id = "alert-1";
  row.evidence.url = url;
  const replay = () => f.prepareNormalized(rows);
  await (await replay()).import();
  row.evidence.source_data = {
    security_vulnerability: native.security_vulnerability,
  };
  await (await replay()).import();
  expect(await f.read()).toMatchObject([
    {
      sourceFindingId: "alert-1",
      version: 2,
      evidence: { url, source_data: row.evidence.source_data },
    },
  ]);
  delete row.evidence.source_data;
  row.evidence.url = native.html_url;
  await expect(replay()).rejects.toThrow("does not match a configured remote");
});
