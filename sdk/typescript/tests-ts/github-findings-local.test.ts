import { expect, test } from "bun:test";
import { prepareNormalizedLocalImport } from "../src/external-findings-local.js";
import {
  normalizeGitHubAdvisories,
  normalizeGitHubCodeScanningAlerts,
} from "../src/github-findings.js";
import { localReportFixture } from "./external-findings-local-helpers.js";
import {
  importedAlert,
  importedAdvisory,
} from "./support/github-import-fixtures.js";

function checkout(remote: string) {
  return localReportFixture(
    "github.json",
    { provider: "github", sourceKey: "github/import" },
    { remote },
  );
}

test("mixed Enterprise disclosures and alerts retain their source spelling and independent histories", async () => {
  await using f = await checkout("git@git.example.test:example/project.git");
  const alert = importedAlert("refs/heads/main", "git.example.test");
  const repo = importedAdvisory(),
    global = importedAdvisory("global");
  repo.githubHost = "git.example.test";
  repo.url = repo.advisory.html_url = repo.url.replace(
    "github.com",
    "git.example.test",
  );
  alert.repository = repo.repository = "Example/Project";
  const save = async () => {
    await f.writeJson([alert, repo, global]);
    return (await (await f.prepare()).import()).counts;
  };
  expect((await save()).created).toBe(3);
  alert.alert.most_recent_instance.state = "fixed";
  alert.alert.most_recent_instance.commit_sha = "b".repeat(40);
  delete alert.alert.rule.security_severity_level;
  global.advisory.withdrawn_at = "2026-01-03T00:00:00Z";
  global.advisory.severity = null;
  expect(await save()).toEqual({ created: 0, updated: 2, unchanged: 1 });
  const stored = await f.read();
  const repository = {
    url: "https://git.example.test/Example/Project",
    name: "Example/Project",
  };
  for (const [source, version, severity, details] of [
    [alert, 2, "unknown", { source_status: "fixed", repository }],
    [repo, 1, "high", { source_status: "published", repository }],
    [global, 2, "unknown", { source_status: "withdrawn" }],
  ] as const) {
    const item = stored.find((item) => item.evidence.url === source.url);
    expect(item).toMatchObject({
      version,
      assessment: { state: "not_assessed" },
      evidence: { source_data: source, severity, details },
    });
  }
});

test.each([importedAlert(), importedAdvisory()])(
  "checks the retained repository for $source when the projection changes",
  async (source) => {
    const other = "https://github.com/example/other";
    await using f = await checkout(other);
    await f.writeJson([source]);
    await expect(f.prepare()).rejects.toThrow(
      "does not match a configured remote",
    );
    const input =
      source.source === "github-code-scanning"
        ? normalizeGitHubCodeScanningAlerts([source], "local")
        : normalizeGitHubAdvisories([source], "local");
    const replay = () => f.prepareNormalized(input);
    const row = input.findings[0]!;
    const details = row.evidence.details!;
    delete row.evidence.details;
    await expect(replay()).rejects.toThrow(
      "does not match a configured remote",
    );
    row.evidence.details = details;
    const mismatch = "does not match the original GitHub finding";
    details.repository!.url = other;
    await expect(replay()).rejects.toThrow(mismatch);
    f.git("remote", "set-url", "origin", "git@github.com:Example/Project.git");
    details.repository!.url = "https://github.com:8443/example/project";
    await expect(replay()).rejects.toThrow(mismatch);
    details.repository!.url = "https://github.com:443/example/project";
    row.source_finding_id = "existing-sdk-occurrence";
    expect((await replay()).preview.findings[0]?.source_finding_id).toBe(
      "existing-sdk-occurrence",
    );
  },
);

test("a global advisory in another checkout must retain its original scope", async () => {
  const remote = "https://github.com/example/other";
  await using f = await checkout(remote);
  const input = normalizeGitHubAdvisories(
    [importedAdvisory("global")],
    "local",
  );
  expect((await f.prepareNormalized(input)).preview.findings).toHaveLength(1);
  input.findings[0]!.evidence.details = {
    kind: "advisory",
    advisory: { source: "repository" },
    repository: { url: remote },
  };
  await expect(f.prepareNormalized(input)).rejects.toThrow(
    "Global advisory evidence cannot claim a source repository",
  );
});

test("retained code-scanning records cannot evade local checkout checks under a different provider", async () => {
  await using f = await checkout("https://other.example.test/example/project");
  const input = normalizeGitHubCodeScanningAlerts([importedAlert()], "local");
  delete input.findings[0]!.evidence.details;
  await expect(f.prepareNormalized(input)).rejects.toThrow(
    "does not match a configured remote",
  );
  for (const provider of ["semgrep", "custom"]) {
    await expect(
      prepareNormalizedLocalImport(
        input,
        {
          provider,
          sourceKey: f.sourceKey,
          repository: f.repository,
        },
        { environment: f.environment },
      ),
    ).rejects.toThrow("requires the github provider");
  }
  expect(await f.read()).toEqual([]);
});

test("refreshing a hostless export updates its local ID and keeps another host separate", async () => {
  await using f = await checkout("https://github.com/example/project");
  const old = importedAlert();
  delete old.githubHost;
  await f.writeJson([old]);
  const [original] = (await (await f.prepare()).import()).findings;
  expect((await (await f.prepare()).import()).counts.unchanged).toBe(1);

  const second = "other.example.test";
  f.git("remote", "add", "mirror", `https://${second}/example/project`);
  const mirror = importedAlert(undefined, second);
  const mismatch = normalizeGitHubCodeScanningAlerts([mirror], "local");
  const projected = mismatch.findings[0]!;
  projected.evidence.url = old.url;
  await expect(f.prepareNormalized(mismatch)).rejects.toThrow("selected host");
  projected.evidence.url = mirror.url;
  projected.source_finding_id = original!.sourceFindingId;
  await expect(f.prepareNormalized(mismatch)).rejects.toThrow(
    "source finding ID",
  );
  await f.writeJson([importedAlert(), mirror]);
  const updated = await (await f.prepare()).import();
  expect(updated.counts).toEqual({ created: 1, updated: 1, unchanged: 0 });
  const rows = await f.read();
  expect(rows).toHaveLength(2);
  expect(rows.find((row) => row.id === original!.id)).toMatchObject({
    version: 2,
    sourceFindingId: original!.sourceFindingId,
    evidence: { source_data: { githubHost: "github.com" } },
  });
  expect(
    rows.find((row) => row.id !== original!.id)?.sourceFindingId,
  ).toStartWith(second + "/");
});
