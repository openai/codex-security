import { expect, test } from "bun:test";
import { appendFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { ExternalSourceRepository } from "../src/external-findings.js";
import { normalizeSnykIssues } from "../src/snyk-rest-findings.js";
import { readSnykFindings } from "../src/snyk-findings.js";
import {
  snykLocalFixture,
  snykOptions,
  snykProject,
  snykIssue,
  snykRestFixture,
  snykTransport,
} from "./support/snyk-rest-fixtures.js";
const url = "https://scm.example.invalid/Team/Repo";
const clone = "git@scm.example.invalid:Team/Repo.git";

test.each([
  ["cli", "github"],
  ["github", "github"],
  ["github-app", "github"],
  ["api", "gitlab"],
  ["gitlab", "gitlab"],
] as const)(
  "private %s checkouts require independent %s provenance",
  async (origin, platform) => {
    const { data } = snykProject("npm", clone);
    data.attributes.origin = origin;
    // GitLab may omit a target. An empty Issues page still binds the monitor.
    const project =
      origin === "gitlab" ? { ...data, relationships: undefined } : data;
    const issues = origin === "api" ? [] : [snykIssue()];
    const refs = [{ url, platform }];
    const collect = (references?: ExternalSourceRepository[]) =>
      snykTransport({ data: project }, { data: issues }).collect(
        { ...snykOptions, sourceRepositoryUrl: url },
        undefined,
        references,
      );
    if (origin !== "gitlab") {
      await expect(collect()).rejects.toThrow("target URL");
      await expect(
        collect([{ url: url + "-other", platform }]),
      ).rejects.toThrow("target URL");
    }
    const report = await collect(refs);
    await using f = await snykLocalFixture({ remote: clone });
    await f.writeJson(report);
    const reason = origin === "gitlab" ? "configured remote" : "target URL";
    await expect(f.prepare()).rejects.toThrow(reason);
    const initial = await f.prepare({ sourceRepositories: refs });
    expect((await initial.import()).counts.created).toBe(issues.length);
    const normalized = await readSnykFindings(f.file, "local", refs);
    await expect(f.prepareNormalized(normalized)).rejects.toThrow(reason);
    const retry = await f.prepareNormalized(normalized, {
      sourceRepositories: refs,
    });
    expect((await retry.import()).counts.unchanged).toBe(issues.length);
  },
);

test("an enterprise target cannot override a reader's verified GitLab repository", async () => {
  const { data: project } = snykProject("npm", url.replace("Repo", "repo"));
  project.attributes.origin = "github-enterprise";
  await using f = await snykLocalFixture({ remote: url });
  const write = () =>
    f.writeJson(
      snykRestFixture("open-source", { sourceRepositoryUrl: url, project }),
    );
  const read = (platform: "github" | "gitlab") =>
    readSnykFindings(f.file, "local", [{ url, platform }]);
  await write();
  expect((await read("github")).findings).toHaveLength(1);
  await expect(read("gitlab")).rejects.toThrow("target URL");
  project.relationships.target.data.attributes.url = url;
  await write();
  expect((await read("gitlab")).findings).toHaveLength(1);
});

test("Snyk trusts the effective fetch URL and helper despite alternate config or a later URL", async () => {
  const selected = snykOptions.sourceRepositoryUrl;
  const normalized = normalizeSnykIssues(snykRestFixture());
  await using f = await snykLocalFixture({ remote: selected + "-different" });
  const prepare = () => f.prepareNormalized(normalized);
  f.git("config", "--add", "remote.origin.url", selected);
  await expect(prepare()).rejects.toThrow("configured remote");
  f.git("config", "--replace-all", "remote.origin.url", selected);
  const config = join(f.root, "empty-config");
  await writeFile(config, "");
  Object.assign(f.environment, {
    [process.platform === "win32" ? "Git_Config" : "GIT_CONFIG"]: config,
  });
  expect((await prepare()).preview.findings).toHaveLength(1);
  for (const helper of ["other", ""]) {
    f.git("config", "remote.origin.vcs", helper);
    await expect(prepare()).rejects.toThrow("configured remote");
  }
});

test.skipIf(process.platform === "win32")(
  "invalid UTF-8 in a Git URL cannot alias a Snyk project containing the replacement character",
  async () => {
    const prefix = "https://github.com/example/repo";
    const reported = prefix + "%EF%BF%BD";
    await using fixture = await snykLocalFixture();
    await appendFile(
      join(fixture.repository, ".git", "config"),
      Buffer.concat([
        Buffer.from('\n[remote "origin"]\n\turl = ' + prefix),
        Buffer.from([0xff, 0x0a]),
      ]),
    );
    const report = normalizeSnykIssues(
      snykRestFixture("open-source", { sourceRepositoryUrl: reported }),
    );
    const prepare = () => fixture.prepareNormalized(report);
    await expect(prepare()).rejects.toThrow("configured remote");
    fixture.git("remote", "add", "upstream", reported);
    expect((await prepare()).preview.findings).toHaveLength(1);
  },
);
