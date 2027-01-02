import { expect, test } from "bun:test";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { normalizeTrivyFindings } from "../src/index.js";
import {
  createAndReplayFinding,
  localReportFixture,
  updateStoredFinding,
} from "./external-findings-local-helpers.js";
import {
  trivyReport,
  trivyRepositoryReport as repositoryReport,
  trivyRepositoryHeader,
} from "./support/trivy-import-fixtures.js";

const checkoutUrl = "https://github.com/example/project";
const foreignUrl = "https://github.com/example/other";
const enterpriseUrl = "https://git.example.test/Example/Project";
const enterpriseHttp = enterpriseUrl.replace("https:", "http:");
const singleSuffix = `${enterpriseUrl.toLowerCase()}.git`;
const doubleSuffix = `${singleSuffix}.git`;
const enterpriseSsh = "git@git.example.test:example/project.git";
const mismatch = "does not match a configured remote";
const ambiguousSsh = /Trivy omitted the SSH user/u;

const normalize = (report: unknown, root = ".") =>
  normalizeTrivyFindings(report, "local", root);
const sources = (url?: string) => ({
  sourceRepositories: url ? [{ url, platform: "github" as const }] : [],
});

async function trivyCheckout(remote?: string) {
  const fixture = await localReportFixture(
    "trivy.json",
    {
      provider: "trivy",
      sourceKey: "example/project/main",
      trivyScanRoot: ".",
    },
    { remote },
  );
  return {
    ...fixture,
    async fromFile(report: unknown, githubSource?: string) {
      await fixture.writeJson(report);
      return fixture.prepare(sources(githubSource));
    },
  };
}

const mixedScheme = checkoutUrl.replace("https:", "HTTPS:");
const differentRepositories = "identify different repositories";
test("empty and excluded reports retain their native checkout binding", async () => {
  await using f = await trivyCheckout(checkoutUrl);
  const report = { ...repositoryReport(foreignUrl), Results: [] };
  await expect(f.fromFile(report)).rejects.toThrow(mismatch);
  const excluded = normalize({
    ...repositoryReport(".", foreignUrl),
    Results: [{ Class: "os-pkgs" }],
  });
  await expect(f.prepareNormalized(excluded)).rejects.toThrow(mismatch);
  await expect(
    f.fromFile({ ...report, ArtifactName: mixedScheme }),
  ).rejects.toThrow("mixed-case HTTP target");
  const same = {
    ...repositoryReport(
      ".",
      "ssh://git@ssh.github.com:443/example/project.git",
    ),
    Results: [{ Class: "os-pkgs" }],
  };
  const prepared = await f.fromFile(same);
  expect(prepared.matchesRepositoryRemote).toBe(true);
  expect(prepared.preview.excluded).toHaveLength(1);
  for (const source of [
    { ...report, ArtifactType: "filesystem" },
    { ...repositoryReport("github.com/example/other"), Results: [] },
    {
      ...repositoryReport("\\\\server\\share\\checkout", "file:///project"),
      Results: [],
    },
    { ...repositoryReport("C:\\ci\\checkout", "D:mirror.git"), Results: [] },
  ]) {
    const prepared = await f.fromFile(source);
    expect(prepared.matchesRepositoryRemote).toBe(false);
    expect(prepared.preview.findings).toBeEmpty();
  }
  const input = normalize(trivyReport());
  await expect(
    f.prepareNormalized(input, { sourceRepositoryUrl: foreignUrl }),
  ).rejects.toThrow("--source-repository-url");
  input.report = trivyRepositoryHeader(
    "https://scanner:fixture@github.com/example/other",
  );
  await expect(f.prepareNormalized(input)).rejects.toThrow(
    "without credentials",
  );
  expect(await f.read()).toEqual([]);
});

test("a GitHub hint cannot supply a missing SSH user or fold a private Git transport", async () => {
  await using f = await trivyCheckout(enterpriseUrl);
  const report = repositoryReport(
    "ssh://tenant-a@git.example.test:2222/Example/Project",
    "ssh://git.example.test:2222/Example/Project",
  );
  await expect(
    f.prepareNormalized(normalize(report), sources(enterpriseUrl)),
  ).rejects.toThrow(ambiguousSsh);
  await expect(
    f.fromFile(repositoryReport(enterpriseUrl, singleSuffix), enterpriseUrl),
  ).rejects.toThrow(differentRepositories);
  f.git("remote", "set-url", "origin", enterpriseSsh);
  await expect(
    f.fromFile(repositoryReport(".", enterpriseUrl), enterpriseUrl),
  ).rejects.toThrow(mismatch);
  expect(
    (await f.fromFile(repositoryReport(".", enterpriseSsh)))
      .matchesRepositoryRemote,
  ).toBe(true);
});

test("a reader's GitHub web hint cannot change the meaning of the raw Trivy transport", async () => {
  const web = "HTTPS://github.com/example/project";
  await using checkout = await trivyCheckout(checkoutUrl);
  for (const raw of [checkoutUrl, web]) {
    const { findings, read, excluded } = normalize(repositoryReport(".", raw));
    findings[0]!.evidence.details = { kind: "sast", repository: { url: web } };
    const pending = checkout.prepareNormalized(
      { findings, read, excluded },
      sources(web),
    );
    if (raw === checkoutUrl)
      expect((await pending).preview.findings).toHaveLength(1);
    else await expect(pending).rejects.toThrow("different repositories");
  }
  checkout.git("remote", "set-url", "origin", web);
  expect(
    (await checkout.fromFile(repositoryReport(".", web)))
      .matchesRepositoryRemote,
  ).toBe(true);
});

test("an unbound local Trivy import keeps a standalone typed repository link", async () => {
  await using checkout = await trivyCheckout();
  const report = repositoryReport(".", "");
  const input = normalize(report);
  const finding = input.findings[0]!;
  finding.evidence.details = {
    kind: "sast",
    repository: { url: "https://example.test/team/archive/../project" },
  };
  expect((await checkout.prepareNormalized(input)).preview.findings).toEqual([
    finding,
  ]);
});

test("Trivy treats an explicit curl helper argument as a URL", async () => {
  await using checkout = await trivyCheckout("https::" + mixedScheme);
  expect(
    (await checkout.prepareNormalized(normalize(trivyReport()))).preview
      .findings,
  ).toHaveLength(1);
  const report = trivyReport();
  report.Metadata.RepoURL = mixedScheme;
  await expect(checkout.prepareNormalized(normalize(report))).rejects.toThrow(
    mismatch,
  );
});

test("Trivy preserves Unicode path bytes in GitHub report and typed repository claims", async () => {
  const ascii = "https://github.com/example/Kit";
  const unicode = "https://github.com/example/Kit";
  const encoded = "https://github.com/example/%E2%84%AAit";
  const report = repositoryReport(".", unicode);
  await using checkout = await trivyCheckout(ascii);
  await expect(checkout.fromFile(report)).rejects.toThrow(mismatch);
  const input = normalize(report);
  const finding = input.findings[0]!;
  finding.evidence.details = { kind: "sast", repository: { url: ascii } };
  await expect(checkout.prepareNormalized(input)).rejects.toThrow(
    "different repositories",
  );
  finding.evidence.details.repository = { url: encoded };
  checkout.git("remote", "set-url", "origin", encoded);
  expect(
    (await checkout.prepareNormalized(input)).matchesRepositoryRemote,
  ).toBe(true);
});

test("a reader-declared Trivy source must agree with the finding even when both are checkout remotes", async () => {
  await using checkout = await trivyCheckout(checkoutUrl);
  checkout.git("remote", "add", "upstream", foreignUrl);
  await expect(
    checkout.prepareNormalized(normalize(trivyReport()), sources(foreignUrl)),
  ).rejects.toThrow("different repositories");
});

test("selected and stored Trivy findings retain their artifact-only checkout binding", async () => {
  await using source = await trivyCheckout(checkoutUrl);
  await using other = await trivyCheckout(foreignUrl);
  const artifact = "ssh://git@github.com/example/project.git";
  const report = repositoryReport(artifact);
  report.Results.push({
    ...report.Results[0]!,
    Target: "nested/package-lock.json",
  });
  const input = normalize(report);
  const prepared = await source.prepareNormalized(input);
  const reloaded = JSON.parse(JSON.stringify(prepared.preview));
  await prepared.import();
  const stored = await source.read();
  expect(stored).toHaveLength(2);
  const record = stored[0]!;
  expect(record.evidence.source_data).toMatchObject({
    report: { ArtifactName: artifact },
  });
  const storedFinding = {
    source_finding_id: record.sourceFindingId,
    evidence: record.evidence,
  };
  for (const selected of [
    reloaded,
    { read: 1, findings: [input.findings[0]!], excluded: [] },
    { read: 1, findings: [storedFinding], excluded: [] },
  ])
    await expect(other.prepareNormalized(selected)).rejects.toThrow(mismatch);
});

test("Trivy import preserves the occurrence across revisions without assessing it", async () => {
  await using checkout = await trivyCheckout(
    "git@github.com:example/project.git",
  );
  const report = trivyReport();
  await checkout.writeJson(report);
  const first = await createAndReplayFinding(checkout);
  expect(first.provider).toBe("trivy");
  // Existing workbench data uses the occurrence ID emitted by #2087 and #2276.
  expect(first.sourceFindingId).toBe(
    "trivy:2161ef185a8302ab6f478bce0d74709d87ca4ecb038f7d4aa4c472e90794351c",
  );

  const result = report.Results[0]!;
  const vulnerability = result.Vulnerabilities[0]!;
  report.Metadata.Commit = "c".repeat(40);
  report.ReportID = "next-scan";
  Object.assign(vulnerability, {
    Severity: "LOW",
    InstalledVersion: "1.0.2",
    FixedVersion: "1.0.3",
    PkgID: "example@1.0.2",
    PkgIdentifier: { UID: "changed", PURL: "pkg:npm/%40example/package@1.0.2" },
    Fingerprint: "changed",
  });
  Object.assign(result.Packages[0]!, {
    ID: vulnerability.PkgID,
    Version: vulnerability.InstalledVersion,
    Identifier: vulnerability.PkgIdentifier,
    Locations: [{ StartLine: 81, EndLine: 90 }],
  });
  await checkout.writeJson(report);
  const updated = await updateStoredFinding(checkout, first);
  expect(updated.evidence).toMatchObject({
    severity: "low",
    locations: [{ line: 81 }],
    code_revision: null,
    source_scan_id: "next-scan",
    packages: [{ installed_version: "1.0.2", fixed_versions: ["1.0.3"] }],
    source_data: {
      report: { Metadata: { Commit: report.Metadata.Commit } },
      vulnerability,
    },
  });
});

test("local Trivy paths use the checkout root even without a report remote", async () => {
  await using checkout = await trivyCheckout();
  const nested = join(checkout.repository, "apps", "web");
  await mkdir(nested, { recursive: true });
  const findings = normalize(repositoryReport("."), "apps/web");
  await expect(
    checkout.prepareNormalized(findings, { repository: nested }),
  ).rejects.toThrow(
    `Git found the checkout at ${JSON.stringify(checkout.repository)}.`,
  );
  await expect(
    checkout.prepareNormalized(findings, {
      repository: join(checkout.repository, ".git", "objects"),
    }),
  ).rejects.toThrow("must be run in a work tree");
  const { preview } = await checkout.prepareNormalized(findings);
  expect(
    join(preview.repository, preview.findings[0]!.evidence.locations![0]!.path),
  ).toBe(join(nested, "package-lock.json"));
});

test("Trivy distinguishes a differently cased checkout alias from a separate directory", async () => {
  await using checkout = await trivyCheckout();
  const alternate = join(checkout.root, "REPOSITORY");
  const created = await mkdir(alternate, { recursive: true });
  checkout.git("config", "core.worktree", alternate);
  const prepared = checkout.prepareNormalized(normalize(trivyReport()));
  if (created)
    await expect(prepared).rejects.toThrow(
      "Trivy finding paths are checkout-relative",
    );
  else expect((await prepared).preview.findings).toHaveLength(1);
});

test("normalized report, finding and reader hint must agree even without Git metadata", async () => {
  await using f = await trivyCheckout();
  const repository = join(f.root, "unpacked");
  await mkdir(repository);
  for (const [reportUrl, findingUrl, githubSource, artifact] of [
    [foreignUrl, checkoutUrl, undefined, "."],
    [enterpriseUrl, enterpriseSsh, enterpriseUrl, "."],
    [doubleSuffix, singleSuffix, doubleSuffix, doubleSuffix],
    [singleSuffix, singleSuffix, doubleSuffix, "."],
  ] as const) {
    const input = normalize(repositoryReport(artifact, findingUrl));
    input.report = trivyRepositoryHeader(reportUrl);
    await expect(
      f.prepareNormalized(input, { repository, ...sources(githubSource) }),
    ).rejects.toThrow(differentRepositories);
  }
});

test("checkout matching keeps transport, login, case and suffix on private hosts", async () => {
  await using checkout = await trivyCheckout(enterpriseUrl);
  for (const [source, remote] of [
    ["git@work:team/project.git", "https://work/team/project"],
    ["https://work/team/project", "ssh://git@work/team/project.git"],
    [enterpriseUrl, "https://checkout-user@git.example.test/Example/Project"],
    [enterpriseUrl, enterpriseUrl.toLowerCase()],
    [enterpriseHttp, enterpriseHttp.toLowerCase() + ".git"],
    ["git@host:/org/repo", "git@host:org/repo"],
    ["alice@r:org@ver/repo", "bob@r:org@ver/repo"],
    ["alice@host:repo.git", "alice@host:repo"],
  ] as const) {
    checkout.git("remote", "set-url", "origin", remote);
    await expect(
      checkout.prepareNormalized(normalize(repositoryReport(".", source))),
    ).rejects.toThrow(mismatch);
  }
});

test("GitHub checkout URLs allow a single HTTPS login and known ssh aliases", async () => {
  const ssh = "ssh://git@github.com/example/project";
  await using checkout = await trivyCheckout(checkoutUrl);
  checkout.git("remote", "add", "broken", "https://[invalid");
  const prepare = (remote: string) => {
    checkout.git("remote", "set-url", "origin", remote);
    return checkout.prepareNormalized(normalize(trivyReport()));
  };
  for (const remote of [
    ssh + "?",
    "https://a@b@github.com/example/project.git",
    "ssh://github.com/example/project",
    mixedScheme,
  ])
    await expect(prepare(remote)).rejects.toThrow(mismatch);
  for (const remote of [
    "https://user@github.com/example/project.git",
    "git+" + ssh,
    ssh.replace("ssh:", "ssh+git:"),
  ])
    expect((await prepare(remote)).preview.findings).toHaveLength(1);
});

const gitlab = "https://gitlab.com/example/app";
const bitbucket = "https://bitbucket.org/example/app";
const azure = "https://dev.azure.com/example/project/_git/app";

test.each([
  [gitlab + ".git", gitlab],
  ["git@gitlab.com:example/app.git", gitlab + ".git"],
  ["https://gitlab-ci-token:job@gitlab.com/example/app.git", gitlab + ".git"],
  ["ssh://git@bitbucket.org/example/app.git", bitbucket + ".git"],
  ["git@bitbucket.org:example/app.git", "http://bitbucket.org/example/app"],
  ["http://user@BITBUCKET.ORG/example/app.git", bitbucket],
  ["https://user@bitbucket.org/example/app.git", bitbucket + ".git"],
  [
    "git@ssh.dev.azure.com:v3/example/My%20Project/app",
    "https://dev.azure.com/example/My%20Project/_git/app",
  ],
  ["git@ssh.dev.azure.com:v3/example/project/app", azure],
  ["https://example@dev.azure.com/example/project/_git/app", azure],
])("checkout remote %s matches a report from %s", async (remote, source) => {
  await using checkout = await trivyCheckout(remote);
  const prepare = (url: string) =>
    checkout.prepareNormalized(normalize(repositoryReport(".", url)));
  expect((await prepare(source)).preview.findings).toHaveLength(1);
  await expect(prepare(source.replace("app", "other"))).rejects.toThrow(
    mismatch,
  );
});

test("invalid HTTPS logins cannot match by dropping the login", async () => {
  await using checkout = await trivyCheckout(gitlab);
  for (const user of ["job%0a", "job%00"]) {
    checkout.git(
      "remote",
      "set-url",
      "origin",
      `https://${user}@gitlab.com/example/app.git`,
    );
    await expect(
      checkout.fromFile(repositoryReport(".", gitlab)),
    ).rejects.toThrow(mismatch);
  }
});

test("Azure SSH checkout matching preserves the path Git sends", async () => {
  const ssh = "ssh://git@ssh.dev.azure.com/v3/example/";
  await using checkout = await trivyCheckout(ssh + "project/app");
  const prepare = () => checkout.fromFile(repositoryReport(".", azure));
  expect((await prepare()).matchesRepositoryRemote).toBe(true);
  for (const remote of [
    ssh + "other/../project/app",
    ssh + "other/%2e%2e/project/app",
    ssh + "project/app.git",
    ssh + "project/app ",
    "git@ssh.dev.azure.com:v3/example/project/%61pp",
    "git@ssh.dev.azure.com:/v3/example/project/app",
    "ssh://other@ssh.dev.azure.com/v3/example/project/app",
    "ssh://git@ssh.dev.azure.com:2222/v3/example/project/app",
  ]) {
    checkout.git("remote", "set-url", "origin", remote);
    await expect(prepare()).rejects.toThrow(mismatch);
  }
});

test("a single-letter fetch host is a drive on Windows", async () => {
  await using checkout = await trivyCheckout("g:/srv/other.git");
  const prepare = () => checkout.fromFile(trivyReport());
  if (process.platform === "win32")
    expect((await prepare()).preview.findings).toHaveLength(1);
  else await expect(prepare()).rejects.toThrow(mismatch);
  checkout.git("remote", "set-url", "origin", "user@g:team/two");
  await expect(prepare()).rejects.toThrow(mismatch);
});

test("an unverified checkout can retain an unresolved transport when the host and path agree", async () => {
  await using checkout = await trivyCheckout("file:///local/fixture.git");
  const repository = join(checkout.root, "unpacked");
  await mkdir(repository);
  const anonymous = "ssh://r/team/project";
  for (const report of [
    repositoryReport(mixedScheme),
    repositoryReport("ssh://alice@r/team/project", anonymous),
  ]) {
    const { findings, read, excluded } = normalize(report);
    const stored = await checkout.prepareNormalized(
      { findings, read, excluded },
      { repository },
    );
    expect(stored.matchesRepositoryRemote).toBe(false);
    expect(stored.preview.findings).toEqual(findings);
    expect((await checkout.fromFile(report)).preview.findings).toEqual(
      findings,
    );
  }
  for (const artifact of [
    "ssh://alice@elsewhere.example/team/project",
    "ssh://alice@r/team/unrelated",
  ]) {
    const report = repositoryReport(artifact, anonymous);
    expect(() => normalizeTrivyFindings(report)).toThrow("--trivy-scan-root");
    await expect(checkout.fromFile(report)).rejects.toThrow(
      differentRepositories,
    );
  }
});
