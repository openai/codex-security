import { expect, test } from "bun:test";
import { writeFile } from "node:fs/promises";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import {
  normalizeTrivyFindings,
  readTrivyFindings,
} from "../src/trivy-findings.js";
import {
  trivyReport,
  trivyRepositoryReport as repositoryReport,
  trivyReportWithManyLocations,
  trivyReportWithTwoVersions,
} from "./support/trivy-import-fixtures.js";

function normalizeAtRoot(input: unknown) {
  return normalizeTrivyFindings(input, "cloud", ".");
}

const origin = trivyReport().Metadata.RepoURL;
const schemeLess = origin.replace("https://", "");

test("filesystem labels and uncorroborated repository targets require a scan root", () => {
  for (const report of [
    trivyReport(),
    repositoryReport(".", "r:org/repo"),
    repositoryReport(origin),
    repositoryReport(schemeLess),
    repositoryReport(
      "ssh://tenant-a@git.example.test:2222/org/project",
      "ssh://git.example.test:2222/org/project",
    ),
    repositoryReport(schemeLess, origin.replace("https:", "http:")),
    repositoryReport("./" + schemeLess, origin),
    repositoryReport(schemeLess + "-other", origin),
    { ...repositoryReport(origin, origin), ArtifactType: "filesystem" },
  ])
    expect(() => normalizeTrivyFindings(report)).toThrow("--trivy-scan-root");
});

test("an explicit root scopes an uncorroborated artifact without treating its label as a remote", () => {
  const row = normalizeTrivyFindings(
    repositoryReport(schemeLess),
    "local",
    "packages@v2/apps:web",
  ).findings[0]!;
  expect(row.evidence.packages![0]!.manifest_path).toBe(
    "packages@v2/apps:web/package-lock.json",
  );
  expect(row.evidence.source_data!["report"]).toMatchObject({
    ArtifactName: schemeLess,
  });
});

const host = "git.example.test";
const privateUrl = `https://${host}:08443/`;
const target = "team%20A/a%2520b/%FF/été 2";
const escaped = "team%20A/a%2520b/%FF/%C3%A9t%C3%A9%202";

test("corroborated repository targets infer a checkout scan and preserve the native spelling", () => {
  for (const [name, remote] of [
    [origin, origin + ".git"],
    [schemeLess, origin],
    ["ssh://git@git.1/org/project", "ssh://git@git.1/org/project"],
    [
      "https://github.com/example/%E2%84%AAit",
      "ssh://git@github.com/example/Kit.git",
    ],
    [privateUrl + target, privateUrl + escaped],
    [host + "/" + target, "https://" + host + "/" + escaped],
  ] as const) {
    const input = repositoryReport(name, remote);
    const { evidence } = normalizeTrivyFindings(input).findings[0]!;
    expect(evidence.packages![0]?.manifest_path).toBe("package-lock.json");
    expect(evidence.source_data!["report"]).toMatchObject({
      ArtifactName: name,
      Metadata: { RepoURL: remote },
    });
  }
  expect(() =>
    normalizeTrivyFindings(repositoryReport(origin, origin), "local", "nested"),
  ).toThrow("must be .");
});

test("a conflicting target cannot establish the scan root", () => {
  const url = "https://git.example.test/org/project";
  for (const [name, remote] of [
    [privateUrl + "%72epo/café", privateUrl + "repo/caf%C3%A9"],
    [privateUrl + "a%2f b/repo", privateUrl + "a/%20b/repo"],
    [privateUrl + "other/../repo name", privateUrl + "repo%20name"],
    [privateUrl + "repo name", privateUrl + "Repo%20name"],
    [origin.replace("https:", "HTTPS:"), origin],
    ["ssh://git@git.1/org/project", "git@git.1:org/project"],
    ["https://github.com/example/Kit", "ssh://git@github.com/example/Kit.git"],
    [url, "git@git.example.test:org/project.git"],
    [url, "https://git.example.test/org/Project"],
    [url, "https://other.example.test/org/project"],
    [url, "https://git.example.test:8443/org/project"],
  ] as const) {
    const report = repositoryReport(name, remote);
    expect(() => normalizeTrivyFindings(report)).toThrow("--trivy-scan-root");
  }
});

test("rejects unsafe scan directories before importing even a clean local report", () => {
  const report = { ...trivyReport(), Results: [] };
  for (const root of [
    "",
    "../web",
    "apps\\..\\web",
    "/apps/web",
    "C:\\apps",
    "C:apps",
    "\\\\host\\share",
    "https://example.invalid/repo",
    "git@example.invalid:repo",
    "a\0b",
  ])
    expect(() => normalizeTrivyFindings(report, "local", root)).toThrow(
      "--trivy-scan-root",
    );
});

function packageAt(
  root: string,
  Type: string,
  Target: string | undefined,
  PkgPath?: string,
) {
  const result = trivyReport().Results[0]!;
  const pkg = { ...result.Packages[0]!, FilePath: PkgPath };
  const vuln = { ...result.Vulnerabilities[0]!, PkgPath };
  return normalizeTrivyFindings(
    {
      ...trivyReport(),
      Results: [
        { ...result, Type, Target, Packages: [pkg], Vulnerabilities: [vuln] },
      ],
    },
    "local",
    root,
  ).findings[0]!;
}

test("whole-checkout and scoped scans resolve the same manifest and package occurrence", () => {
  const run = (prefix: string, root: string) =>
    packageAt(
      root,
      "npm",
      prefix + "package-lock.json",
      prefix + "vendor/package.json",
    );
  const directory = process.platform === "win32" ? "apps/web" : "apps\\web";
  const full = run(directory + "/", ".");
  const scoped = run("", "./apps\\web/");
  expect(scoped.source_finding_id).toBe(full.source_finding_id);
  expect(scoped.source_finding_id).not.toBe(
    run("", directory === "apps/web" ? "apps/api" : "apps/web")
      .source_finding_id,
  );
  expect(scoped.evidence.locations).toEqual(full.evidence.locations);
  expect(scoped.evidence).toMatchObject({
    packages: [{ manifest_path: `${directory}/package-lock.json` }],
    locations: [
      { path: `${directory}/package-lock.json`, line: null },
      { path: `${directory}/vendor/package.json`, line: 12 },
    ],
    source_data: {
      scanRoot: directory,
      result: { Target: "package-lock.json" },
      vulnerability: { PkgPath: "vendor/package.json" },
      package: { FilePath: "vendor/package.json" },
    },
  });
});

test("an aggregate result scopes its identified package without inventing a manifest", () => {
  const scoped = packageAt(
    "apps/web",
    "node-pkg",
    "Node.js",
    "vendor/package.json",
  );
  const whole = packageAt(
    ".",
    "node-pkg",
    "Node.js",
    "apps/web/vendor/package.json",
  );
  expect(scoped.source_finding_id).toBe(whole.source_finding_id);
  expect(scoped.evidence.packages![0]!.manifest_path).toBeNull();
  expect(scoped.evidence.locations).toEqual([
    { path: "apps/web/vendor/package.json", line: 12 },
  ]);

  for (const [type, target, path] of [
    ["node-pkg", "Node.js", undefined],
    ["npm", "../manifest", "/outside/package.json"],
    ["npm", undefined, undefined],
  ] as const) {
    const web = packageAt("apps/web", type, target, path);
    expect(web.evidence.locations).toEqual([]);
    expect(web.source_finding_id).not.toBe(
      packageAt("apps/api", type, target, path).source_finding_id,
    );
  }
});

test("retains the native vulnerability and only its package declarations and scan context", () => {
  const report = trivyReport();
  const result = report.Results[0]!;
  const pkg = result.Packages[0]!;
  const vulnerability = result.Vulnerabilities[0]!;
  pkg.Locations.push({ StartLine: 42, EndLine: 45 });
  vulnerability.VendorIDs.push(vulnerability.VulnerabilityID);
  const selected = structuredClone({ pkg, vulnerability });
  const input = {
    ...report,
    ArtifactName: { label: "unrelated" },
    ArtifactID: "artifact-1",
    Trivy: { ...report.Trivy, Cache: "unrelated" },
    Metadata: {
      ...report.Metadata,
      CommitMsg: "unrelated",
      Author: "unrelated",
    },
    Results: [
      {
        ...result,
        Packages: [
          {
            Name: "unrelated",
            Version: "1",
            ID: "other",
            Locations: [{ StartLine: 2 }],
          },
          { ...pkg, DependsOn: ["unrelated"] },
        ],
      },
    ],
  };
  const before = structuredClone(input);
  const { evidence } = normalizeAtRoot(input).findings[0]!;
  expect(input).toEqual(before);
  expect(evidence).toMatchObject({
    title: vulnerability.Title,
    description: vulnerability.Description,
    severity: "high",
    url: vulnerability.PrimaryURL,
    advisory_ids: ["CVE-2099-0001", "GHSA-2345-6789-cfgh"],
    packages: [
      {
        name: pkg.Name,
        ecosystem: "npm",
        manifest_path: result.Target,
        installed_version: "1.0.0",
        fixed_versions: ["1.0.1", "2.0.3"],
      },
    ],
    locations: [
      { path: result.Target, line: 12 },
      { path: result.Target, line: 42 },
    ],
    branch: "main",
    code_revision: null,
    source_scan_id: report.ReportID,
  });
  expect(evidence.details).toBeUndefined();
  vulnerability.Status = "affected";
  pkg.Locations.length = 0;
  const { Results: _groups, ArtifactName: _name, ...header } = report;
  expect(evidence.source_data).toEqual({
    scanRoot: ".",
    report: { ...header, ArtifactID: "artifact-1" },
    result: { Class: "lang-pkgs", Type: "npm", Target: "package-lock.json" },
    package: selected.pkg,
    vulnerability: selected.vulnerability,
  });
});

test("filesystem scans without inventory or Git metadata do not invent lines, versions or revisions", () => {
  const report = {
    SchemaVersion: 2,
    ArtifactType: "filesystem",
    ArtifactName: "scan-root",
    Results: [
      {
        Class: "lang-pkgs",
        Type: "npm",
        Target: "app\\package-lock.json",
        Vulnerabilities: [
          { VulnerabilityID: "CVE-2099-0001", PkgName: "example" },
        ],
      },
    ],
  };
  const { evidence } = normalizeAtRoot(report).findings[0]!;
  expect(evidence).toMatchObject({
    title: "CVE-2099-0001 in example",
    severity: "unknown",
    source_data: { report: { ArtifactName: report.ArtifactName } },
    branch: null,
    code_revision: null,
    source_scan_id: null,
    packages: [
      {
        installed_version: null,
        fixed_versions: [],
        manifest_path: "app\\package-lock.json",
      },
    ],
    locations: [{ path: "app\\package-lock.json", line: null }],
  });
});

function normalizeResult(result: unknown) {
  return normalizeAtRoot({ ...trivyReport(), Results: [result] });
}

test("a later PURL enriches the ecosystem without changing a Poetry occurrence's identity", () => {
  const result = trivyReport().Results[0]!;
  const run = (PkgIdentifier?: { PURL: string }) =>
    normalizeResult({
      ...result,
      Type: "poetry",
      Target: "poetry.lock",
      Vulnerabilities: [
        {
          VulnerabilityID: "CVE-2099-0001",
          PkgName: "example",
          PkgIdentifier,
        },
      ],
    }).findings[0]!;
  const before = run();
  const after = run({ PURL: "pkg:pypi/example@1.0.0" });
  expect(before.evidence.packages![0]!.ecosystem).toBe("poetry");
  expect(after.evidence.packages![0]!.ecosystem).toBe("pypi");
  expect(after.source_finding_id).toBe(before.source_finding_id);
  expect(after.evidence.source_data?.["result"]).toMatchObject({
    Type: "poetry",
  });
});

test("manifests, analyzers, names, advisories and concrete package paths distinguish occurrences regardless of order", () => {
  const report = trivyReport();
  const result = report.Results[0]!;
  const vuln = result.Vulnerabilities[0]!;
  const results = [
    { ...result, Target: "apps/web/package-lock.json" },
    { ...result, Target: "apps\\web/package-lock.json" },
    { ...result, Type: "yarn" },
    {
      ...result,
      Vulnerabilities: [
        vuln,
        { ...vuln, PkgName: "other" },
        { ...vuln, VulnerabilityID: "CVE-2099-0002" },
        { ...vuln, PkgPath: "a/package.json" },
        { ...vuln, PkgPath: "a\\package.json" },
      ],
    },
  ];
  const run = () => normalizeAtRoot({ ...report, Results: results });
  const first = run();
  expect(first.excluded).toEqual([]);
  const ids = first.findings.map((finding) => finding.source_finding_id);
  expect(new Set(ids).size).toBe(8);
  expect(first.findings[1]!.evidence).toMatchObject({
    packages: [{ manifest_path: "apps\\web/package-lock.json" }],
    locations: [{ path: "apps\\web/package-lock.json", line: 12 }],
    source_data: { result: { Target: "apps\\web/package-lock.json" } },
  });
  results.reverse();
  for (const group of results) group.Vulnerabilities.reverse();
  expect(run().findings.map((finding) => finding.source_finding_id)).toEqual(
    ids.reverse(),
  );
});

test("affected versions of a package in one lockfile share a finding that keeps each of them", () => {
  const [single] = normalizeAtRoot(trivyReport()).findings;
  const report = trivyReportWithTwoVersions();
  const result = report.Results[0]!;
  const [vuln, second] = result.Vulnerabilities;
  result.Vulnerabilities.push({ ...vuln!, VulnerabilityID: "CVE-2099-0002" });
  const output = normalizeAtRoot(report);
  expect(output.read).toBe(3);
  expect(output.excluded).toEqual([]);
  expect(output.findings).toHaveLength(2);
  const [finding] = output.findings;
  // Upgrading one of the versions updates the same occurrence.
  expect(finding!.source_finding_id).toBe(single!.source_finding_id);
  expect(finding!.evidence).toMatchObject({
    packages: [{ installed_version: "1.0.0" }, { installed_version: "2.0.0" }],
    locations: [
      { path: "package-lock.json", line: 12 },
      { path: "package-lock.json", line: 40 },
    ],
    source_data: {
      vulnerability: vuln,
      package: result.Packages[0],
      additional_matches: [
        { vulnerability: second, package: result.Packages[1] },
      ],
    },
  });
  const other = output.findings[1]!.evidence;
  expect(other.source_data).not.toHaveProperty("additional_matches");
  // Editing a finding must not change another advisory on the same package.
  expect(other.locations![0]).not.toBe(finding!.evidence.locations![0]);
  expect(other.source_data!["package"]).not.toBe(
    finding!.evidence.source_data!["package"],
  );

  result.Vulnerabilities.reverse();
  result.Packages.reverse();
  expect(normalizeAtRoot(report).findings).toEqual(output.findings.reverse());

  second!.Severity = "CRITICAL";
  const { evidence } = normalizeAtRoot(report).findings[1]!;
  expect(evidence).toMatchObject({
    severity: "critical",
    packages: [{ installed_version: "2.0.0" }, { installed_version: "1.0.0" }],
  });
});

test("repeated Trivy matches preserve invalid positions, severity and per-result inventory", () => {
  const report = trivyReport();
  const result = report.Results[0]!;
  const row = { ...result.Vulnerabilities[0]!, Custom: null };
  const invalid = { ...row, Custom: Infinity };
  const critical = { ...row, Severity: "CRITICAL" };
  const other = structuredClone(result);
  other.Packages[0]!.Locations = [{ StartLine: 40, EndLine: 45 }];
  other.Vulnerabilities = [row];
  result.Vulnerabilities = [row, invalid, critical, { ...row }, invalid];
  report.Results.push(other);
  const { read, findings, excluded } = normalizeAtRoot(report);
  expect(read).toBe(6);
  expect(excluded.map(({ position }) => position)).toEqual([2, 5]);
  expect(findings).toHaveLength(1);
  const { evidence } = findings[0]!;
  expect(evidence.severity).toBe("critical");
  expect(evidence.locations?.map(({ line }) => line)).toEqual([12, 40]);
  expect(evidence.source_data?.["additional_matches"]).toHaveLength(2);
});

test("an invalid version is excluded alone and an oversized Cloud finding reports each source row", () => {
  const report = trivyReportWithTwoVersions();
  const [vuln, second] = report.Results[0]!.Vulnerabilities;
  vuln!.PrimaryURL = "https://user@example.invalid/advisory";
  const output = normalizeAtRoot(report);
  expect(output.findings).toHaveLength(1);
  expect(output.findings[0]!.evidence.packages).toMatchObject([
    { installed_version: "2.0.0" },
  ]);
  expect(output.excluded.map(({ position }) => position)).toEqual([1]);

  // Each row fits in the Cloud limit, but both together do not.
  vuln!.PrimaryURL = second!.PrimaryURL;
  for (const row of [vuln!, second!])
    Object.assign(row, { Custom: "x".repeat(150 * 1024) });
  const cloud = normalizeAtRoot(report);
  expect(cloud.findings).toEqual([]);
  expect(cloud.excluded).toMatchObject([
    { position: 1, reason: expect.stringContaining("256 KiB") },
    { position: 2, reason: expect.stringContaining("256 KiB") },
  ]);
  const local = normalizeTrivyFindings(report, "local", ".");
  expect(local.excluded).toEqual([]);
  expect(local.findings[0]!.evidence.packages).toHaveLength(2);
});

test("Cloud counts distinct native matches once and keeps validating rows after overflow", () => {
  const report = trivyReport();
  const result = report.Results[0]!;
  const [vuln] = result.Vulnerabilities;
  const large = { ...vuln!, Custom: "x".repeat(150 * 1024) };
  result.Vulnerabilities = [large];
  const other = structuredClone(result);
  report.Results.push(other);
  // The same match in another result with identical inventory fits once.
  const single = normalizeAtRoot(report);
  expect(single.excluded).toEqual([]);
  expect(single.findings).toHaveLength(1);
  expect(single.findings[0]!.evidence.source_data).not.toHaveProperty(
    "additional_matches",
  );

  other.Vulnerabilities.push(
    { ...large, Fingerprint: "different" },
    { ...vuln!, PrimaryURL: "https://user@example.invalid/advisory" },
    { ...vuln!, VulnerabilityID: "CVE-2099-0002" },
    { ...vuln!, Severity: "CRITICAL" },
  );
  const cloud = normalizeAtRoot(report);
  expect(cloud.read).toBe(6);
  expect(cloud.findings).toHaveLength(1);
  expect(cloud.findings[0]!.evidence.advisory_ids).toContain("CVE-2099-0002");
  const oversized = expect.stringContaining("256 KiB");
  expect(cloud.excluded).toMatchObject([
    { position: 1, reason: oversized },
    { position: 2, reason: oversized },
    { position: 3, reason: oversized },
    { position: 4, reason: expect.stringMatching(/credential/i) },
    { position: 6, reason: oversized },
  ]);
});

test("language labels have no location while binary targets identify a file", () => {
  for (const [type, label] of [
    ["node-pkg", "Node.js"],
    ["python-pkg", "Python"],
    ["conda-pkg", "Conda"],
    ["gemspec", "Ruby"],
    ["jar", "Java"],
    ["kubernetes", "Kubernetes"],
  ] as const) {
    const { evidence } = packageAt(".", type, label);
    expect(evidence.packages![0]!.manifest_path).toBeNull();
    expect(evidence.locations).toBeEmpty();
  }
  for (const type of ["gobinary", "rustbinary", "jar", "javascript"]) {
    const { evidence } = packageAt("apps/web", type, "bin/service");
    expect(evidence.packages![0]!.manifest_path).toBeNull();
    expect(evidence.locations).toEqual([
      { path: "apps/web/bin/service", line: null },
    ]);
  }
});

test("keeps ambiguous Java package paths in the original evidence", () => {
  const result = trivyReport().Results[0]!;
  const paths = [
    "service.war/lib/dep.jar",
    "lib/dep.jar",
    "service.war/lib/dep.par",
    "service.war/lib/dep.JAR",
  ];
  const { findings, excluded } = normalizeResult({
    ...result,
    Type: "jar",
    Target: "Java",
    Vulnerabilities: paths.map((PkgPath) => ({
      ...result.Vulnerabilities[0]!,
      PkgPath,
    })),
  });
  expect(excluded).toEqual([]);
  expect(findings.map(({ evidence }) => evidence.locations)).toEqual([
    [],
    ...paths.slice(1).map((path) => [{ path, line: null }]),
  ]);
  expect(findings[0]!.evidence.source_data?.["vulnerability"]).toMatchObject({
    PkgPath: paths[0],
  });
});

test("declaration ranges come from an unambiguous package at the reported path", () => {
  const result = trivyReport().Results[0]!;
  const vuln = result.Vulnerabilities[0]!;
  const pkg = result.Packages[0]!;
  const selected = { ...pkg, FilePath: "a/package.json" };
  const other = {
    ...pkg,
    FilePath: "a\\package.json",
    Locations: [{ StartLine: 24, EndLine: 28 }],
  };
  const group = {
    ...result,
    Packages: [other, selected],
    Vulnerabilities: [{ ...vuln, PkgPath: selected.FilePath }],
  };
  const run = () => normalizeResult(group).findings[0]!.evidence;
  expect(run().locations).toEqual([
    { path: result.Target, line: null },
    { path: selected.FilePath, line: 12 },
  ]);
  group.Packages.push({ ...other, FilePath: selected.FilePath });
  expect(run().locations![1]!.line).toBeNull();
  expect(run().source_data?.["package"]).toBeUndefined();
});

test("only ID-less detections use a unique name/version match from inventory", () => {
  const result = trivyReport().Results[0]!;
  const pkg = result.Packages[0]!;
  const vuln = result.Vulnerabilities[0]!;
  const sparse = {
    VulnerabilityID: vuln.VulnerabilityID,
    PkgName: pkg.Name,
    InstalledVersion: pkg.Version,
  };
  Object.assign(pkg.Identifier, { BOMRef: "component-A" });
  const line = (value: unknown, packages = [pkg]) =>
    normalizeResult({ ...result, Packages: packages, Vulnerabilities: [value] })
      .findings[0]!.evidence.locations![0]!.line;
  expect(line(sparse)).toBe(12);
  const withRef = {
    ...sparse,
    InstalledVersion: undefined,
    PkgIdentifier: { BOMRef: "component-A" },
  };
  expect(line(withRef)).toBe(12);
  expect(line({ ...vuln, PkgIdentifier: { BOMRef: "another" } })).toBeNull();
  expect(
    line(sparse, [
      pkg,
      { ...pkg, ID: "other", Identifier: { ...pkg.Identifier, UID: "other" } },
    ]),
  ).toBeNull();
  expect(line({ ...sparse, PkgID: "unknown-id" })).toBeNull();
  expect(
    line({ ...sparse, PkgIdentifier: { PURL: pkg.Identifier.PURL } }),
  ).toBe(12);
  expect(
    line({ ...sparse, PkgIdentifier: { PURL: "pkg:npm/other@1.0.0" } }),
  ).toBeNull();
  expect(
    line({ ...vuln, PkgIdentifier: { UID: "conflicting-uid" } }),
  ).toBeNull();
  expect(line({ ...vuln, PkgID: "conflicting-id" })).toBeNull();
});

test("conflicting package names or installed versions suppress enrichment even with matching IDs", () => {
  const result = trivyReport().Results[0]!;
  const pkg = result.Packages[0]!;
  for (const mismatch of [{ Name: "unrelated" }, { Version: "9.0.0" }]) {
    const output = normalizeResult({
      ...result,
      Packages: [{ ...pkg, ...mismatch }],
    });
    expect(output.excluded).toEqual([]);
    const { evidence } = output.findings[0]!;
    expect(evidence.locations).toEqual([{ path: result.Target, line: null }]);
    expect(evidence.source_data?.["package"]).toBeUndefined();
    expect(evidence.packages![0]!.installed_version).toBe(pkg.Version);
  }
});

test("unsafe paths survive only in native evidence", () => {
  for (const path of [
    "/work/manifest",
    "C:\\work\\manifest",
    "\\\\host\\share\\manifest",
    "../manifest",
    "https://example.invalid/file",
  ]) {
    const { evidence } = packageAt(".", "npm", path, path);
    expect(evidence.locations).toEqual([]);
    expect(evidence.packages![0]!.manifest_path).toBeNull();
    expect(evidence.source_data?.["result"]).toMatchObject({ Target: path });
  }
});

test("clean native reports differ from unsupported, mixed and malformed findings", () => {
  const report = trivyReport();
  const { Results: groups, ...header } = report;
  const result = groups[0]!;
  for (const Results of [
    undefined,
    [],
    [{ ...result, Vulnerabilities: undefined }],
  ])
    expect(normalizeAtRoot({ ...report, Results })).toEqual({
      read: 0,
      report: header,
      excluded: [],
      findings: [],
    });
  const secret = {
    Class: "secret",
    Secrets: [{ Match: "excluded-secret-evidence" }],
  };
  const mixed = normalizeAtRoot({
    ...report,
    Results: [
      secret,
      result,
      { Class: "os-pkgs", Vulnerabilities: result.Vulnerabilities },
      { Class: "config" },
      { Class: "license" },
      {
        ...result,
        Vulnerabilities: [{}],
        ExperimentalModifiedFindings: [{ Finding: "excluded-modification" }],
      },
    ],
  });
  expect(mixed.read).toBe(7);
  expect(mixed.findings).toHaveLength(1);
  expect(mixed.excluded.map(({ position }) => position)).toEqual([
    1, 3, 4, 5, 6, 7,
  ]);
  expect(JSON.stringify(mixed)).not.toContain("excluded-secret-evidence");
  expect(JSON.stringify(mixed)).not.toContain("excluded-modification");
  expect(() =>
    normalizeResult({ ...result, Target: { path: "manifest" } }),
  ).toThrow("Target must be text");
  expect(() =>
    normalizeAtRoot({ ...report, ArtifactType: "container_image" }),
  ).toThrow(/repository and filesystem/);
  expect(() => normalizeAtRoot({ ...report, SchemaVersion: 1 })).toThrow(
    /SchemaVersion 2/,
  );
  expect(() => normalizeAtRoot({ version: "2.1.0", runs: [] })).toThrow(
    /SchemaVersion 2/,
  );
});

test("credential-bearing targets and remotes reject even a clean report", () => {
  const report = { ...trivyReport(), Results: [] };
  for (const source of [
    "https://synthetic-user@example.invalid/repo",
    "http:///example\\scanner:fixture@example.invalid/repo",
    "ssh://git:fixture@example.invalid/repo",
    "git://fixture@example.invalid/repo",
    "https://example.invalid/repo?token=fixture",
    "ssh://git@github.com/example/project?",
    "fixture@example.invalid/repo",
    "example:fixture@example.invalid:443/repo",
    ".fixture@example.invalid/repo",
    "\\fixture@example.invalid/repo",
  ]) {
    expect(() => normalizeAtRoot({ ...report, ArtifactName: source })).toThrow(
      "without credentials",
    );
    expect(() =>
      normalizeAtRoot({ ...report, Metadata: { RepoURL: source } }),
    ).toThrow("without credentials");
  }
  for (const ArtifactName of [
    "/checkout/team@local/repo",
    "apps/team@local/repo",
    "\\\\server\\builds@nightly\\checkout",
    "git@example.invalid:group/repo",
  ]) {
    expect(
      normalizeAtRoot({ ...report, ArtifactName, Results: [] }).report,
    ).toHaveProperty("ArtifactName", ArtifactName);
  }
});

test("a scoped gzip report preserves native bytes locally and limits projected evidence for Cloud", async () => {
  await using directory = await scopedTemporaryDirectory("trivy-import-");
  const path = join(directory.path, "report.json");
  const report = trivyReportWithManyLocations();
  const custom = "x".repeat(256 * 1024);
  Object.assign(report.Results[0]!.Vulnerabilities[0]!, { Custom: custom });
  const repeated = report.Results[1]!;
  const pkg = repeated.Packages[0]!;
  Object.assign(pkg, { FilePath: "vendor/package.json" });
  Object.assign(repeated.Vulnerabilities[0]!, {
    PkgPath: "vendor/package.json",
  });
  const ranges = pkg.Locations;
  const expected = [
    { path: "apps/web/workspace/package-lock.json", line: null },
    ...ranges.map(({ StartLine }) => ({
      path: "apps/web/vendor/package.json",
      line: StartLine,
    })),
  ];
  ranges.unshift(
    { StartLine: 0, EndLine: 1 },
    { StartLine: 3.5, EndLine: 4 },
    ranges[0]!,
  );
  await writeFile(path, gzipSync(JSON.stringify(report)));
  await expect(readTrivyFindings(path)).rejects.toThrow("--trivy-scan-root");
  const local = await readTrivyFindings(path, "local", "apps/web");
  expect(local.excluded).toEqual([]);
  expect(local.findings[0]).toMatchObject({
    source_finding_id:
      "trivy:221b79d036ff30b9833a64fe6f90ebe83b4c6d030bafb405590e9e684650e023",
    evidence: {
      locations: [{ path: "apps/web/package-lock.json", line: 12 }],
      source_data: { vulnerability: { Custom: custom } },
    },
  });
  expect(local.findings[1]!.evidence.locations).toEqual(expected);
  const cloud = await readTrivyFindings(path, "cloud", "apps/web");
  expect(cloud.excluded).toMatchObject([
    { position: 1, reason: expect.stringContaining("256 KiB") },
  ]);
  const [selected] = cloud.findings;
  expect(selected!.source_finding_id).toBe(
    local.findings[1]!.source_finding_id,
  );
  expect(selected!.evidence.locations).toEqual(expected.slice(0, 100));
  expect(selected!.evidence.source_data?.["package"]).toMatchObject({
    Locations: ranges,
  });
});
