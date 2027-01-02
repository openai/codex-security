export function trivyRepositoryHeader(RepoURL: string) {
  return {
    SchemaVersion: 2,
    ArtifactType: "repository",
    Metadata: { RepoURL },
  };
}

export function trivyReport() {
  const name = "@example/package";
  const version = "1.0.0";
  const id = `${name}@${version}`;
  const identifier = {
    PURL: "pkg:npm/%40example/package@1.0.0",
    UID: "123456789abcdef0",
  };
  return {
    SchemaVersion: 2,
    Trivy: { Version: "0.76.1" },
    ReportID: "00000000-0000-7000-8000-000000000001",
    CreatedAt: "2026-01-01T00:00:00Z",
    ArtifactName: ".",
    ArtifactType: "repository",
    Metadata: {
      RepoURL: "https://github.com/example/project",
      Branch: "main",
      Commit: "a".repeat(40),
    },
    Results: [
      {
        Target: "package-lock.json",
        Class: "lang-pkgs",
        Type: "npm",
        Packages: [
          {
            ID: id,
            Name: name,
            Version: version,
            Identifier: { ...identifier },
            Relationship: "indirect",
            Locations: [{ StartLine: 12, EndLine: 17 }],
          },
        ],
        Vulnerabilities: [
          {
            VulnerabilityID: "CVE-2099-0001",
            VendorIDs: ["GHSA-2345-6789-cfgh"],
            PkgName: name,
            PkgID: id,
            PkgIdentifier: { ...identifier },
            InstalledVersion: version,
            FixedVersion: "1.0.1, 2.0.3",
            Status: "fixed",
            Fingerprint: `sha256:${"b".repeat(64)}`,
            Title: "Synthetic dependency vulnerability",
            Description: "A vulnerable version was detected.",
            Severity: "HIGH",
            SeveritySource: "ghsa",
            PrimaryURL: "https://example.invalid/advisories/CVE-2099-0001",
            References: [
              "https://example.invalid/advisories/GHSA-2345-6789-cfgh",
            ],
            CweIDs: ["CWE-79"],
          },
        ],
      },
    ],
  };
}

export function trivyRepositoryReport(ArtifactName: string, RepoURL?: string) {
  return { ...trivyReport(), ArtifactName, Metadata: { RepoURL } };
}

export function trivyReportWithManyLocations() {
  const report = trivyReport();
  const repeated = structuredClone(report.Results[0]!);
  repeated.Target = "workspace/package-lock.json";
  repeated.Packages[0]!.Locations = Array.from({ length: 101 }, (_, i) => ({
    StartLine: i * 5 + 1,
    EndLine: i * 5 + 4,
  }));
  report.Results.push(repeated);
  return report;
}

export function trivyReportWithTwoVersions() {
  const report = trivyReport();
  const result = report.Results[0]!;
  const [vuln] = result.Vulnerabilities;
  const [pkg] = result.Packages;
  const PkgID = "@example/package@2.0.0";
  const identifier = { PURL: "pkg:npm/%40example/package@2.0.0", UID: "2" };
  result.Vulnerabilities.push({
    ...vuln!,
    PkgID,
    PkgIdentifier: identifier,
    InstalledVersion: "2.0.0",
  });
  result.Packages.push({
    ...pkg!,
    ID: PkgID,
    Version: "2.0.0",
    Identifier: identifier,
    Locations: [{ StartLine: 40, EndLine: 45 }],
  });
  return report;
}
