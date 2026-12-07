import { projectPersistedFinding } from "./support/stored-finding.js";
import { expect, test } from "bun:test";
import { normalizeBlackDuckFindings } from "../src/blackduck-findings.js";
import {
  blackDuckOccurrenceId,
  blackDuckBomReport,
  blackDuckBomRow,
} from "./support/blackduck-import-fixtures.js";

const repository = "https://vcs.example.test/team/application";

const normalize = (input: unknown) =>
  normalizeBlackDuckFindings(input, repository);

test("retains the complete BOM row, project version and caller's repository, not a fix or assessment", () => {
  const row = {
    ...blackDuckBomRow(),
    ignored: true,
    packageUrl: "pkg:maven/example/library@1.0",
    license: { licenseDisplay: "Example license" },
    vulnerabilityWithRemediation: {
      ...blackDuckBomRow().vulnerabilityWithRemediation,
      remediationStatus: "REMEDIATION_COMPLETE",
      description: "Vendor description",
      cweId: "CWE-79",
      relatedVulnerability:
        "https://scanner.example.test/api/vulnerabilities/CVE%2D2099-1000",
      vulnerabilityUpdatedDate: "2026-01-01T00:00:00Z",
      extension: { values: [42] },
    },
  };
  const input = {
    ...blackDuckBomReport([row, blackDuckBomRow("BDSA-2099-0002")]),
    appliedFilters: ["ignored:true"],
  };
  input._meta.href += "?offset=0&limit=250";
  const original = structuredClone(row);
  const result = normalize(input);
  expect(result.excluded).toEqual([]);
  const evidence = result.findings[0]!.evidence;
  expect(evidence).toMatchObject({
    title: "BDSA-2099-0001 in Example Library",
    severity: "high",
    description: "Vendor description",
    advisory_ids: [
      "BDSA-2099-0001",
      row.vulnerabilityWithRemediation.relatedVulnerability,
    ],
    packages: [
      {
        name: "example:library",
        ecosystem: "maven",
        installed_version: "1.0",
        fixed_versions: [],
        manifest_path: null,
      },
    ],
    locations: [],
    source_updated_at: null,
  });
  expect(evidence.source_data).toEqual({
    format: "blackduck-bom-6",
    sourceRepositoryUrl: repository,
    projectVersionUrl:
      "https://scanner.example.test/api/projects/project-a/versions/release-a",
    row: original,
  });
  expect(evidence.details).toBeUndefined();
  row.vulnerabilityWithRemediation.extension.values.push(99);
  expect(evidence.source_data?.["row"]).toEqual(original);
});

test("replay keeps native occurrence identity when package coordinates and advisory aliases change", () => {
  const row = blackDuckBomRow();
  const original = normalize([row]).findings[0]!;
  expect(original.source_finding_id).toBe(blackDuckOccurrenceId);
  expect(original.evidence.packages).toMatchObject([
    { name: "example:library", ecosystem: "maven", installed_version: "1.0" },
  ]);
  const updated = {
    ...row,
    componentName: "Renamed library",
    componentVersionOriginName: "npmjs",
    componentVersionOriginId: "@example/library/2.0",
    vulnerabilityWithRemediation: {
      ...row.vulnerabilityWithRemediation,
      relatedVulnerability: row.vulnerabilityWithRemediation.vulnerabilityName,
    },
  };
  const replay = normalize([updated]).findings[0]!;
  expect(replay.source_finding_id).toBe(original.source_finding_id);
  expect(replay.evidence.advisory_ids).toEqual(["BDSA-2099-0001"]);
  expect(replay.evidence.packages).toMatchObject([
    { name: "@example/library", ecosystem: "npm", installed_version: "2.0" },
  ]);
  for (const scope of ["%40example", "@example"]) {
    const purl = {
      ...updated,
      packageUrl: `pkg:npm/${scope}/other@3.0?tag=preview#dist`,
    };
    expect(normalize([purl]).findings[0]!.evidence.packages).toMatchObject([
      { name: "@example/other", ecosystem: "npm", installed_version: "3.0" },
    ]);
  }
  const opaque = {
    ...updated,
    componentVersionOriginName: "custom",
    componentVersionOriginId: "opaque",
  };
  const finding = normalize([opaque]).findings[0]!;
  expect(finding.source_finding_id).toBe(original.source_finding_id);
  expect(finding.evidence.packages).toEqual([]);
  expect(finding.evidence.source_data?.["row"]).toEqual(opaque);
});

test("keeps GitHub package coordinates separate from the repository that was scanned", () => {
  const row = {
    ...blackDuckBomRow(),
    componentVersionOriginName: "github",
    componentVersionOriginId: "LibraryOrg/Library/v1.0",
    packageUrl: "pkg:github/LibraryOrg/Library@release%2Fv1.0",
  };
  const current = normalize([row]);
  expect(current.excluded).toEqual([]);
  expect(current.findings[0]).toMatchObject({
    evidence: {
      packages: [
        {
          ecosystem: "github",
          name: "libraryorg/library",
          installed_version: "release/v1.0",
        },
      ],
      source_data: { sourceRepositoryUrl: repository, row },
    },
  });
  row.packageUrl = "pkg:github/LibraryOrg/Library@" + "v".repeat(513);
  expect(normalize([row]).findings[0]?.evidence).toMatchObject({
    packages: [],
    source_data: { row },
  });
});

test("uses the full generic package path and keeps the origin fallback for an invalid namespace", () => {
  const row = blackDuckBomRow();
  const packages = (packageUrl: string) =>
    normalize([{ ...row, packageUrl }]).findings[0]!.evidence.packages;
  expect(packages("pkg:generic/tools/example/library@2.0")).toMatchObject([
    {
      name: "tools/example/library",
      ecosystem: "generic",
      installed_version: "2.0",
    },
  ]);
  const oversized = {
    ...row,
    packageUrl: "pkg:github/example/" + "x".repeat(513) + "@1.2.3",
  };
  const local = normalizeBlackDuckFindings([oversized], repository, "local")
    .findings[0]!;
  expect(local.evidence.packages?.[0]?.ecosystem).toBe("github");
  const cloud = normalize([oversized]).findings[0]!;
  expect(cloud.evidence.packages).toMatchObject([
    { name: "example:library", ecosystem: "maven", installed_version: "1.0" },
  ]);
  expect(projectPersistedFinding("blackduck", local).findings).toEqual([cloud]);
  for (const invalid of [
    "pkg:npm/unscoped/library@2.0",
    "pkg:maven/extra/group/library@2.0",
    "pkg:pypi/extra/library@2.0",
    "pkg:pypi/extra%2Flibrary@2.0",
    "pkg:composer/library@2.0",
  ])
    expect(packages(invalid)).toMatchObject([
      { name: "example:library", ecosystem: "maven", installed_version: "1.0" },
    ]);
});

test("uses the matching native coordinate for a versionless package URL", () => {
  const row = { ...blackDuckBomRow(), componentVersionName: "display label" };
  const packages = (packageUrl: string) =>
    normalize([{ ...row, packageUrl }]).findings[0]!.evidence.packages;
  expect(packages("pkg:maven/example/library")).toMatchObject([
    { name: "example:library", installed_version: "1.0" },
  ]);
  expect(packages("pkg:maven/another/library")).toMatchObject([
    { name: "another:library", installed_version: "display label" },
  ]);
});

test("only a complete project-version collection can establish an empty selection", () => {
  const empty = blackDuckBomReport([]);
  expect(normalize(empty)).toEqual({
    read: 0,
    findings: [],
    excluded: [],
  });
  for (const totalCount of [5, "0", undefined])
    expect(() => normalize({ ...empty, totalCount })).toThrow(/totalCount/);
  expect(() => normalize([])).toThrow(/empty Black Duck selection/i);
  expect(() => normalize({ items: [], totalCount: 0 })).toThrow(
    /collection _meta/,
  );
  expect(() =>
    normalize({
      ...empty,
      _meta: { href: empty._meta.href + "?offset=0&offset=3" },
    }),
  ).toThrow(/page/);
  for (const rel of ["next", "prev"])
    expect(() =>
      normalize({
        ...empty,
        _meta: {
          ...empty._meta,
          links: [{ rel, href: "https://elsewhere.example.test/page" }],
        },
      }),
    ).toThrow(/page/);
  expect(() =>
    normalize({
      ...empty,
      _meta: {
        href: empty._meta.href.replace(
          "vulnerable-bom-components",
          "components",
        ),
      },
    }),
  ).toThrow(/vulnerable-bom-components/);
});

test("selected array replay keeps distinct advisories, origins and sources; evidence edits keep identity", () => {
  const first = blackDuckBomRow();
  const second = blackDuckBomRow("BDSA-2099-0002");
  const alternateSource = {
    ...first,
    vulnerabilityWithRemediation: {
      ...first.vulnerabilityWithRemediation,
      source: "NVD",
    },
  };
  const alternateOrigin = blackDuckBomRow();
  alternateOrigin._meta.links[0]!.href =
    alternateOrigin._meta.links[0]!.href.replace("origin-a", "origin-b");
  const rows = [first, second, alternateSource, alternateOrigin];
  const result = normalize(blackDuckBomReport(rows));
  const ids = result.findings.map((finding) => finding.source_finding_id);
  expect(new Set(ids).size).toBe(4);
  first.vulnerabilityWithRemediation.severity = "LOW";
  first.vulnerabilityWithRemediation.remediationStatus = "IGNORED";
  const selection = normalize(rows.toReversed());
  expect(
    selection.findings.map((finding) => finding.source_finding_id),
  ).toEqual(ids.toReversed());
  expect(
    selection.findings.map(({ evidence }) => evidence.source_data?.["row"]),
  ).toEqual(rows.toReversed());
  expect(selection.findings.at(-1)!.evidence.severity).toBe("low");
  const duplicated = normalize([first, second, first]);
  expect(duplicated.findings).toHaveLength(1);
  expect(() => normalize(blackDuckBomReport([first, second, first]))).toThrow(
    /pages may overlap/i,
  );
  expect(
    duplicated.excluded.map(({ position, source_finding_id }) => [
      position,
      source_finding_id,
    ]),
  ).toEqual([
    [1, ids[0]!],
    [3, ids[0]!],
  ]);
});

test("rejects overlapping complete pages even when a repeated row has no occurrence ID", () => {
  const row = blackDuckBomRow();
  const incomplete = { ...row, _meta: { links: [] } };
  const reversed = Object.fromEntries(Object.entries(incomplete).reverse());
  const report = blackDuckBomReport([row, incomplete]);
  expect(normalize(report).excluded).toHaveLength(1);
  expect(() =>
    normalize({ ...report, totalCount: 3, items: [...report.items, reversed] }),
  ).toThrow(/pages may overlap/);
});

test("collection and every selected occurrence must identify the same server, project and version", () => {
  const row = blackDuckBomRow();
  for (const key of ["scanner.example.test", "project-a", "release-a"]) {
    const other = blackDuckBomRow();
    other._meta.links[0]!.href = other._meta.links[0]!.href.replace(
      key,
      "other",
    );
    for (const input of [blackDuckBomReport([other]), [row, other]])
      expect(() => normalize(input)).toThrow(/same project version/);
  }
  const envelope = blackDuckBomReport([row]);
  envelope._meta.href = envelope._meta.href.replace("/projects/", "/project/");
  expect(normalize(envelope).findings[0]!.source_finding_id).toBe(
    blackDuckOccurrenceId,
  );
  const origin = {
    rel: "vulnerabilities",
    href: `${row.componentVersion}/origin/origin-a/vulnerabilities`,
  };
  const unscoped = { ...row, _meta: { links: [origin] } };
  expect(() => normalize([row, unscoped])).toThrow(/Each selected/);
  expect(
    normalize(blackDuckBomReport([unscoped])).findings[0]!.source_finding_id,
  ).toBe(blackDuckOccurrenceId);
  row._meta.links.push({
    ...origin,
    href: origin.href.replace("origin-a", "origin-b"),
  });
  expect(normalize([row]).excluded[0]!.reason).toMatch(/unambiguous/);
});

test("invalid components and non-vulnerability rows are diagnosed without inventing occurrences", () => {
  const row = blackDuckBomRow();
  const report = blackDuckBomReport();
  const noOrigin = { ...row, _meta: { links: [] } };
  const result = normalize({
    ...report,
    items: [
      row,
      { license: {} },
      {
        ...row,
        componentVersion: row.componentVersion.replace(
          "component-a",
          "component-b",
        ),
      },
      noOrigin,
      { ...row, _meta: { links: null } },
    ],
    totalCount: 5,
  });
  expect(result.findings).toHaveLength(1);
  expect(result.excluded.map(({ position }) => position)).toEqual([2, 3, 4, 5]);
  expect(result.excluded.map(({ reason }) => reason)).toEqual([
    expect.stringContaining("vulnerabilityWithRemediation"),
    expect.stringContaining("contradicts"),
    expect.stringContaining("origin"),
    expect.stringContaining("_meta.links"),
  ]);
  row.vulnerabilityWithRemediation.source = "UNRECOGNIZED";
  expect(normalize([row]).excluded[0]!.reason).toMatch(/advisory source/);
  const other = blackDuckBomRow(undefined, "release-b");
  expect(() =>
    normalize({
      ...report,
      items: [{ ...other, _meta: { links: [null, ...other._meta.links] } }],
    }),
  ).toThrow(/same project version/);
});

test.each([
  "",
  "file:///team/repo",
  "https:vcs.example.test/team/repo",
  "https://vcs.example.test/team/",
  "https://@vcs.example.test/team/repo",
  "https://user:password@vcs.example.test/team/repo",
  `${repository}?`,
  `${repository}#`,
  "https://vcs.example.test/team//repo",
  "https://vcs.example.test/team/./repo",
  "https://vcs.example.test/team/.git",
  "https://vcs.example.test/team/...git",
  "https://vcs.example.test/team/%2e%2E/repo",
  "https://vcs.example.test/team/%252e%252e/repo",
  `${repository}\\other`,
  `${repository}%2Fother`,
  `${repository}%5cother`,
  `${repository}%00`,
  `${repository}%3Fbranch`,
  `${repository}%23branch`,
  `${repository}%zz`,
  "https://vcs.example.test/team/%20",
])("rejects ambiguous repository binding %j even without rows", (source) => {
  expect(() =>
    normalizeBlackDuckFindings(blackDuckBomReport([]), source),
  ).toThrow(/source-repository-url/);
});

test("checks the component even when a vulnerabilities link omits the origin", () => {
  const row = blackDuckBomRow();
  const link = {
    rel: "vulnerabilities",
    href: row.componentVersion + "/vulnerabilities",
  };
  row._meta.links.push(link);
  expect(normalize([row]).excluded).toEqual([]);
  link.href = link.href.replace("component-a", "component-b");
  expect(normalize([row]).excluded[0]!.reason).toMatch(
    /contradicts componentVersion/,
  );
});

test("binds row remediation URLs to the project version, component version and origin", () => {
  const row = blackDuckBomRow();
  const matched = row._meta.links[0]!.href;
  const href = matched.replace(
    "/matched-files",
    "/vulnerabilities/native-vulnerability-id/remediation",
  );
  const origin = {
    rel: "vulnerabilities",
    href: row.componentVersion + "/origin/origin-a/vulnerabilities",
  };
  for (const self of [href, href.replace("/origins/origin-a", "")]) {
    const onlySelf = { ...row, _meta: { href: self, links: [origin] } };
    expect(normalize([onlySelf]).findings[0]!.source_finding_id).toBe(
      blackDuckOccurrenceId,
    );
    expect(() =>
      normalize({
        ...blackDuckBomReport(),
        items: [
          {
            ...row,
            _meta: {
              href: self.replace("release-a", "release-b"),
              links: [origin],
            },
          },
        ],
      }),
    ).toThrow(/same project version/);
  }
  for (const [from, to] of [
    ["component-a", "component-b"],
    ["origin-a", "origin-b"],
  ] as const) {
    const conflicting = {
      ...row,
      _meta: { href: href.replace(from, to), links: row._meta.links },
    };
    expect(normalize([conflicting]).excluded).toHaveLength(1);
  }
  const componentLink = {
    rel: "matched-files",
    href: matched.replace("/origins/origin-a", ""),
  };
  const partial = { ...row, _meta: { links: [componentLink] } };
  expect(
    normalize({
      ...blackDuckBomReport(),
      items: [row, partial],
      totalCount: 2,
    }),
  ).toMatchObject({
    findings: [{ source_finding_id: blackDuckOccurrenceId }],
    excluded: [{ position: 2 }],
  });
  expect(
    normalize([{ ...partial, _meta: { links: [componentLink, origin] } }])
      .findings[0]!.source_finding_id,
  ).toBe(blackDuckOccurrenceId);
});
