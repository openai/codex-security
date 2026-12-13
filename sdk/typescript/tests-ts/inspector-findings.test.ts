import { expect, test } from "bun:test";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import type { ExternalImportTarget } from "../src/external-import-contract.js";
import {
  inspectorReportRepository,
  normalizeInspectorFindings,
  readInspectorFindings,
} from "../src/inspector-findings.js";
import {
  inspectorCodeFinding as codeFinding,
  inspectorIntegrationArn,
  inspectorPackageFinding,
  inspectorProjectId,
  inspectorRepositoryUrl,
} from "./support/inspector-import-fixtures.js";

function normalize(
  findings: unknown[],
  source = inspectorRepositoryUrl,
  target: ExternalImportTarget = "cloud",
  projectMap?: ReadonlyMap<string, string>,
) {
  return normalizeInspectorFindings({ findings }, source, target, projectMap);
}

function projectFinding(
  repoChanges: Record<string, unknown>,
  resourceChanges: Record<string, unknown> = {},
) {
  const finding = inspectorPackageFinding();
  const resource = finding.resources[0]!;
  Object.assign(resource.details.codeRepository, repoChanges);
  Object.assign(resource, resourceChanges);
  return finding;
}

const projectArn = `${inspectorIntegrationArn}/${inspectorProjectId}`;
const enterprise = "https://scm.example.test/example/project";

function evidence(finding: unknown, target: ExternalImportTarget = "cloud") {
  return normalize([finding], inspectorRepositoryUrl, target).findings[0]!
    .evidence;
}

test("projects the primary advisory and snapshots the native package finding", () => {
  const native = inspectorPackageFinding();
  native.packageVulnerabilityDetails.relatedVulnerabilities = Array.from(
    { length: 100 },
    (_, i) => `CVE-2099-${4000 + i}`,
  );
  const row = normalize([native]).findings[0]!;
  expect(row.source_finding_id).toBe(native.findingArn);
  expect(row.evidence).toMatchObject({
    title: native.title,
    severity: "high",
    description: native.description,
    advisory_ids: ["CVE-2099-1234"],
    url: native.packageVulnerabilityDetails.sourceUrl,
    packages: [
      {
        name: "example-package",
        ecosystem: "npm",
        installed_version: "1.0.0",
        fixed_versions: ["1.0.1"],
        manifest_path: "apps/web/package.json",
      },
    ],
    locations: [{ path: "apps/web/package.json", line: null }],
    source_updated_at: 1767503167,
    source_data: {
      sourceRepositoryUrl: inspectorRepositoryUrl,
      finding: native,
    },
  });

  native.status = "CLOSED";
  expect(row.evidence.source_data?.["finding"]).toMatchObject({
    status: "ACTIVE",
  });
});

test.each([
  ["NPM", "1.2.3+build.x.1", "2.x"],
  ["YARN", "1.2.3-rc.x.1", "workspace:1.2.3"],
  ["CARGO", "1.2.3", "1.2"],
  ["JAR", "1.3", "1.+"],
  ["JAR", "NotAvailable", "NotAvailable"],
  ["POM", "First.RELEASE", "RELEASE"],
  ["JAR", "First.RELEASE", "latest.integration"],
  ["PYTHONPKG", "1.0+linux.x.1", "1.x"],
  ["PYTHONPKG", "1!2.3rc1+lab", ">=1.2"],
  ["OS", "1:2.3~rc1-4", "~1.2.3"],
])(
  "keeps exact %s version %s and omits unavailable fix %s",
  (packageManager, version, fixedInVersion) => {
    const finding = inspectorPackageFinding();
    Object.assign(finding.packageVulnerabilityDetails.vulnerablePackages[0]!, {
      packageManager,
      version,
      fixedInVersion,
    });
    expect(evidence(finding).packages).toMatchObject([
      { installed_version: version, fixed_versions: [] },
    ]);
  },
);

test("distinguishes dependency manifests from source files and unsafe paths", () => {
  const finding = inspectorPackageFinding();
  const pkg = { name: "synthetic", version: "1.2.x" };
  const vulnerablePackages = [
    { ...pkg, filePath: "src/example.ts" },
    {
      ...pkg,
      filePath: "api/requirements-dev.txt",
      packageManager: "PIP",
      version: "1.2",
    },
    {
      ...pkg,
      packageManager: "OS",
      filePath: "../package.json",
      epoch: 1,
      release: "4.el9",
      version: "1.2.3",
      fixedInVersion: "1:1.2.3-5.el9",
    },
  ];
  const { evidence } = normalize([
    {
      ...finding,
      severity: "UNTRIAGED",
      updatedAt: undefined,
      packageVulnerabilityDetails: {
        ...finding.packageVulnerabilityDetails,
        vulnerablePackages,
      },
    },
  ]).findings[0]!;
  expect(evidence.packages).toMatchObject([
    {
      ecosystem: null,
      installed_version: null,
      fixed_versions: [],
      manifest_path: null,
    },
    { ecosystem: "pypi", manifest_path: "api/requirements-dev.txt" },
    {
      manifest_path: null,
      installed_version: null,
      fixed_versions: ["1:1.2.3-5.el9"],
    },
  ]);
  expect(evidence.locations).toEqual([
    { path: "src/example.ts", line: null },
    { path: "api/requirements-dev.txt", line: null },
  ]);
  expect(evidence.severity).toBe("unknown");
  expect(evidence.source_updated_at ?? null).toBeNull();
});

test("projects only repository-relative code locations with a matching filename", () => {
  const code = codeFinding();
  expect(evidence(code)).toMatchObject({
    details: {
      kind: "sast",
      repository: { url: inspectorRepositoryUrl },
      rule: {
        id: code.codeVulnerabilityDetails.detectorId,
        name: code.codeVulnerabilityDetails.detectorName,
      },
      weakness_ids: code.codeVulnerabilityDetails.cwes,
      code: { end_line: 12 },
    },
    locations: [{ path: "src/example.ts", line: 8 }],
  });
  expect(
    evidence(codeFinding("src/example.ts", "example.ts", 13)).details?.code
      ?.end_line ?? null,
  ).toBeNull();
  for (const path of [
    "src/other.ts",
    "src/../example.ts",
    "~/example.ts",
    "./C:/work/example.ts",
  ])
    expect(evidence(codeFinding(path)).locations).toEqual([]);
  expect(
    evidence(codeFinding("src\\example.ts", "example.ts", 0)).locations,
  ).toEqual([{ path: "src/example.ts", line: null }]);
});

test("a long rule ID drops Cloud enrichment and survives locally", () => {
  const native = codeFinding();
  const id = "a".repeat(513);
  native.codeVulnerabilityDetails.detectorId = id;
  const cloud = evidence(native);
  expect(cloud.details ?? null).toBeNull();
  expect(cloud.source_data?.["finding"]).toEqual(native);
  expect(evidence(native, "local").details?.rule?.id).toBe(id);
});

test("SAST details do not displace native evidence at the Cloud byte limit", () => {
  const native = { ...codeFinding(), padding: "" };
  const { details: _, ...base } = evidence(native);
  native.padding = " ".repeat(
    262_144 - Buffer.byteLength(JSON.stringify(base)),
  );
  expect(evidence(native).source_data?.["finding"]).toEqual(native);
  native.padding += " ";
  expect(normalize([native]).excluded[0]?.reason).toContain("256 KiB");
});

test("reads fractional epoch seconds and zoned ISO timestamps", () => {
  const native = inspectorPackageFinding();
  for (const updatedAt of [1767503167.125, "2026-01-04T06:06:07.125+01:00"])
    expect(evidence({ ...native, updatedAt }).source_updated_at).toBe(
      1767503167,
    );
  for (const updatedAt of ["2026-01-04T05:06:07", "1767503167", null])
    expect(normalize([{ ...native, updatedAt }]).excluded[0]?.reason).toContain(
      "timestamp",
    );
});

test("rejects incomplete or paginated ListFindings envelopes", () => {
  const parse = (input: unknown) =>
    normalizeInspectorFindings(input, inspectorRepositoryUrl);
  for (const input of [
    { Findings: [] },
    { findings: null },
    { findings: [], Error: { Code: "AccessDenied" } },
  ])
    expect(() => parse(input)).toThrow("complete native Inspector");
  for (const cursor of [{ nextToken: null }, { NextToken: "" }])
    expect(() => parse({ findings: [], ...cursor })).toThrow("continuation");
});

test("excludes a package finding whose advisory link is not a valid URL", () => {
  const valid = inspectorPackageFinding();
  const bad = inspectorPackageFinding();
  bad.findingArn = valid.findingArn.replace(/a{32}$/u, "c".repeat(32));
  bad.packageVulnerabilityDetails.sourceUrl = "https://bad host/advisory";
  const result = normalize([valid, bad]);
  expect(result.findings.map(({ evidence }) => evidence.url)).toEqual([
    valid.packageVulnerabilityDetails.sourceUrl,
  ]);
  expect(result.excluded.map(({ position }) => position)).toEqual([2]);
  expect(result.excluded[0]?.reason).toContain("Invalid Inspector finding URL");
});

test("excludes workload resources, network findings and workload-only details", () => {
  const pkg = inspectorPackageFinding();
  const code = codeFinding();
  const resource = pkg.resources[0]!;
  const workload = { type: "AWS_EC2_INSTANCE", id: "instance" };
  const detail = pkg.packageVulnerabilityDetails;
  const rows = [
    { ...pkg, resources: [workload] },
    { ...pkg, resources: [resource, workload] },
    { ...pkg, type: "NETWORK_REACHABILITY" },
    { ...pkg, networkReachabilityDetails: {} },
    { ...code, packageVulnerabilityDetails: detail },
    {
      ...pkg,
      resources: [
        {
          ...resource,
          details: { ...resource.details, awsLambdaFunction: {} },
        },
      ],
    },
    {
      ...code,
      codeVulnerabilityDetails: {
        ...code.codeVulnerabilityDetails,
        sourceLambdaLayerArn: "layer",
      },
    },
    ...["sourceLayerHash", "sourceLambdaLayerArn"].map((field) => ({
      ...pkg,
      packageVulnerabilityDetails: {
        ...detail,
        vulnerablePackages: [
          { ...detail.vulnerablePackages[0], [field]: "layer" },
        ],
      },
    })),
  ];
  for (const row of rows) {
    const result = normalize([row]);
    expect(result.findings).toEqual([]);
    expect(result.excluded[0]?.source_finding_id).toBe(row.findingArn);
  }
});

test("requires a complete HTTP(S) repository URL", () => {
  for (const source of [
    "example/project",
    "https://host.invalid/project",
    "https://user:pass@host.invalid/org/project",
    inspectorRepositoryUrl + "?",
    inspectorRepositoryUrl + "#ref",
    "https://host.invalid/other/../org/project",
    "https://host.invalid/org%2fgroup/project",
  ])
    expect(() => normalize([], source)).toThrow("complete HTTP(S)");
});

test("a trusted map binds a full project ARN to the selected host during import and replay", () => {
  const other = "https://other.example.test/example/project";
  const slug = projectFinding({ projectName: "example/project" });
  const map = new Map([[projectArn, enterprise]]);
  const read = (url: string, bindings = map) =>
    normalize([slug], url, "cloud", bindings).findings;
  const rows = read(enterprise);
  const replay = (bindings?: Map<string, string>) =>
    inspectorReportRepository("inspector", rows, "cloud", bindings);
  expect(replay(map)?.url).toBe(enterprise);
  expect(() => read(other)).toThrow("mapping does not match");
  for (const key of [
    inspectorIntegrationArn,
    inspectorProjectId,
    "example/project",
  ]) {
    const partial = new Map([[key, enterprise]]);
    expect(() => read(enterprise, partial)).toThrow(
      "missing from the trusted mapping",
    );
    expect(() =>
      normalize(
        [projectFinding({ projectName: "example/project" }, { id: key })],
        enterprise,
        "cloud",
        partial,
      ),
    ).toThrow(
      /full Inspector repository project ARN|missing from the trusted mapping/,
    );
  }
  Object.assign(rows[0]!.evidence.source_data!, {
    sourceRepositoryUrl: other,
    projectMap: { [projectArn]: other },
  });
  expect(() => replay()).toThrow("identify the Git host");
  expect(() => replay(map)).toThrow("mapping does not match");
});

test("requires a native URL binding its scheme and tenant", () => {
  const source = "https://tenant-a.ghe.com/Example/Project";
  const read = (projectName: string, id = projectArn) =>
    normalize([projectFinding({ projectName }, { id })], source);
  expect(read(source.toLowerCase() + ".git").findings).toHaveLength(1);
  expect(read("project", source).findings).toHaveLength(1);
  expect(() => read("wrong", source)).toThrow(
    "native repository does not match",
  );
  for (const claim of [
    "https://tenant-b.ghe.com/Example/Project",
    source.replace("https:", "http:"),
  ])
    expect(() => read(claim)).toThrow("native repository does not match");
  expect(() =>
    read("Example/Project", "ssh://git@tenant-a.ghe.com/Example/Project"),
  ).toThrow("complete HTTP(S)");
});

test("only a trusted map can bind a namespaced project under a GitLab installation subpath", () => {
  const read = (
    source: string,
    mapped: boolean,
    projectName = "group/project",
  ) =>
    normalize(
      [projectFinding({ providerType: "GITLAB_SELF_MANAGED", projectName })],
      source,
      "local",
      mapped ? new Map([[projectArn, source]]) : undefined,
    );
  const source = "https://scm.example.test/gitlab/group/project";
  expect(read(source, true).findings).toHaveLength(1);
  expect(() => read(source, false)).toThrow("native repository does not match");
  expect(() => read(source, true, "Group/project")).toThrow(
    "native repository does not match",
  );
  expect(() =>
    read("https://scm.example.test/gitlab/workgroup/project", true),
  ).toThrow("native repository does not match");
  expect(() => read(source, true, "../group/project")).toThrow(
    "native repository does not match",
  );
});

test("self-managed GitLab is local only and a custom Cloud host needs a GitHub provider", () => {
  const gitlab = projectFinding({
    projectName: enterprise,
    providerType: "GITLAB_SELF_MANAGED",
  });
  const local = normalize([gitlab], enterprise, "local");
  expect(
    inspectorReportRepository("inspector", local.findings, "local")?.url,
  ).toBe(enterprise);
  expect(() =>
    inspectorReportRepository("inspector", local.findings, "cloud"),
  ).toThrow("requires a GitHub");
  expect(() => normalize([gitlab], enterprise, "cloud")).toThrow(
    "requires a GitHub",
  );
  expect(() =>
    normalize([projectFinding({ providerType: "GITLAB_SELF_MANAGED" })]),
  ).toThrow("provider does not match");
  const name = "https://gitlab.com/example/project";
  for (const providerType of ["GITHUB", "GITLAB_SELF_MANAGED"])
    expect(() =>
      normalize(
        [projectFinding({ providerType, projectName: name })],
        name,
        "local",
      ),
    ).toThrow("provider does not match");

  const unknown = projectFinding({
    projectName: enterprise,
    providerType: undefined,
  });
  expect(() => normalize([unknown], enterprise, "cloud")).toThrow(
    "requires a GitHub",
  );
  const { findings } = normalize([unknown], enterprise, "local");
  findings[0]!.evidence.source_data!["providerType"] = "GITHUB";
  expect(
    inspectorReportRepository("inspector", findings, "local")?.platform,
  ).toBeUndefined();
});

test("checks every native source before filtering duplicate or unsupported findings", () => {
  const first = inspectorPackageFinding();
  const other = projectFinding(
    {},
    { id: projectArn.replace("22222222-", "33333333-") },
  );
  expect(() =>
    normalize([first, { ...other, type: "NETWORK_REACHABILITY" }]),
  ).toThrow("more than one repository");
  expect(() =>
    normalize([
      { ...first, resources: [...first.resources, ...other.resources] },
    ]),
  ).toThrow("more than one repository");
  expect(() =>
    normalize([first, projectFinding({ projectName: "other/project" })]),
  ).toThrow("native repository does not match");
  expect(() => normalize([{ ...first, awsAccountId: "999999999999" }])).toThrow(
    "AWS account do not match",
  );
  for (const resource of [
    { id: projectArn.replace("us-east-1", "us-west-2") },
    { id: "arn:aws:ecr:us-east-1:123456789012:repository/example/project" },
    { providerAccountId: "999999999999" },
    { region: "us-west-2" },
    { partition: "aws-cn" },
  ])
    expect(() => normalize([projectFinding({}, resource)])).toThrow(
      /resource ARN|resource and finding scope|full Inspector repository project ARN/,
    );
  expect(() =>
    normalize([
      projectFinding({
        integrationArn: inspectorIntegrationArn.replace("11111111", "44444444"),
      }),
    ]),
  ).toThrow("resource ARN does not match");

  for (const [one, two] of [
    ["example/project", "Example/Project"],
    [inspectorRepositoryUrl, inspectorRepositoryUrl.toUpperCase()],
    ["integrations/1/projects/2", "integrations/2/projects/2"],
  ]) {
    expect(() =>
      normalize([
        projectFinding({}, { id: one }),
        projectFinding({}, { id: two }),
      ]),
    ).toThrow("more than one repository");
  }
});

function projectRow(id: string, projectName?: string, providerType?: string) {
  const row = projectFinding({ projectName, providerType });
  row.findingArn = row.findingArn.replace(/a{32}$/u, id.repeat(32));
  return row;
}

test.each([
  ["project slug without a host", "example/project", "GITHUB"],
  ["native URL without a provider", enterprise, undefined],
] as const)(
  "sharing proof for a %s requires the same integration",
  (_, name, provider) => {
    const peer = projectRow("a", enterprise, "GITHUB");
    const dependent = projectRow("b", name, provider);
    const rows = [peer, dependent];
    for (const finding of rows) finding.resources[0]!.id = "example/project";
    const raw = () => normalize(rows, enterprise);
    const { findings } = raw();
    const replay = () =>
      inspectorReportRepository("inspector", findings, "cloud");
    expect(replay()?.url).toBe(enterprise);
    for (const [i, finding] of rows.entries())
      findings[i]!.evidence.source_data!["finding"] = finding;
    const reason = provider ? "identify the Git host" : "requires a GitHub";
    for (const finding of rows) {
      const repo = finding.resources[0]!.details.codeRepository;
      Reflect.deleteProperty(repo, "integrationArn");
      expect(raw).toThrow(reason);
      expect(replay).toThrow(reason);
      repo.integrationArn = inspectorIntegrationArn;
    }
  },
);

test("an excluded row cannot supply another row's host or provider", () => {
  const known = projectRow("a", enterprise, "GITHUB");
  const dependent = projectRow("b");
  const rows = [dependent, known];
  const { findings } = normalize(rows, enterprise);
  expect(findings).toHaveLength(2);
  expect(
    inspectorReportRepository("inspector", findings, "cloud"),
  ).toMatchObject({ url: enterprise, platform: "github" });
  known.title = "a".repeat(513);
  const result = normalize(rows, enterprise);
  expect(result.findings).toEqual([]);
  expect(result.excluded.map((row) => row.source_finding_id)).toEqual([
    dependent.findingArn,
    known.findingArn,
  ]);
  expect(normalize(rows, enterprise, "local").findings).toHaveLength(2);
});

test("after the only provider hint is excluded, valid local rows still share their native URL", () => {
  const source = "https://scm.example.test/Owner/Repo";
  const duplicate = projectRow("a", "Owner/Repo", "GITHUB");
  const exact = projectRow("b", source);
  const slug = projectRow("c", "Owner/Repo");
  const mismatch = projectRow("d", "owner/repo");
  const rows = [duplicate, mismatch, slug, exact, duplicate];
  const result = normalize(rows, source, "local");
  expect(result.findings.map((row) => row.source_finding_id)).toEqual([
    slug.findingArn,
    exact.findingArn,
  ]);
  expect(result.excluded.map((row) => row.position)).toEqual([1, 2, 5]);
  expect(
    inspectorReportRepository("inspector", result.findings, "local")?.url,
  ).toBe(source);
  expect(normalize(rows, source, "cloud").findings).toHaveLength(0);
});

test("replay checks retained format, identity and resource scope", () => {
  const native = inspectorPackageFinding();
  const rows = normalize([native]).findings;
  const row = rows[0]!;
  const data = row.evidence.source_data!;
  const replay = () => inspectorReportRepository("inspector", rows, "cloud");
  for (const [patch, reason] of [
    [{ format: "unknown" }, "Expected retained Inspector"],
    [{ finding: codeFinding() }, "does not match the retained finding ARN"],
    [{ sourceRepositoryUrl: enterprise }, "native repository does not match"],
    [{ finding: { ...native, resources: [] } }, "on CODE_REPOSITORY"],
    [
      {
        finding: {
          ...native,
          resources: [...native.resources, { type: "AWS_EC2_INSTANCE" }],
        },
      },
      "on CODE_REPOSITORY",
    ],
  ] as const) {
    row.evidence.source_data = { ...data, ...patch };
    expect(replay).toThrow(reason);
  }
  row.evidence.source_data = undefined;
  expect(replay).toThrow("Expected retained Inspector");
  row.source_finding_id = "opaque";
  expect(replay()).toBeUndefined();
  expect(() =>
    inspectorReportRepository("inspector", rows, "cloud", new Map()),
  ).toThrow("Expected retained Inspector");
});

test("distinguishes a Wiz occurrence containing Inspector evidence from the Inspector occurrence itself", () => {
  const native = inspectorPackageFinding();
  const row = normalize([native]).findings[0]!;
  const wiz = (id: string, data: Record<string, unknown>) =>
    inspectorReportRepository(
      "wiz",
      [
        {
          source_finding_id: id,
          evidence: { ...row.evidence, source_data: data },
        },
      ],
      "cloud",
    );

  expect(wiz("wiz-issue", { finding: native })).toBeUndefined();
  expect(wiz(codeFinding().findingArn, { finding: native })).toBeUndefined();
  expect(wiz(native.findingArn, {})).toBeUndefined();
  expect(() => wiz("wiz-issue", row.evidence.source_data!)).toThrow(
    "requires the inspector provider",
  );
  for (const data of [native, { finding: native }])
    expect(() => wiz(native.findingArn, data)).toThrow(
      "requires the inspector provider",
    );
});

test("snapshots the trusted project map before reading a compressed report", async () => {
  await using dir = await scopedTemporaryDirectory("inspector-");
  const path = join(dir.path, "report.gz");
  const native = projectFinding({ projectName: "example/project" });
  await writeFile(path, gzipSync(JSON.stringify({ findings: [native] })));
  const map = new Map([[projectArn, enterprise]]);
  const reading = readInspectorFindings(path, enterprise, "cloud", map);
  map.clear();
  expect((await reading).findings[0]?.source_finding_id).toBe(
    native.findingArn,
  );
});
