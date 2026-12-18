import { expect, mock, spyOn, test } from "bun:test";
import * as fs from "node:fs/promises";
import { readExternalFindings } from "../src/external-findings-read.js";
import { readCrowdStrikeFindings } from "../src/crowdstrike-findings.js";
import {
  prepareExternalPublication,
  prepareNormalizedExternalPublication,
} from "../src/external-findings-publish.js";
import { prepareNormalizedLocalImport } from "../src/external-findings-local.js";
import {
  createAndReplayFinding,
  expectLookupCancellation,
  localReportFixture,
  updateStoredFinding,
} from "./external-findings-local-helpers.js";
import { fileReader, localPreview } from "./support/local-only-import.js";
import { createHash } from "node:crypto";
import { mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";

const repositoryUrl = "https://github.com/example/repo";
// The checkout fixture writes empty files, as FCS scanned them.
const emptyFile = createHash("sha256").update("").digest("hex");
const detection = {
  file: "infra/net/main.tf",
  file_sha256: emptyFile,
  line: 7,
  resource_type: "aws_security_group",
  resource_name: "example",
  issue_type: "IncorrectValue",
  reason: "aws_security_group[example] 'SSH' (Port:22) is public",
  recommendation:
    "aws_security_group[example] 'SSH' (Port:22) should not be public",
};
const misconfiguration = {
  rule_name: "Example Sensitive Port Is Exposed",
  rule_uuid: "10000000-0000-4000-8000-000000000001",
  rule_category: "Networking and Firewall",
  description: "Example rule description",
  severity: "High",
  platform: "Terraform",
  cloud_provider: "AWS",
  service: "EC2",
  rule_type: "Example",
  detections: [detection],
};
const secret = {
  rule_name: "Passwords And Secrets - Example Access Key",
  rule_uuid: "20000000-0000-4000-8000-000000000002",
  rule_category: "Secret Management",
  description: "Example secret description",
  severity: "Critical",
  platform: "Generic",
  cloud_provider: "common",
  service: "common",
  rule_type: "Example",
  detections: [
    {
      file: "infra/provider.tf",
      file_sha256: emptyFile,
      line: 3,
      resource_type: null,
      resource_name: null,
      issue_type: "RedundantAttribute",
      reason: "Hardcoded secret key appears in source",
      recommendation: "Hardcoded secret key should not appear in source",
    },
  ],
};
const report = {
  fcs_version: "4.2.3",
  path: ".",
  project_name: "",
  scan_type: "Local",
  scan_uuid: "30000000-0000-4000-8000-000000000003",
  scan_performed_at: "2026-11-10T12:00:00Z",
  rule_detections: [misconfiguration, secret],
  detection_summary: {},
  stats: {},
};
const source = {
  provider: "crowdstrike",
  sourceKey: "example/crowdstrike/repo",
  sourceRepositoryUrl: repositoryUrl,
} as const;

const read = fileReader(readCrowdStrikeFindings, source);
const readUnbound = fileReader((file) => readCrowdStrikeFindings(file), source);
function withDetections(...detections: Record<string, unknown>[]) {
  return { ...report, rule_detections: [{ ...misconfiguration, detections }] };
}

// The scanned files exist in the checkout, as they do after a scan from its root.
async function checkout() {
  const fixture = await localReportFixture("fcs-iac.json", source, {
    remote: repositoryUrl + ".git",
  });
  await mkdir(join(fixture.repository, "infra", "net"), { recursive: true });
  for (const file of ["infra/net/main.tf", "infra/provider.tf"])
    await writeFile(join(fixture.repository, ...file.split("/")), "");
  return fixture;
}

test("Cloud excludes only oversized CrowdStrike rows while local imports retain them", async () => {
  const mixed = {
    ...report,
    rule_detections: [
      { ...misconfiguration, description: "x".repeat(65_537) },
      secret,
    ],
  };
  const local = await read(mixed);
  expect(local.findings).toHaveLength(2);
  const cloud = await fileReader(
    async (path) =>
      (await readExternalFindings(path, source, "cloud")).findings,
    source,
  )(mixed);
  expect(cloud.findings).toEqual(local.findings.slice(1));
  expect(cloud.excluded).toMatchObject([{ position: 1 }]);
});

test("the reader maps misconfigurations and secrets to typed IaC evidence", async () => {
  const first = secret.detections[0]!;
  const { findings } = await read({
    ...report,
    rule_detections: [
      misconfiguration,
      { ...secret, detections: [first, { ...first, line: 9 }] },
    ],
  });
  const { detections: _, ...rule } = misconfiguration;
  expect(findings[0]!.evidence).toMatchObject({
    title: misconfiguration.rule_name,
    severity: "high",
    description: `${misconfiguration.description}\n\n${detection.reason}`,
    locations: [{ path: "infra/net/main.tf", line: 7 }],
    source_scan_id: report.scan_uuid,
    details: {
      kind: "iac",
      repository: { url: repositoryUrl },
      rule: {
        id: misconfiguration.rule_uuid,
        name: misconfiguration.rule_name,
      },
      configuration: {
        platform: "Terraform",
        cloud_platform: "AWS",
        expected: detection.recommendation,
        actual: detection.reason,
      },
      remediation_instructions: detection.recommendation,
      scanner_origin: "CrowdStrike FCS CLI 4.2.3",
    },
    source_data: { repository_url: repositoryUrl, rule, detection },
  });
  expect(findings[1]!.evidence).toMatchObject({
    severity: "critical",
    locations: [{ path: "infra/provider.tf", line: 3 }],
    details: { kind: "secret", configuration: null },
  });
  expect(findings[2]!.evidence.locations).toEqual([
    { path: "infra/provider.tf", line: 9 },
  ]);
  expect(findings[2]!.source_finding_id).not.toBe(
    findings[1]!.source_finding_id,
  );
});

const revision = "0123456789abcdef0123456789abcdef01234567";
const scanned = "git::https://github.com/example/repo.git//infra";
// FCS writes git:: files, module sources and call sites from the scan root after
// a slash. For a URL with a user name, it writes them after the scanned path,
// and only `flags.path` keeps the user name and token.
test.each([
  ["a slash", `${scanned}?ref=${revision}`, ""],
  [
    "the scanned path",
    `git::https://example:synthetic-token@github.com/example/repo.git//infra?ref=${revision}`,
    scanned,
  ],
])(
  "git:: reports after %s keep module lines and record the scanned repository",
  async (_, given, root) => {
    const call = (line: number) =>
      `This finding originates in module "example/sg/aws" (version 1.0.0), called by ${root}/main.tf at line ${line}. To remediate, update the module.`;
    const registry = {
      ...detection,
      file: `${root}/main.tf`,
      line: 1,
      module_path: "registry",
      module_source: "example/sg/aws",
      module_version: "1.0.0",
      is_from_module: true,
      module_remediation: call(8),
    };
    const result = await readUnbound({
      ...withDetections(
        {
          ...detection,
          file: `${root}/modules/example/main.tf`,
          line: 12,
          module_source: `${root}/modules/example`,
          is_from_module: true,
          module_remediation: call(8),
        },
        registry,
        {
          ...registry,
          module_path: "other_registry",
          module_remediation: "Update it.",
        },
      ),
      path: `${scanned}?ref=${revision}`,
      flags: { path: given },
    });
    expect(result.findings.map(({ evidence }) => evidence.locations)).toEqual([
      [{ path: "modules/example/main.tf", line: 12 }],
      [{ path: "main.tf", line: 8 }],
      [{ path: "main.tf", line: null }],
    ]);
    expect(result.findings[1]!.evidence.details?.remediation_instructions).toBe(
      `${detection.recommendation}\n\n${call(8)}`,
    );
    const repository = "https://github.com/example/repo.git";
    expect(result.report).toMatchObject({ git_scan: scanned });
    expect(result.report).not.toHaveProperty("repositoryUrl");
    expect(result.findings[0]!.evidence).toMatchObject({
      details: { kind: "iac", repository: { url: repository } },
      source_data: { repository_url: repository, git_scan: scanned },
    });
    expect(JSON.stringify(result)).not.toContain("synthetic-token");
  },
);

test("an HTTP git:: URL is insufficient for typed repository evidence", async () => {
  const { findings, report: read } = await readUnbound({
    ...withDetections({ ...detection, file: "/infra/net/main.tf" }),
    path: "git::http://github.com/example/repo.git",
  });
  expect(findings[0]!.evidence.locations).toEqual([
    { path: "infra/net/main.tf", line: 7 },
  ]);
  expect(findings[0]!.evidence.details).toBeUndefined();
  expect(read).not.toHaveProperty("repositoryUrl");
});

test("a git:: report's repository must agree with a declared URL", async () => {
  await using fixture = await checkout();
  const path = "git::https://github.com/example/upstream.git";
  await fixture.writeJson({ ...report, path, rule_detections: [] });
  await expect(fixture.prepare()).rejects.toThrow(/different repository/u);
  await fixture.writeJson({
    ...withDetections({ ...detection, file: "/infra/net/main.tf" }),
    path,
  });
  // Without a declared URL, the scanned repository is recorded but does not bind the checkout.
  const { preview } = await fixture.prepare({ sourceRepositoryUrl: undefined });
  expect(preview.excluded).toEqual([]);
  expect(preview.findings[0]!.evidence.details?.repository?.url).toBe(
    "https://github.com/example/upstream.git",
  );
  await expect(fixture.prepareNormalized(preview)).rejects.toThrow(
    /different repository/u,
  );
  const replay = (input: typeof preview) =>
    prepareNormalizedLocalImport(
      input,
      {
        provider: "crowdstrike",
        sourceKey: source.sourceKey,
        repository: fixture.repository,
      },
      { environment: fixture.environment },
    );
  await replay(preview);
  const relabeled = structuredClone(preview);
  relabeled.findings[0]!.evidence.source_data!["git_scan"] =
    "git::https://github.com/example/repo.git";
  await expect(replay(relabeled)).rejects.toThrow(/different repository/u);
});

test("the reader rejects legacy reports and excludes paths outside the checkout", async () => {
  await expect(read({ fcs_version: "1.0.0", violations: [] })).rejects.toThrow(
    /FCS CLI 4\.x IaC JSON report/u,
  );
  const { findings, excluded } = await read(
    withDetections(
      { ...detection, file: "/tmp/checkout/main.tf" },
      { ...detection, file: "../other/main.tf" },
      { ...detection, file: "C:\\checkout\\main.tf" },
    ),
  );
  expect(findings).toEqual([]);
  expect(excluded.map(({ reason }) => reason)).toEqual(
    Array(3).fill(expect.stringContaining("checkout root")),
  );
});

const single = { ...report, rule_detections: [misconfiguration] };

test("Local CrowdStrike previews retain their identity on replay", async () => {
  await using fixture = await checkout();
  await fixture.writeJson(single);
  const preview = await localPreview(fixture, source);
  const saved = await createAndReplayFinding(fixture, preview);
  expect(saved.provider).toBe("crowdstrike");
  await fixture.writeJson({
    ...single,
    rule_detections: [{ ...misconfiguration, severity: "Medium" }],
  });
  expect((await updateStoredFinding(fixture, saved)).evidence.severity).toBe(
    "medium",
  );
});

test("a plain directory imports without Git or a repository URL", async () => {
  await using fixture = await checkout();
  await fixture.writeJson(single);
  await rm(join(fixture.repository, ".git"), { recursive: true });
  const { preview } = await fixture.prepare({ sourceRepositoryUrl: undefined });
  const { evidence } = preview.findings[0]!;
  expect(evidence.details).toBeUndefined();
  expect(evidence.source_data).not.toHaveProperty("repository_url");
  // Without Git there are no remotes to compare, so the URL is retained as supplied.
  const bound = await fixture.prepare();
  expect(bound.preview.findings[0]!.evidence.details?.repository).toMatchObject(
    {
      url: repositoryUrl,
    },
  );
});

test.each(["stat", "readFile"] as const)(
  "cancels checkout verification during %s without checking the next file",
  async (method) => {
    await using fixture = await checkout();
    const findings = await read(report);
    const controller = new AbortController();
    const path = join(fixture.repository, detection.file);
    const nextPath = join(fixture.repository, secret.detections[0]!.file);
    using next = spyOn(fs, method === "stat" ? "readFile" : "stat");
    await expectLookupCancellation(method, path, controller, () =>
      fixture.prepareNormalized(findings, { signal: controller.signal }),
    );
    const unexpected = method === "stat" ? path : nextPath;
    expect(next.mock.calls.map(([file]) => file)).not.toContain(unexpected);
  },
);

test("native and normalized imports require the scanned file contents, including symlink targets", async () => {
  await using fixture = await checkout();
  await fixture.writeJson(single);
  const { preview } = await fixture.prepare();
  const file = join(fixture.repository, detection.file);
  await rm(file);
  await expect(fixture.prepare()).rejects.toThrow(
    /"infra\/net\/main\.tf" is not in .*run the FCS CLI from its root/u,
  );
  const target = join(fixture.repository, "shared.tf");
  await writeFile(target, "");
  await symlink(target, file);
  await fixture.prepare();
  await writeFile(target, "\n");
  await expect(fixture.prepareNormalized(preview)).rejects.toThrow(
    /"infra\/net\/main\.tf" changed after the FCS scan/u,
  );
  await rm(file);
  const external = join(fixture.root, "external.tf");
  await writeFile(external, "");
  await symlink(external, file);
  await expect(fixture.prepare()).rejects.toThrow(/outside the checkout/u);
  await expect(fixture.prepareNormalized(preview)).rejects.toThrow(
    /outside the checkout/u,
  );
});

test("CrowdStrike checks directory links on the way to a scanned file", async () => {
  await using fixture = await checkout();
  const shared = join(fixture.root, "shared");
  await mkdir(shared);
  await writeFile(join(shared, "main.tf"), "");
  await symlink(shared, join(fixture.repository, "linked"), "junction");
  await fixture.writeJson(
    withDetections({ ...detection, file: "linked/main.tf" }),
  );
  await expect(fixture.prepare()).rejects.toThrow(/outside the checkout/u);
});

test("binds native report and finding claims to the checkout, even with no detections", async () => {
  await using fixture = await checkout();
  await fixture.writeJson(single);
  const { preview } = await fixture.prepare();
  const otherUrl = "https://github.com/example/other";
  const wrongReport = structuredClone(preview);
  wrongReport.report!["repositoryUrl"] = otherUrl;
  await expect(fixture.prepareNormalized(wrongReport)).rejects.toThrow(
    /different repository/u,
  );
  const wrongRow = structuredClone(preview);
  wrongRow.findings[0]!.evidence.source_data!["repository_url"] = otherUrl;
  await expect(fixture.prepareNormalized(wrongRow)).rejects.toThrow(
    /different repository/u,
  );
  await expect(
    prepareNormalizedLocalImport(
      preview,
      {
        provider: "wiz",
        sourceKey: source.sourceKey,
        repository: fixture.repository,
      },
      { environment: fixture.environment },
    ),
  ).rejects.toThrow(/crowdstrike provider/i);
  fixture.git("remote", "set-url", "origin", otherUrl);
  await fixture.writeJson({ ...report, rule_detections: [] });
  await expect(fixture.prepare()).rejects.toThrow(/fetch remote/u);
});

test("replayed findings keep the location of their native detection", async () => {
  await using fixture = await checkout();
  await fixture.writeJson(single);
  const { preview } = await fixture.prepare();
  const location = { path: "infra/net/main.tf", line: 7 };
  // infra/provider.tf has the same content, so only the location check stops it.
  for (const locations of [
    undefined,
    [{ ...location, path: "infra/provider.tf" }],
    [{ ...location, line: 8 }],
    [location, location],
  ]) {
    const replay = structuredClone(preview);
    replay.findings[0]!.evidence.locations = locations;
    await expect(fixture.prepareNormalized(replay)).rejects.toThrow(
      /locations must match the native detection/u,
    );
  }
  await rm(join(fixture.repository, "infra", "net", "main.tf"));
  const cleared = structuredClone(preview);
  cleared.findings[0]!.evidence.locations = [];
  await expect(fixture.prepareNormalized(cleared)).rejects.toThrow(
    /locations must match the native detection/u,
  );
});

test("Cloud rejects CrowdStrike detections that resolve outside the scanned checkout", async () => {
  await using fixture = await checkout();
  await fixture.writeJson(single);
  const { preview } = await fixture.prepare();
  const file = join(fixture.repository, detection.file);
  const outside = join(fixture.root, "shared.tf");
  await writeFile(outside, "");
  await rm(file);
  await symlink(outside, file);
  await expect(fixture.prepare()).rejects.toThrow(/outside the checkout/u);
  const unexpected = mock(async () => {
    throw new Error("Unexpected Cloud call");
  });
  const options = { ...source, repository: repositoryUrl };
  const deps = {
    environment: fixture.environment,
    sourceCheckout: fixture.repository,
    credentials: unexpected,
    fetch: unexpected,
  };
  for (const prepare of [
    () => prepareExternalPublication(fixture.file, options, deps),
    () => prepareNormalizedExternalPublication(preview, options, deps),
  ])
    await expect(prepare()).rejects.toThrow(/resolves outside the checkout/u);
  expect(unexpected).not.toHaveBeenCalled();

  await rm(file);
  await symlink(join(fixture.repository, "infra", "provider.tf"), file);
  await expect(
    prepareExternalPublication(fixture.file, options, deps),
  ).rejects.toThrow("Unexpected Cloud call");
  expect(unexpected).toHaveBeenCalledTimes(1);
});

test("Cloud verifies the scanned checkout and retained evidence before authentication", async () => {
  await using fixture = await checkout();
  await fixture.writeJson(single);
  const options = { ...source, repository: repositoryUrl };
  const unexpected = mock(async () => {
    throw new Error("Unexpected Cloud call");
  });
  const deps = {
    environment: fixture.environment,
    sourceCheckout: fixture.repository,
    fetch: unexpected,
    credentials: unexpected,
  };
  const { preview } = await fixture.prepare();
  await expect(
    prepareNormalizedExternalPublication(
      preview,
      { ...options, provider: "wiz" },
      deps,
    ),
  ).rejects.toThrow(/crowdstrike provider/i);
  fixture.git(
    "remote",
    "set-url",
    "origin",
    "https://github.com/example/other",
  );
  await expect(
    prepareExternalPublication(fixture.file, options, deps),
  ).rejects.toThrow(/fetch remote/i);
  fixture.git("remote", "set-url", "origin", repositoryUrl);
  await writeFile(join(fixture.repository, "infra", "net", "main.tf"), "stale");
  await expect(
    prepareExternalPublication(fixture.file, options, deps),
  ).rejects.toThrow(/changed after the FCS scan/);
  await expect(
    prepareNormalizedExternalPublication(preview, options, deps),
  ).rejects.toThrow(/changed after the FCS scan/);
  expect(unexpected).not.toHaveBeenCalled();
});

test("a normalized CrowdStrike row cannot borrow another row's Git scan", async () => {
  await using fixture = await checkout();
  const input = await readUnbound(report);
  const credentials = mock(async () => {
    throw new Error("Scans verified");
  });
  const prepare = () =>
    prepareNormalizedExternalPublication(
      input,
      {
        provider: "crowdstrike",
        sourceKey: source.sourceKey,
        repository: repositoryUrl,
      },
      {
        environment: fixture.environment,
        sourceCheckout: fixture.repository,
        credentials,
      },
    );
  const scan = "git::" + repositoryUrl;
  input.findings[0]!.evidence.source_data!["git_scan"] = scan;
  await expect(prepare()).rejects.toThrow(/verified source repository/);
  expect(credentials).not.toHaveBeenCalled();
  input.findings[1]!.evidence.source_data!["git_scan"] = scan;
  await expect(prepare()).rejects.toThrow("Scans verified");
});

test("Cloud binds a git:: report to its scanned subdirectory even when file hashes match", async () => {
  await using fixture = await checkout();
  await writeFile(join(fixture.repository, "main.tf"), "");
  await fixture.writeJson({
    ...single,
    path: `${scanned}/net///?ref=${revision}`,
    rule_detections: [
      { ...misconfiguration, detections: [{ ...detection, file: "/main.tf" }] },
    ],
  });
  const credentials = mock(async () => {
    throw new Error("Scanned directory verified");
  });
  const prepare = (sourceCheckout: string, sourceRepositoryUrl?: string) =>
    prepareExternalPublication(
      fixture.file,
      { ...source, sourceRepositoryUrl, repository: repositoryUrl },
      { environment: fixture.environment, sourceCheckout, credentials },
    );
  await expect(prepare(fixture.repository, repositoryUrl)).rejects.toThrow(
    /scanned Git directory/,
  );
  expect(credentials).not.toHaveBeenCalled();
  await expect(
    prepare(join(fixture.repository, "infra", "net")),
  ).rejects.toThrow("Scanned directory verified");
});

test("Cloud rejects an unverifiable Git scan URL even with a declared remote", async () => {
  await using fixture = await checkout();
  await fixture.writeJson({
    ...single,
    path: "git::http://github.com/example/other.git",
  });
  await expect(
    prepareExternalPublication(
      fixture.file,
      { ...source, repository: repositoryUrl },
      { environment: fixture.environment, sourceCheckout: fixture.repository },
    ),
  ).rejects.toThrow(/verified HTTPS Git scan URL/);
});

test("CrowdStrike keeps distinct Git paths on an unknown host", async () => {
  await using fixture = await checkout();
  const url = "https://git.example.test/team/repo";
  fixture.git("remote", "set-url", "origin", url);
  await fixture.writeJson({ ...report, path: "git::" + url + ".git" });
  await expect(fixture.prepare({ sourceRepositoryUrl: url })).rejects.toThrow(
    /different repository/u,
  );
  await fixture.writeJson({ ...report, path: "git::" + url });
  expect(
    (await fixture.prepare({ sourceRepositoryUrl: url }))
      .matchesRepositoryRemote,
  ).toBe(true);
});
