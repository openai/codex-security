import { expect, test } from "bun:test";
import { normalizeArmorCodeFindings } from "../src/armorcode-findings.js";
import { localReportFixture } from "./external-findings-local-helpers.js";

const repositoryUrl = "https://github.com/example/project";
const other = "https://github.com/example/other";
const checkout = () =>
  localReportFixture(
    "armorcode.json",
    { provider: "armorcode", sourceKey: "org/app" },
    { remote: repositoryUrl },
  );

test("a declared checkout admits SAST rows and preserves both scanner links in storage", async () => {
  await using fixture = await checkout();
  const row = {
    findingId: "AC-42",
    name: "Buffer index access",
    location: { filePath: "src/buffer.ts", startLine: 18 },
    severity: "HIGH",
    description: "Query: Buffer index access",
    mitigation: "Validate the buffer index.",
    source: "Checkmarx",
    status: "OPEN",
    toolStatusOriginal: "TO VERIFY",
    scanType: ["SAST"],
    ruleId: ["CX-101"],
    cwe: "CWE-129",
    url: "https://scanner.example/findings/42",
    findingUrl: "https://armorcode.example/findings/42",
  };
  await fixture.writeJson({ findings: [row] });
  await expect(fixture.prepare({ sourceRepositoryUrl: other })).rejects.toThrow(
    /does not match/iu,
  );
  const plan = await fixture.prepare({ sourceRepositoryUrl: repositoryUrl });
  await plan.import();
  const [stored] = await fixture.read();
  expect(stored).toMatchObject({
    sourceFindingId: "AC-42",
    evidence: {
      title: row.name,
      severity: "high",
      locations: [{ path: "src/buffer.ts", line: 18 }],
      url: row.url,
      description: row.description,
      details: {
        kind: "sast",
        repository: { url: repositoryUrl },
        source_status: row.status,
        scanner_origin: "Checkmarx",
        scanner_verdict: "TO VERIFY",
        rule: { id: "CX-101" },
        weakness_ids: ["CWE-129"],
        remediation_instructions: row.mitigation,
      },
    },
  });
  expect(stored?.evidence.source_data).toEqual(row);
});

test("the API envelope binds generic findings to the same checkout as native SAST rows", async () => {
  await using fixture = await checkout();
  const sast = {
    id: 1,
    title: "Unchecked index",
    scanType: ["SAST"],
    repositoryUrl,
  };
  const config = {
    id: 1097722461,
    title: "Container(s) run as root",
    severity: "CRITICAL",
    description: "Container is configured to run as root.",
    mitigation: "Set runAsUser to a non-zero ID.",
    findingUrl: "https://armorcode.example/findings/1097722461",
    filePath: "deploy/workload.yaml",
    lineNumber: 12,
    lastUpdated: 1792740664000,
    cve: ["CVE-2099-1001"],
    repository: { url: repositoryUrl },
  };
  const report = { data: { findings: [sast, config] }, success: true };
  await fixture.writeJson(report);
  const { preview } = await fixture.prepare();
  expect(preview.findings).toMatchObject([
    { evidence: { details: { repository: { url: repositoryUrl } } } },
    {
      source_finding_id: "1097722461",
      evidence: {
        severity: "critical",
        description:
          "Container is configured to run as root.\n\nMitigation: Set runAsUser to a non-zero ID.",
        url: config.findingUrl,
        locations: [{ path: "deploy/workload.yaml", line: 12 }],
        source_updated_at: 1792740664,
        advisory_ids: ["CVE-2099-1001"],
      },
    },
  ]);

  config.repository.url = other;
  await fixture.writeJson(report);
  await expect(fixture.prepare()).rejects.toThrow(/single source repository/iu);
  preview.findings[1]!.evidence.source_data = config;
  await expect(fixture.prepareNormalized(preview)).rejects.toThrow(
    /single source repository/iu,
  );
});

test.each(["local", "cloud"] as const)(
  "ArmorCode validates primary links and drops invalid optional links in %s imports",
  (target) => {
    const link = "https://armorcode.example/1";
    const scoped = "https://[fe80::1%25eth0]/finding/1";
    const future = "https://[vF.example]:service/finding/2";
    const { findings, excluded } = normalizeArmorCodeFindings(
      [
        { id: 1, title: "Primary", findingUrl: link },
        { id: 2, title: "Optional", url: " ", findingUrl: link },
        { id: 3, title: "Bad host", url: "", findingUrl: "https://bad host" },
        { id: 4, title: "Unsafe", url: "", findingUrl: "https://user@host" },
        { id: 5, title: "No link" },
        { id: 6, title: "Bad host", findingUrl: "https://bad host" },
        { id: 7, title: "Bad port", url: null, findingUrl: "https://host:bad" },
        { id: 8, title: "Relative", findingUrl: "/relative" },
        { id: 9, title: "Scoped IPv6", findingUrl: scoped },
        { id: 10, title: "IPvFuture", url: future },
        { id: 11, title: "Bad host", url: "https://[example.test]/1" },
      ],
      target,
    );
    const urls = findings.map((f) => f.evidence.url);
    expect(urls).toEqual([link, link, null, null, null, scoped, future]);
    expect(excluded.map((e) => e.position)).toEqual([6, 7, 8, 11]);
  },
);

test("numeric and text aliases for the same ArmorCode ID exclude both rows", async () => {
  await using fixture = await checkout();
  await fixture.writeJson([
    { id: 42, title: "First" },
    { findingId: "42", title: "Second" },
    { id: 43, title: "Third" },
  ]);
  const { preview } = await fixture.prepare();
  expect(preview.findings).toMatchObject([{ source_finding_id: "43" }]);
  expect(preview.excluded).toMatchObject([
    { source_finding_id: "42", position: 1 },
    { source_finding_id: "42", position: 2 },
  ]);
});
