import { expect, test } from "bun:test";
import { normalizeArmorCodeFindings } from "../src/armorcode-findings.js";
import { wireJson } from "../src/record.js";
import { localReportFixture } from "./external-findings-local-helpers.js";
import {
  createPublicationFixture,
  options,
} from "./support/publication-fixture.js";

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

const sast = {
  id: 1,
  title: "Unchecked index",
  scanType: ["SAST"],
  repositoryUrl,
};
const sca = { id: 2, title: "Vulnerable package", scanType: ["SCA"] };
const equivalent = {
  ...sca,
  sourceRepositoryUrl: repositoryUrl,
  repositoryUrl: repositoryUrl + ".git",
  repository: { url: repositoryUrl + "/" },
};
const conflicts = [
  { ...equivalent, repositoryUrl: other },
  { ...equivalent, repository: other },
  { ...equivalent, repository: { url: other } },
];

test("ArmorCode maps INFO severity and lists each CWE once", () => {
  const row = {
    ...sast,
    severity: "INFO",
    cwe: ["20", 79, "CWE-129"],
    cwesStrings: ["CWE-20", "CWE-79", "CWE-129"],
  };
  const [finding] = normalizeArmorCodeFindings([row]).findings;
  expect(finding?.evidence).toMatchObject({
    severity: "informational",
    details: { weakness_ids: ["CWE-20", "CWE-79", "CWE-129"] },
    source_data: row,
  });
});

test("ArmorCode checks every repository field against the checkout", async () => {
  await using fixture = await checkout();
  await fixture.writeJson([equivalent]);
  const { preview } = await fixture.prepare();
  expect(preview.findings[0]?.evidence.source_data).toEqual(equivalent);
  await fixture.prepareNormalized(preview);
  const mismatch = /single source repository/iu;
  for (const row of conflicts) {
    await fixture.writeJson([row]);
    await expect(fixture.prepare()).rejects.toThrow(mismatch);
    preview.findings[0]!.evidence.source_data = row;
    await expect(fixture.prepareNormalized(preview)).rejects.toThrow(mismatch);
  }
});

const cloud = createPublicationFixture();
const selection = {
  ...options,
  provider: "armorcode" as const,
  sourceRepositoryUrl: repositoryUrl,
};

test("ArmorCode accepts equivalent repository fields in Cloud", async () => {
  const report = [equivalent];
  const f = await cloud(report, repositoryUrl);
  const file = await f.prepareFile(selection);
  const replay = await f.prepareNormalized(
    normalizeArmorCodeFindings(report),
    selection,
  );
  expect(file.preview.findings[0]?.evidence.source_data).toEqual(equivalent);
  expect(replay.preview.findings).toEqual(file.preview.findings);
  expect(f.posts).toHaveLength(0);
});

test("ArmorCode rejects conflicting Cloud repositories with or without a matching alias", async () => {
  const mismatch = "does not match the selected Cloud repository";
  for (const row of [{ ...sca, repositoryUrl: other }, ...conflicts]) {
    const report = { data: { findings: [sast, row] } };
    const f = await cloud(report, repositoryUrl);
    await expect(f.prepareFile(selection)).rejects.toThrow(mismatch);
    await expect(
      f.prepareNormalized(normalizeArmorCodeFindings(report), selection),
    ).rejects.toThrow(mismatch);
    expect(f.posts).toHaveLength(0);
  }
});

test("the API envelope binds generic findings to the same checkout as native SAST rows", async () => {
  await using fixture = await checkout();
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
    const ipv6 = "https://[::1]:non-numeric/finding";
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
        { id: 12, title: "IPv6 named port", url: ipv6 },
      ],
      target,
    );
    const urls = findings.map((f) => f.evidence.url);
    expect(urls).toEqual([link, link, null, null, null, scoped, future, ipv6]);
    expect(excluded.map((e) => e.position)).toEqual([6, 7, 8, 11]);
  },
);

test.each(["local", "cloud"] as const)(
  "malformed ArmorCode links stay in the source record for %s imports",
  (target) => {
    const links = [
      "https://\\/user@example.test/1",
      "https://exa\nmple.test/2",
      "https://example.test/3\u001b[2J",
    ];
    const rows = links.map((findingUrl, id) => ({
      id: id + 1,
      title: "Example",
      url: " ",
      findingUrl,
    }));
    const { findings, excluded } = normalizeArmorCodeFindings(
      [...rows, { id: 4, title: "Bad primary", url: links[0] }],
      target,
    );
    expect(findings.map(({ evidence }) => evidence.url)).toEqual([
      null,
      null,
      null,
    ]);
    expect(findings.map(({ evidence }) => evidence.source_data)).toEqual(rows);
    expect(excluded.map(({ position }) => position)).toEqual([4]);
  },
);

test("ArmorCode excludes non-object rows without losing neighboring evidence", () => {
  const row = { id: 42, title: "Retained", extra: { metric: 1 } };
  expect(normalizeArmorCodeFindings([null, row, []])).toMatchObject({
    read: 3,
    excluded: [1, 3].map((position) => ({
      position,
      source_finding_id: null,
      reason: "ArmorCode finding must be an object.",
    })),
    findings: [{ source_finding_id: "42", evidence: { source_data: row } }],
  });
});

test("a rounded ArmorCode ID cannot displace an exact one", async () => {
  await using fixture = await checkout();
  const raw = wireJson.rawJSON;
  await fixture.writeJson([
    { id: raw("1.0000000000000001"), title: "Inexact" },
    { findingId: raw("100e-2"), title: "Exact" },
    { id: raw("9007199254740993"), title: "Unsafe" },
    { id: "9007199254740993", title: "Text" },
  ]);
  const { preview } = await fixture.prepare();
  expect(preview.findings.map((row) => row.source_finding_id)).toEqual([
    "1",
    "9007199254740993",
  ]);
  expect(preview.excluded.map((row) => row.position)).toEqual([1, 3]);
});

test("ArmorCode validates numeric data as report metadata", async () => {
  await using fixture = await checkout();
  await fixture.writeJson({
    data: wireJson.rawJSON("0.10000000000000001"),
    findings: [sca],
  });
  await expect(fixture.prepare()).rejects.toThrow("loses precision");
});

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

test.each(["local", "cloud"] as const)(
  "normalizes ArmorCode paths and CVEs without losing %s source records",
  (target) => {
    const cve = "CVE-2026-0101";
    const longId = "é".repeat(257);
    const longPath = "a".repeat(2049);
    const link = "https://armorcode.example/1";
    const rows = [
      { locations: [], filePath: "src\\a.ts", lineNumber: 27, cve },
      {
        locations: [
          { path: "../outside" },
          { path: "C:\\app\\web.config" },
          { path: "./deploy/nginx.yaml", line: 8 },
          { path: "/build/b.ts", filePath: "b.ts", line: 0, startLine: 9 },
        ],
        filePath: "fallback.ts",
        cve: ["", "   ", cve, " " + cve],
      },
      { locations: [{ path: "deploy/." }], location: { file: "src/c.ts" } },
      { location: { path: "https://app.example/status" }, filePath: "d.ts" },
      { location: { path: "/etc/service.conf" } },
      { filePath: "e.ts", cve: longId, url: " ", findingUrl: link },
      { locations: [], filePath: longPath, cve },
    ].map((row, id) => ({ title: "Example", id, ...row }));
    const { findings, excluded } = normalizeArmorCodeFindings(rows, target);
    expect(excluded).toEqual([]);
    const evidence = findings.map((f) => f.evidence);
    expect(evidence.map((e) => e.source_data)).toEqual(rows);
    const local = target === "local";
    expect(evidence.map((e) => e.locations)).toEqual([
      [{ path: "src/a.ts", line: 27 }],
      [
        { path: "deploy/nginx.yaml", line: 8 },
        { path: "b.ts", line: 9 },
      ],
      [{ path: "src/c.ts", line: null }],
      [{ path: "d.ts", line: null }],
      [],
      [{ path: "e.ts", line: null }],
      local ? [{ path: longPath, line: null }] : [],
    ]);
    expect(evidence.map((e) => e.advisory_ids)).toEqual([
      [cve],
      [cve],
      [],
      [],
      [],
      local ? [longId] : [],
      [cve],
    ]);
    expect(evidence[5]?.url).toBe(link);
  },
);
