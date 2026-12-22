import { expect, test } from "bun:test";
import { writeFile } from "node:fs/promises";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import {
  normalizeVeracodeFindings,
  readVeracodeFindings,
  veracodeReportRepositories,
} from "../src/veracode-findings.js";
import {
  veracodeMixedPolicyPage,
  veracodePolicyPage,
  veracodePolicyRow,
} from "./support/veracode-import-fixtures.js";

const repository = "https://vcs.example.test/org/application";
const normalize = (input: unknown, target: "cloud" | "local" = "cloud") =>
  normalizeVeracodeFindings(input, repository, target);
const otherApp = "00000000-0000-4000-8000-000000000002";

function capture() {
  return [0, 1, 2].map((number) =>
    veracodePolicyPage([veracodePolicyRow(number + 1)], {
      number,
      size: 1,
      total: 3,
    }),
  );
}

test("preserves the selected finding independently of collection metadata and caller mutations", () => {
  const row = {
    ...veracodePolicyRow(),
    count: 4,
    violates_policy: false,
    extra: { retained: [1] },
  };
  const report = veracodePolicyPage([row]);
  const result = normalize({
    ...report,
    build: "unrelated collection snapshot",
  });
  expect(result.read).toBe(1);
  expect(result.excluded).toEqual([]);
  const { evidence } = result.findings[0]!;
  expect(evidence).toMatchObject({
    title: "Example category",
    severity: "high",
    description: row.description,
    locations: [],
    code_revision: null,
    source_scan_id: null,
    details: {
      kind: "sast",
      source_status: "OPEN",
      weakness_ids: ["CWE-79"],
      repository: { url: repository },
    },
  });
  const original = structuredClone(row);
  expect(evidence.source_data).toEqual({
    sourceRepositoryUrl: repository,
    applicationUrl: report._links.application.href,
    row: original,
  });
  row.extra.retained.push(2);
  expect(evidence.source_data?.["row"]).toEqual(original);
});

test("accepts schema and expanded CWE and category fields under one policy flaw identity", () => {
  const mixed = veracodeMixedPolicyPage();
  mixed._links.self.href += "&cwe=79";
  const result = normalize(mixed);
  expect(result.findings).toHaveLength(2);
  for (const [index, finding] of result.findings.entries())
    expect(finding.evidence).toMatchObject({
      title: "Example category",
      details: { weakness_ids: ["CWE-79"] },
      source_data: { row: mixed._embedded.findings[index] },
    });
  mixed._links.self.href += "&finding_category=4";
  expect(() => normalize(mixed)).toThrow(/finding_category ID/);
});

test("canonical severity covers the six native levels and malformed levels are not guessed", () => {
  const rows = [0, 1, 2, 3, 4, 5, 6, -1, 1.5].map((severity, index) => {
    const row = veracodePolicyRow(index + 1);
    row.finding_details.severity = severity;
    return row;
  });
  const result = normalize(veracodePolicyPage(rows));
  expect(result.findings.map(({ evidence }) => evidence.severity)).toEqual([
    "informational",
    "low",
    "low",
    "medium",
    "high",
    "critical",
  ]);
  expect(result.excluded.map(({ position }) => position)).toEqual([7, 8, 9]);
});

test("orders pages by number and matches equivalent HAL selections across links", () => {
  const pages = capture().reverse();
  for (const page of pages) {
    page._links.self.href = page._links.self.href.replace(
      /&page=\d+&size=\d+/u,
      "",
    );
    for (const [rel, link] of Object.entries(page._links)) {
      if (rel === "application") continue;
      link.href +=
        rel === "self"
          ? "&cwe=079,89&finding_category=04,20&include_annot=TRUE"
          : "&cwe=89&cwe=79&finding_category=20,4&include_annot=true";
    }
  }
  expect(
    normalize(pages).findings.map((f) => f.evidence.source_data?.["row"]),
  ).toEqual([1, 2, 3].map(veracodePolicyRow));
  const next = pages[2]!._links.next!;
  const url = next.href;
  next.href = url.replace("&size=1", "");
  expect(() => normalize(pages)).toThrow(/size/);
  next.href = url.replace("&page=1", "");
  expect(() => normalize(pages)).toThrow(/page/);
  next.href = url.replace("89", "88");
  expect(() => normalize(pages)).toThrow(/selection/);
});

test("requires an exact sequence of compatible complete pages", () => {
  const rows = Array.from({ length: 8 }, (_, i) => veracodePolicyRow(i + 1));
  const page = (number: number, size = 4, total = 7) =>
    veracodePolicyPage(
      rows.slice(number * size, Math.min(total, (number + 1) * size)),
      { number, size, total },
    );
  const first = page(0);
  const last = page(1);
  const badNumber = page(0);
  // Disjoint rows make the repeated page number itself the only contradiction.
  badNumber._embedded.findings = rows.slice(4, 8);
  const filtered = page(1);
  for (const [rel, link] of Object.entries(filtered._links))
    if (rel !== "application") link.href += "&violates_policy=true";
  expect(normalize([last, first]).read).toBe(7);
  for (const pages of [
    [first],
    [first, badNumber],
    [first, page(1, 4, 8)],
    [first, page(1, 5)],
    [first, filtered],
  ])
    expect(() => normalize(pages)).toThrow("every Veracode page exactly once");
  expect(() =>
    normalize([first, { ...last, _embedded: { findings: [] } }]),
  ).toThrow("page counts");
  expect(() =>
    normalize([
      first,
      { ...last, _links: { ...last._links, next: first._links.self } },
    ]),
  ).toThrow("next page link");
});

test("a CWE-filtered capture retains static findings alongside unsupported manual findings", () => {
  const row = veracodePolicyRow();
  const page = veracodePolicyPage([row, row]);
  page._links.self.href = page._links.self.href.replace(
    "scan_type=STATIC",
    "cwe=79",
  );
  const manual = { ...row, scan_type: "MANUAL", finding_details: { cwe: 79 } };
  const report = normalize({ ...page, _embedded: { findings: [row, manual] } });
  expect(report.findings[0]?.evidence.source_data?.["row"]).toEqual(row);
  expect(report.excluded.map(({ position }) => position)).toEqual([2]);
});

test("checks explicit score, annotation and new-finding selections before retaining a row", () => {
  const row = veracodePolicyRow();
  const native = {
    ...row,
    finding_details: { ...row.finding_details, cvss: "9.1" },
    annotations: [{ comment: "Example annotation" }],
    finding_status: { ...row.finding_status, new: "false" },
  };
  const page = veracodePolicyPage([native]);
  const self = page._links.self.href;
  for (const [query, reason] of [
    ["cwe=89", "cwe"],
    ["finding_category=20", "finding_category"],
    ["cvss_gte=9.2", "cvss"],
    ["cvss=9", "cvss"],
    ["include_annot=false", "include_annot"],
    ["new=TRUE", "new"],
    ["new=false&new=true", "new"],
    ["severity=0", "severity"],
    ["severity=6", "severity"],
    ["severity=4&severity_gte=5", "severity"],
  ] as const) {
    page._links.self.href = self + "&" + query;
    expect(() => normalize(page)).toThrow(reason);
  }
  page._links.self.href =
    self + "&severity=4&severity_gte=4&cvss=9.10&include_annot=true";
  const first = {
    href: self + "&cvss=9.1&include_annot=TRUE&severity_gte=4&severity=4",
  };
  expect(
    normalize({ ...page, _links: { ...page._links, first } }).findings,
  ).toHaveLength(1);
  const rows = [false, true].map((value, index) => ({
    ...veracodePolicyRow(index + 1),
    finding_status: { ...row.finding_status, new: value },
  }));
  const all = veracodePolicyPage(rows);
  all._links.self.href += "&new=false&severity_gte=0";
  expect(normalize(all).findings).toHaveLength(2);
});

test("accepts scoped empty pages and rejects error responses or missing HAL metadata", () => {
  const empty = veracodePolicyPage([]);
  const { _embedded, ...omitted } = empty;
  const none = { read: 0, findings: [], excluded: [] };
  expect(normalize(omitted)).toEqual(none);
  expect(
    normalize({ ...empty, page: { ...empty.page, total_pages: 1 } }),
  ).toEqual(none);
  expect(() =>
    normalize({ ...omitted, page: veracodePolicyPage().page }),
  ).toThrow("_embedded");
  for (const input of [
    [],
    { scan_status: "SUCCESS", findings: [] },
    { ...empty, status: 403 },
    { ...empty, error: "unavailable" },
    { ...empty, _embedded: { findings: [], errors: [{ detail: "failed" }] } },
    { ...empty, _embedded: {} },
    { ...empty, page: { ...empty.page, total_elements: "0" } },
    { ...empty, _links: { self: empty._links.self } },
  ])
    expect(() => normalize(input)).toThrow();
});

test("detects overlap in unfiltered pages without conflating issues from different engines", () => {
  const pages = capture();
  for (const page of pages)
    for (const link of Object.values(page._links))
      link.href = link.href.replace("scan_type=STATIC&", "");
  const dynamic = { ...veracodePolicyRow(1), scan_type: "DYNAMIC" };
  pages[1]!._embedded.findings = [dynamic];
  expect(normalize(pages).excluded.map((row) => row.position)).toEqual([2]);
  pages[2]!._embedded.findings = [dynamic];
  expect(() => normalize(pages)).toThrow(/Overlapping/);
});

test("never widens the app, host, sandbox or requested engine, including through HAL links", () => {
  const page = veracodePolicyPage();
  const row = veracodePolicyRow();
  const self = page._links.self.href;
  for (const href of [
    self.replace("scanner.example.test", "other.example.test"),
    self.replace(row.context_guid, otherApp),
    self.replace("STATIC", "DYNAMIC"),
    self + `&context=${row.context_guid}`,
    self + "&scan_type=STATIC",
    self + "&sca_dep_mode=DIRECT",
    self + "&sca_scan_mode=UPLOAD",
    self.replace("page=0", "page=1"),
    self.replace("size=20", "size=1"),
    self.replace("/findings", "/summary"),
    self.replace("/findings", "/wrong/../findings"),
    self + "#fragment",
  ])
    expect(() =>
      normalize({ ...page, _links: { ...page._links, self: { href } } }),
    ).toThrow();
  for (const finding of [
    { ...row, issue_id: 2, context_type: "SANDBOX" },
    { ...row, issue_id: 2, context_guid: otherApp },
    { ...row, scan_type: "DYNAMIC" },
  ])
    expect(() => normalize(veracodePolicyPage([row, finding]))).toThrow();
  expect(() =>
    normalize({
      ...page,
      _links: {
        ...page._links,
        sca: {
          href: self.replace("scanner.example.test", "other.example.test"),
        },
      },
    }),
  ).toThrow(/origin/);
  const mixed = capture();
  mixed[1] = JSON.parse(
    JSON.stringify(mixed[1]).replaceAll(row.context_guid, otherApp),
  );
  expect(() => normalize(mixed)).toThrow(/application/);
  const moved = JSON.parse(
    JSON.stringify(page).replaceAll(
      "scanner.example.test",
      "other.example.test",
    ),
  );
  const other = JSON.parse(
    JSON.stringify(page).replaceAll(row.context_guid, otherApp),
  );
  expect(
    new Set(
      [page, moved, other].map(
        (value) => normalize(value).findings[0]!.source_finding_id,
      ),
    ).size,
  ).toBe(3);
});

test("optional HAL query templates are not sandbox scope, and discovery links do not select SCA", () => {
  const row = veracodePolicyRow();
  const page = veracodePolicyPage([row]);
  const path = page._links.self.href.split("?")[0]!;
  const template = "{&context,severity,severity_gte,scan_type}";
  const links = {
    ...page._links,
    self: { href: `${path}?violates_policy=true${template}`, templated: true },
    sca: {
      href: `${path}?violates_policy=true&scan_type=SCA${template}`,
      templated: true,
    },
  };
  const self = links.self;
  const custom = (value: object) =>
    normalize({ ...page, _links: { ...links, self: value } });
  expect(() =>
    custom({ ...self, href: self.href.replace("{&", "{?") }),
  ).toThrow("HAL URL");
  expect(() => custom({ href: self.href })).toThrow("HAL URL");
  expect(() =>
    custom({ ...self, href: self.href.replace("=true", "=false") }),
  ).toThrow("violates_policy");
  const rows = [
    row,
    { ...row, scan_type: "DYNAMIC" },
    { ...row, scan_type: "SCA" },
  ];
  const result = normalize({ ...veracodePolicyPage(rows), _links: links });
  expect(result.read).toBe(3);
  expect(result.findings).toHaveLength(1);
  expect(result.excluded.map(({ position }) => position)).toEqual([2, 3]);
});

test("declared totals cannot hide duplicate issues; malformed IDs do not consume valid occurrences", () => {
  const sparse = veracodePolicyPage();
  delete sparse._embedded.findings[0];
  expect(() => normalize(sparse)).toThrow(
    "Veracode finding must be an object.",
  );
  const valid = veracodePolicyRow(3);
  expect(() =>
    normalize(veracodePolicyPage([valid, veracodePolicyRow(2), valid])),
  ).toThrow(/duplicate|overlap/i);
  const result = normalize(veracodePolicyPage([valid, veracodePolicyRow(0)]));
  expect(result.findings).toHaveLength(1);
  expect(result.excluded).toMatchObject([
    { position: 2, source_finding_id: null },
  ]);
});

test("prepared provenance binds the repository and native occurrence", () => {
  const [first, second] = normalize(
    veracodePolicyPage([veracodePolicyRow(), veracodePolicyRow(2)]),
  ).findings;
  const data = first!.evidence.source_data;
  const retained = (source_data: typeof data, id = first!.source_finding_id) =>
    veracodeReportRepositories(
      "veracode",
      [
        {
          source_finding_id: id,
          evidence: { ...first!.evidence, source_data },
        },
      ],
      "cloud",
    ).get(id);
  expect(retained(data)?.url).toBe(repository);
  expect(() => retained(data, second!.source_finding_id)).toThrow(
    /source finding ID/,
  );
  expect(() => retained({ ...data, row: null })).toThrow(/retained finding/);
  expect(() =>
    retained({
      ...data,
      row: { ...veracodePolicyRow(), context_guid: otherApp },
    }),
  ).toThrow(/context/);
  expect(
    retained(
      { applicationUrl: "https://scanner.example.test/dashboard" },
      "custom-issue-id",
    ),
  ).toBeUndefined();
  expect(() => retained(undefined)).toThrow(/source-repository-url/);
  expect(() =>
    normalizeVeracodeFindings(
      veracodePolicyPage([]),
      "https://vcs.example.test/org",
    ),
  ).toThrow("source-repository-url");
  expect(() =>
    retained({ ...data, sourceRepositoryUrl: repository + "?token=example" }),
  ).toThrow("source-repository-url");
});

test("a compressed Veracode row over the Cloud limit remains available locally", async () => {
  await using root = await scopedTemporaryDirectory("veracode-findings-");
  const path = join(root.path, "findings.json");
  const row = { ...veracodePolicyRow(), original: "x".repeat(270_000) };
  await writeFile(path, gzipSync(JSON.stringify(veracodePolicyPage([row]))));
  const cloud = await readVeracodeFindings(path, repository);
  expect(cloud.findings).toEqual([]);
  expect(cloud.excluded[0]?.reason).toMatch(/size|bytes|KiB/);
  const local = await readVeracodeFindings(path, repository, "local");
  expect(local.findings[0]?.evidence.source_data?.["row"]).toEqual(row);
});
