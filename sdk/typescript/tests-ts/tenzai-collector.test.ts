import { expect, test } from "bun:test";
import { writeFile } from "node:fs/promises";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { join } from "node:path";
import { collectTenzaiFindings } from "../src/tenzai-collector.js";
import {
  readTenzaiFindings,
  tenzaiSourceRepository,
} from "../src/tenzai-findings.js";

const testId = "11111111-2222-4333-8444-555555555555";
const appId = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const environment = { TENZAI_SERVICE_ACCOUNT_TOKEN: "synthetic" };

function finding(index: number, overrides: Record<string, unknown> = {}) {
  return {
    id: `00000000-0000-4000-8000-${String(index).padStart(12, "0")}`,
    displayId: `FIND-${index}`,
    testId,
    appId,
    name: `Synthetic finding ${index}`,
    severity: "HIGH",
    description: "A synthetic description.",
    cvssV4Score: 6.9,
    ...overrides,
  };
}

/** Serve the Test lookup, then findings pages of `size` rows from `rows`. */
function tenzai(
  rows: unknown[],
  options: { total?: number[]; omitApp?: boolean } = {},
) {
  const requests: { url: URL; authorization: string | null }[] = [];
  let pageRequests = 0;
  return {
    requests,
    environment,
    fetch: async (url: URL, init: RequestInit) => {
      requests.push({
        url,
        authorization: new Headers(init.headers).get("authorization"),
      });
      if (!url.pathname.endsWith("/findings"))
        return Response.json({
          id: testId,
          applicationId: options.omitApp ? undefined : appId,
        });
      const page = Number(url.searchParams.get("page"));
      const size = Number(url.searchParams.get("size"));
      const total = options.total?.[pageRequests++] ?? rows.length;
      return Response.json({
        items: rows.slice((page - 1) * size, page * size),
        total,
        page,
        size,
        pages: Math.ceil(total / size),
      });
    },
  };
}

test("collects every page of one Test with the access token", async () => {
  const rows = Array.from({ length: 150 }, (_, index) => finding(index + 1));
  const service = tenzai(rows);

  const report = await collectTenzaiFindings({ testId }, service);

  expect(report).toMatchObject({
    apiOrigin: "https://api.tenzai.io",
    testId,
    appId,
    findingCount: 150,
    total: 150,
    page: 1,
    pages: 1,
  });
  expect(report.items.map((item) => item["id"])).toEqual(
    rows.map((row) => row.id),
  );
  expect(service.requests.map(({ url }) => url.pathname + url.search)).toEqual([
    `/v1/tests/${testId}`,
    `/v1/tests/${testId}/findings?page=1&size=100`,
    `/v1/tests/${testId}/findings?page=2&size=100`,
  ]);
  expect(
    service.requests.every(
      ({ authorization }) => authorization === "Bearer synthetic",
    ),
  ).toBe(true);
});

test("selects findings by display ID or UUID in the requested order", async () => {
  const rows = [finding(1), finding(2), finding(3)];

  const findingIds = ["FIND-3", rows[0]!.id];
  const pending = collectTenzaiFindings({ testId, findingIds }, tenzai(rows));
  findingIds.length = 0;
  const report = await pending;

  expect(report.items.map((item) => item["displayId"])).toEqual([
    "FIND-3",
    "FIND-1",
  ]);
  expect(report).toMatchObject({ findingCount: 2, total: 2 });
});

test("routes the test lookup and each findings page to the selected organization", async () => {
  const orgId = "50000000-0000-4000-8000-000000000001";
  const rows = Array.from({ length: 101 }, (_, index) => finding(index + 1));
  const service = tenzai(rows);
  const report = await collectTenzaiFindings(
    { testId },
    { ...service, environment: { ...environment, TENZAI_ORG_ID: orgId } },
  );
  expect(report.findingCount).toBe(101);
  expect(service.requests).toHaveLength(3);
  for (const { url } of service.requests)
    expect(url.searchParams.get("org_id")).toBe(orgId);
});

test("rejects a selected finding the Test does not contain", async () => {
  await expect(
    collectTenzaiFindings(
      { testId, findingIds: ["FIND-9"] },
      tenzai([finding(1)]),
    ),
  ).rejects.toThrow("has no finding matching FIND-9");
});

test("rejects one finding selected by both of its identifiers", async () => {
  const row = finding(1);
  await expect(
    collectTenzaiFindings(
      { testId, findingIds: ["FIND-1", row.id] },
      tenzai([row]),
    ),
  ).rejects.toThrow("Select each Tenzai finding once");
});

test("stops when findings change between pages", async () => {
  const rows = Array.from({ length: 150 }, (_, index) => finding(index + 1));
  await expect(
    collectTenzaiFindings({ testId }, tenzai(rows, { total: [150, 151] })),
  ).rejects.toThrow("changed across pages");
});

test("rejects a finding that belongs to another Test", async () => {
  await expect(
    collectTenzaiFindings(
      { testId },
      tenzai([finding(1, { testId: "99999999-2222-4333-8444-555555555555" })]),
    ),
  ).rejects.toThrow("different Test");
});

test("requires an access token and a Test UUID before any request", async () => {
  const service = tenzai([finding(1)]);
  await expect(
    collectTenzaiFindings({ testId }, { ...service, environment: {} }),
  ).rejects.toThrow("TENZAI_SERVICE_ACCOUNT_TOKEN");
  await expect(
    collectTenzaiFindings({ testId: "TEST-1" }, service),
  ).rejects.toThrow("must be a UUID or the 22-character ID");
  expect(service.requests).toEqual([]);
});

test("accepts the Test ID a console link carries", async () => {
  const service = tenzai([finding(1)]);

  const report = await collectTenzaiFindings(
    { testId: "0WCfTonfsFCDyJRADVk41d" },
    service,
  );

  expect(report.testId).toBe(testId);
  expect(service.requests[0]!.url.pathname).toBe(`/v1/tests/${testId}`);
});

test("uses a selected API origin and rejects one with a path", async () => {
  const fromEnvironment = tenzai([finding(1)]);
  await collectTenzaiFindings(
    { testId },
    {
      ...fromEnvironment,
      environment: {
        ...environment,
        TENZAI_API_URL: "https://eu.tenzai.example.test",
      },
    },
  );
  expect(fromEnvironment.requests[0]!.url.origin).toBe(
    "https://eu.tenzai.example.test",
  );

  for (const apiOrigin of [
    "https://tenzai.example.test/v1",
    "http://tenzai.example.test",
  ])
    await expect(
      collectTenzaiFindings(
        { testId },
        {
          ...tenzai([finding(1)]),
          environment: { ...environment, TENZAI_API_URL: apiOrigin },
        },
      ),
    ).rejects.toThrow("must be an https origin");
});

test("the saved collection is a report the Tenzai reader imports", async () => {
  const report = await collectTenzaiFindings(
    { testId },
    tenzai([finding(1, { appId: appId.toUpperCase() }), finding(2)]),
  );
  await using directory = await scopedTemporaryDirectory("tenzai-collection-");
  const path = join(directory.path, "tenzai.json");
  await writeFile(path, JSON.stringify(report));

  const imported = await readTenzaiFindings(
    path,
    "https://github.com/example/service",
  );

  expect(imported.findings.map((item) => item.source_finding_id)).toEqual(
    report.items.map((item) => item["id"] as string),
  );
  expect(imported.report).toMatchObject({ testId, appId });
  tenzaiSourceRepository(imported, "https://github.com/example/service", []);
  expect(imported.findings[0]!.evidence.source_data?.["finding"]).toMatchObject(
    { displayId: "FIND-1", cvssV4Score: 6.9 },
  );
});

test("enforces one application when the Test omits its application ID", async () => {
  const rows = [finding(1), finding(2, { appId: testId })];
  await expect(
    collectTenzaiFindings({ testId }, tenzai(rows, { omitApp: true })),
  ).rejects.toThrow("different Test or application");
});

test("retains the collection scope even when no findings identify it", async () => {
  const report = await collectTenzaiFindings({ testId }, tenzai([]));
  await using directory = await scopedTemporaryDirectory("tenzai-collection-");
  const path = join(directory.path, "tenzai.json");
  await writeFile(path, JSON.stringify(report));
  const read = () =>
    readTenzaiFindings(path, "https://github.com/example/service");
  expect((await read()).report).toMatchObject({ testId, appId });

  report.findingCount = 1;
  await writeFile(path, JSON.stringify(report));
  await expect(read()).rejects.toThrow("finding count");

  report.total = 1;
  report.items.push(finding(1, { testId: appId }));
  await writeFile(path, JSON.stringify(report));
  await expect(read()).rejects.toThrow("different Test or application");
});
