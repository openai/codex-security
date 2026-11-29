import { expect, test } from "bun:test";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { collectTenzaiFindings } from "../src/tenzai-collector.js";
import { readTenzaiFindings } from "../src/tenzai-findings.js";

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
function tenzai(rows: unknown[], options: { total?: number[] } = {}) {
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
        return Response.json({ id: testId, applicationId: appId });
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

  const report = await collectTenzaiFindings(
    { testId, findingIds: ["FIND-3", rows[0]!.id] },
    tenzai(rows),
  );

  expect(report.items.map((item) => item["displayId"])).toEqual([
    "FIND-3",
    "FIND-1",
  ]);
  expect(report).toMatchObject({ findingCount: 2, total: 2 });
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
  ).rejects.toThrow("must be the Test's UUID");
  expect(service.requests).toEqual([]);
});

test("uses a selected API origin and rejects one with a path", async () => {
  const service = tenzai([finding(1)]);
  const report = await collectTenzaiFindings(
    { testId, apiOrigin: "https://tenzai.example.test" },
    service,
  );
  expect(report.apiOrigin).toBe("https://tenzai.example.test");
  expect(service.requests[0]!.url.origin).toBe("https://tenzai.example.test");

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

  // A selected origin that disagrees with the environment's is refused before the token is used.
  const conflicting = tenzai([finding(1)]);
  await expect(
    collectTenzaiFindings(
      { testId, apiOrigin: "https://tenzai.example.test" },
      {
        ...conflicting,
        environment: {
          ...environment,
          TENZAI_API_URL: "https://eu.tenzai.example.test",
        },
      },
    ),
  ).rejects.toThrow("TENZAI_API_URL does not match");
  expect(conflicting.requests).toEqual([]);

  for (const apiOrigin of [
    "https://tenzai.example.test/v1",
    "http://tenzai.example.test",
  ])
    await expect(
      collectTenzaiFindings({ testId, apiOrigin }, tenzai([finding(1)])),
    ).rejects.toThrow("must be an https origin");
});

test("the saved collection is a report the Tenzai reader imports", async () => {
  const report = await collectTenzaiFindings(
    { testId },
    tenzai([finding(1), finding(2)]),
  );
  const directory = await mkdtemp(join(tmpdir(), "tenzai-collection-"));
  try {
    const path = join(directory, "tenzai.json");
    await writeFile(path, JSON.stringify(report));

    const imported = await readTenzaiFindings(
      path,
      "https://github.com/example/service",
    );

    expect(imported.findings.map((item) => item.source_finding_id)).toEqual(
      report.items.map((item) => item["id"] as string),
    );
    expect(imported.report).toMatchObject({ testId, appId });
    expect(
      imported.findings[0]!.evidence.source_data?.["finding"],
    ).toMatchObject({ displayId: "FIND-1", cvssV4Score: 6.9 });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
