import { expect, test } from "bun:test";
import example from "../../../examples/tenzai/findings.json";
import { main } from "../src/cli.js";
import {
  collectTenzaiFindings,
  readTenzaiFindings,
} from "../src/tenzai-findings.js";
import { dependencies } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";
import { fileReader } from "./support/local-only-import.js";

const testId = "11111111-2222-4333-8444-555555555555";
const finding = { ...example[0]!, testId };
const second = {
  ...finding,
  id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
  displayId: "FIND-2",
};
const environment = {
  TENZAI_API_URL: "https://tenzai.example.test",
  TENZAI_SERVICE_ACCOUNT_TOKEN: "synthetic",
  TENZAI_ORG_ID: "50000000-0000-4000-8000-000000000001",
};
const read = fileReader(readTenzaiFindings, {
  provider: "tenzai",
  sourceKey: "example/test",
  sourceRepositoryUrl: "https://github.com/example/project",
});

function service(...pages: { items: readonly unknown[]; total: number }[]) {
  const replies = [{ id: testId, applicationId: finding.appId }, ...pages];
  return {
    environment,
    async fetch(url: URL, init: RequestInit) {
      const base = `/v1/tests/${testId}`;
      const page = pages.length + 1 - replies.length;
      expect(url.origin).toBe(environment.TENZAI_API_URL);
      expect(url.pathname).toBe(page ? `${base}/findings` : base);
      if (page) expect(url.searchParams.get("page")).toBe(String(page));
      expect(url.searchParams.get("org_id")).toBe(environment.TENZAI_ORG_ID);
      expect(init.method).toBe("GET");
      expect(new Headers(init.headers).get("authorization")).toBe(
        "Bearer synthetic",
      );
      return Response.json(replies.shift());
    },
  };
}

test.each([
  { name: "the full test", flags: [], expected: [finding, second] },
  {
    name: "one display ID",
    flags: ["--finding-id", second.displayId],
    expected: [second],
  },
])(
  "import tenzai collects $name across pages for the local reader",
  async ({ flags, expected }) => {
    const remote = service(
      { total: 2, items: [finding] },
      { total: 2, items: [second] },
    );
    const cli = createCliTest(main);
    const status = await cli.runCli(
      [
        "import",
        "tenzai",
        "0WCfTonfsFCDyJRADVk41d",
        ...flags,
        "--format",
        "json",
      ],
      { ...dependencies({ environment }), hostedScannerFetch: remote.fetch },
    );
    expect(status, cli.stderr.text()).toBe(0);
    const result = JSON.parse(cli.stdout.text());
    expect(result).toEqual(expected);
    const imported = await read(result);
    expect(imported.findings.map((f) => f.source_finding_id)).toEqual(
      expected.map((f) => f.id),
    );
  },
);

test("collectTenzaiFindings keeps the requested selection while collecting", async () => {
  const findingIds = [second.id.toUpperCase(), finding.displayId];
  const pending = collectTenzaiFindings(
    { testId, findingIds },
    service({ total: 2, items: [finding, second] }),
  );
  findingIds.length = 0;
  expect(await pending).toEqual([second, finding]);
  expect(
    await collectTenzaiFindings(
      { testId, findingIds },
      service({ total: 1, items: [finding] }),
    ),
  ).toEqual([]);
});

test.each([
  [{ total: 2, items: [] }, "incomplete"],
  [{ total: 2, items: [finding] }, "repeated"],
  [{ total: 3, items: [second] }, "changed"],
  [{ total: 2, items: [{ ...second, testId: second.id }] }, "one Test"],
  [{ total: 2, items: [{ ...second, appId: second.id }] }, "one Test"],
  [
    { total: 2, items: [{ ...second, displayId: finding.displayId }] },
    "2 findings matching",
  ],
] as const)(
  "rejects a selection with a conflicting second page %#",
  async (next, error) => {
    await expect(
      collectTenzaiFindings(
        { testId, findingIds: [finding.displayId] },
        service({ total: 2, items: [finding] }, next),
      ),
    ).rejects.toThrow(error);
  },
);

test("fails instead of returning a partial selection when a finding is absent", async () => {
  const remote = service({ total: 1, items: [finding] });
  await expect(
    collectTenzaiFindings(
      { testId, findingIds: [finding.id, second.id] },
      remote,
    ),
  ).rejects.toThrow(second.id);
});
