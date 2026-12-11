import { expect, test } from "bun:test";
import example from "../../../examples/tenzai/findings.json";
import { main } from "../src/cli.js";
import { collectTenzaiFindings } from "../src/tenzai-findings.js";
import { dependencies } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";

const testId = "11111111-2222-4333-8444-555555555555";
const finding = { ...example[0]!, testId };
const second = {
  ...finding,
  id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
  displayId: "FIND-2",
};
const first = { page: 1, pages: 2, total: 2, items: [finding] };
const last = { ...first, page: 2, items: [second] };
const environment = {
  TENZAI_API_URL: "https://tenzai.example.test",
  TENZAI_SERVICE_ACCOUNT_TOKEN: "synthetic",
  TENZAI_ORG_ID: "50000000-0000-4000-8000-000000000001",
};
function service(...pages: object[]) {
  const replies = [{ id: testId, applicationId: finding.appId }, ...pages];
  let page = 0;
  return {
    environment,
    async fetch(url: URL, init: RequestInit) {
      const path = page ? `/findings?page=${page}&size=100&` : "?";
      expect(url.href).toBe(
        `${environment.TENZAI_API_URL}/v1/tests/${testId}${path}org_id=${environment.TENZAI_ORG_ID}`,
      );
      expect(init).toMatchObject({
        method: "GET",
        redirect: "error",
        headers: { authorization: "Bearer synthetic" },
      });
      return Response.json(replies[page++]);
    },
  };
}

test("import tenzai collects native JSON for all pages", async () => {
  const remote = service(first, last);
  const cli = createCliTest(main);
  const status = await cli.runCli(
    ["import", "tenzai", "0WCfTonfsFCDyJRADVk41d", "--format", "json"],
    { ...dependencies({ environment }), hostedScannerFetch: remote.fetch },
  );
  expect(status, cli.stderr.text()).toBe(0);
  expect(JSON.parse(cli.stdout.text())).toEqual([finding, second]);
});

test("collectTenzaiFindings keeps the requested selection while collecting", async () => {
  const findingIds = [second.id.toUpperCase(), "FIND-1", "FIND-2"];
  const collect = () =>
    collectTenzaiFindings(
      { testId, findingIds },
      service({ total: 2, items: [finding, second] }),
    );
  const pending = collect();
  findingIds.length = 0;
  expect(await pending).toEqual([second, finding]);
  expect(await collect()).toEqual([]);
});

test.each(["/?", "/#", "/path"])(
  "rejects API origin suffix %s before authenticating",
  async (suffix) => {
    const environment = { TENZAI_API_URL: "https://example.test" + suffix };
    await expect(
      collectTenzaiFindings({ testId }, { environment }),
    ).rejects.toThrow("HTTPS origin");
  },
);

test.each([
  [{ items: [{ ...second, id: "different" }] }, "UUID"],
  [
    { items: [{ ...second, id: "cccccccc-cccc-4ccc-8ddd-eeeeeeeeeeee" }] },
    second.id,
  ],
  [{ items: [] }, "incomplete"],
  [{ items: [finding] }, "repeated"],
  [{ page: 3 }, "changed"],
  [{ pages: 3 }, "changed"],
  [{ total: 3 }, "changed"],
  [{ items: [{ ...second, testId: second.id }] }, "one Test"],
  [{ items: [{ ...second, appId: second.id }] }, "one Test"],
  [{ items: [{ ...second, displayId: "FIND-1" }] }, "2 findings matching"],
] as const)(
  "rejects a selection with a conflicting second page %#",
  async (next, error) => {
    await expect(
      collectTenzaiFindings(
        { testId, findingIds: [finding.displayId, second.id] },
        service(first, { ...last, ...next }),
      ),
    ).rejects.toThrow(error);
  },
);
