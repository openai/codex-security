import { expect, test } from "bun:test";
import example from "../../../examples/tenzai/findings.json";
import { main } from "../src/cli.js";
import { wireJson } from "../src/hosted-scanner-http.js";
import { collectTenzaiFindings } from "../src/tenzai-findings.js";
import { dependencies } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";

const testId = "11111111-2222-4333-8444-555555555555";
const finding = { ...example[0]!, testId, cvssV4Score: 6.9 };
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
const remoteTest = { id: testId, applicationId: finding.appId };

function service(...replies: object[]) {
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
  const remote = service(remoteTest, first, last);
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
      service(remoteTest, { total: 2, items: [finding, second] }),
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

const withPage = (changes: object) => [
  remoteTest,
  first,
  { ...last, ...changes },
];
const withRow = (changes: object) =>
  withPage({ items: [{ ...second, ...changes }] });
const withNumber = (token: string) =>
  withRow({ evidence: [{ value: wireJson.rawJSON(token) }] });

test.each([
  ["application ID", [{ id: testId }]],
  ["different Test", [{ ...remoteTest, id: second.id }]],
  ["loses precision", withNumber("0.1234567890123456789")],
  ["safe integer", withNumber("9007199254740993")],
  ["finite", withNumber("1e400")],
  ["UUID", withRow({ id: "different" })],
  [second.id, withRow({ id: testId })],
  ["incomplete", withPage({ items: [] })],
  ["repeated", withPage({ items: [finding] })],
  ["changed", withPage({ page: 3 })],
  ["changed", withPage({ pages: 3 })],
  ["changed", withPage({ total: 3 })],
  ["one Test", withRow({ testId: second.id })],
  ["one Test", withRow({ appId: second.id })],
  ["2 findings matching", withRow({ displayId: "FIND-1" })],
] as const)("rejects an invalid response %# (%s)", async (error, replies) => {
  const findingIds = [finding.displayId, second.id];
  await expect(
    collectTenzaiFindings({ testId, findingIds }, service(...replies)),
  ).rejects.toThrow(error);
});
