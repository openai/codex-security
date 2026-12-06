import { expect, mock, test } from "bun:test";
import { main } from "../src/cli.js";
import { normalizeSnykIssues } from "../src/snyk-rest-findings.js";
import { dependencies } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";

import {
  snykIssue,
  snykOptions,
  snykRestFixture,
  snykTransport,
} from "./support/snyk-rest-fixtures.js";

const { organizationId, projectId, sourceRepositoryUrl } = snykOptions;
const command = [
  "import",
  "snyk",
  projectId,
  "--snyk-org",
  organizationId,
  "--source-repository-url",
  sourceRepositoryUrl,
  "--format",
  "json",
];
const environment = {
  SNYK_TOKEN: "synthetic",
};

test.each(["open-source", "code"] as const)(
  "import snyk emits the selected %s report directly",
  async (product) => {
    const cli = createCliTest(main);
    const code = product === "code";
    const apiOrigin = code ? snykOptions.apiOrigin : "https://api.snyk.io";
    const report = { ...snykRestFixture(product), apiOrigin };
    const productFlags = code
      ? ["--snyk-product", product, "--snyk-api-origin", apiOrigin]
      : [];
    const flags = code
      ? command
      : command.map((flag) => (flag === "--snyk-org" ? "--org" : flag));
    const api = snykTransport(
      { data: JSON.parse(report.projectJson) },
      new Response(report.pages[0]!.responseJson),
    );
    const status = await cli.runCli([...flags, ...productFlags], {
      ...dependencies({ environment }),
      hostedScannerFetch: api.fetch,
    });
    expect(status, cli.stderr.text()).toBe(0);
    const [project, issues] = api.calls;
    const root = `${apiOrigin}/rest/orgs/${organizationId}`;
    expect(project!.origin + project!.pathname).toBe(
      `${root}/projects/${projectId}`,
    );
    expect(Object.fromEntries(project!.searchParams)).toMatchObject({
      version: "2026-03-25",
      expand: "target",
    });
    expect(issues!.origin + issues!.pathname).toBe(root + "/issues");
    expect(Object.fromEntries(issues!.searchParams)).toMatchObject({
      version: "2026-03-25",
      "scan_item.type": "project",
      "scan_item.id": projectId,
      type: code ? "code" : "package_vulnerability",
      status: "open,resolved",
    });
    expect(issues!.searchParams.get("include_code_flows")).toBe(
      code ? "true" : null,
    );
    expect(api.tokens).toEqual(["token synthetic", "token synthetic"]);
    expect(JSON.parse(cli.stdout.text())).toEqual(report);
  },
);

test("import snyk checks the token before fetching and keeps failed collections out of redirected JSON", async () => {
  const detail = "projet refusé \u202edenied\npermissions:\tread";
  const fetch = mock(async (_url: URL, init: RequestInit) => {
    expect(new Headers(init.headers).get("authorization")).toBe(
      "token synthetic",
    );
    return new Response(detail, { status: 403 });
  });
  const missingToken = createCliTest(main);
  expect(
    await missingToken.runCli(command, {
      ...dependencies({ environment: {} }),
      hostedScannerFetch: fetch,
    }),
  ).toBe(2);
  expect(fetch).not.toHaveBeenCalled();
  expect(missingToken.stdout.text()).toBe("");
  expect(missingToken.stderr.text()).toContain("SNYK_TOKEN");

  const cli = createCliTest(main);
  expect(
    await cli.runCli(command, {
      ...dependencies({ environment }),
      hostedScannerFetch: fetch,
    }),
  ).toBe(2);
  expect(cli.stdout.text()).toBe("");
  expect(cli.stderr.text()).toContain(
    "projet refusé \\u202edenied permissions: read",
  );

  const full = createCliTest(main, { stdout: true, stderr: true });
  expect(
    await full.runCli([...command, "--full-output"], {
      ...dependencies({ environment }),
      hostedScannerFetch: fetch,
    }),
  ).toBe(2);
  expect(JSON.parse(full.stdout.text()).error.message).toContain(detail);
  expect(full.stderr.text()).toBe(cli.stderr.text());
});

test("Snyk CLI escapes cursors in human output and retains the native JSON value", async () => {
  const cursor = "pré\u001b[2Jcursor";
  const report = snykRestFixture();
  for (const format of ["default", "json"] as const) {
    const cli = createCliTest(main, { stdout: true });
    const args =
      format === "default" ? command.slice(0, -2) : command.with(-1, format);
    const api = snykTransport(
      { data: JSON.parse(report.projectJson) },
      {
        data: [],
        links: { next: "?starting_after=" + encodeURIComponent(cursor) },
      },
      { data: [] },
    );
    const status = await cli.runCli(args, {
      ...dependencies({ environment }),
      hostedScannerFetch: api.fetch,
    });
    expect(status, cli.stderr.text()).toBe(0);
    const output = cli.stdout.text();
    if (format !== "json") {
      expect(output).not.toContain("\u001b");
      expect(output).toContain("pré\\u001b[2Jcursor");
    } else {
      expect(JSON.parse(output).pages[1].startingAfter).toBe(cursor);
    }
  }
});

test("Snyk --schema describes the complete saved report", async () => {
  const cli = createCliTest(main);
  expect(
    await cli.runCli(["import", "snyk", "--schema", "--json"], dependencies()),
  ).toBe(0);
  const { output } = JSON.parse(cli.stdout.text());
  expect(output.properties).toMatchObject({
    format: { const: "snyk-rest-issues/v2" },
    apiVersion: { const: "2026-03-25" },
    complete: { const: true },
    projectJson: { type: "string" },
    targetJson: { type: "string" },
    pages: { items: { properties: { responseJson: { type: "string" } } } },
  });
});

test("a rekeyed issue on another page cannot be collected or replayed as new evidence", async () => {
  const report = snykRestFixture("code");
  const first = {
    ...snykIssue("code"),
    id: "abcdef01-4444-4444-8444-444444444444",
  };
  const second = {
    ...first,
    id: first.id.toUpperCase(),
    attributes: { ...first.attributes, key: "updated-key" },
  };
  const pages = [
    {
      startingAfter: null,
      responseJson: JSON.stringify({
        data: [first],
        links: { next: "?starting_after=page-two" },
      }),
    },
    {
      startingAfter: "page-two",
      responseJson: JSON.stringify({ data: [second] }),
    },
  ];
  async function collect() {
    const cli = createCliTest(main);
    const api = snykTransport(
      { data: JSON.parse(report.projectJson) },
      ...pages.map((p) => new Response(p.responseJson)),
    );
    const status = await cli.runCli([...command, "--snyk-product", "code"], {
      ...dependencies({ environment }),
      hostedScannerFetch: api.fetch,
    });
    return { status, cli };
  }
  const { status, cli } = await collect();
  expect(status).toBe(2);
  expect(cli.stdout.text()).toBe("");
  expect(cli.stderr.text()).toContain("overlapping issue IDs");
  const saved = normalizeSnykIssues({ ...report, pages });
  expect(saved.findings).toBeEmpty();
  const reason = expect.stringContaining("overlapping issue IDs");
  expect(saved.excluded).toMatchObject([
    { position: 1, reason },
    { position: 2, reason },
  ]);
  // Collection keys by UUID. Replay also checks the stable source identity.
  pages[1]!.responseJson = JSON.stringify({
    data: [{ ...first, id: "bbbbbbbb-4444-4444-8444-444444444444" }],
  });
  const distinct = await collect();
  expect(distinct.status, distinct.cli.stderr.text()).toBe(0);
  const replay = normalizeSnykIssues(JSON.parse(distinct.cli.stdout.text()));
  const ambiguous = expect.stringContaining(
    "Ambiguous duplicate source identity",
  );
  expect(replay.findings).toBeEmpty();
  expect(replay.excluded).toMatchObject([
    { position: 1, reason: ambiguous },
    { position: 2, reason: ambiguous },
  ]);
});
