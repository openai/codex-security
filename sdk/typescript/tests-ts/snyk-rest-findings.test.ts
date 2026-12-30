import { expect, spyOn, test } from "bun:test";
import { updateStoredFinding } from "./external-findings-local-helpers.js";
import {
  normalizeSnykIssues,
  snykRestCheckoutMatches,
  snykRestRepositoryMatches,
} from "../src/snyk-rest-findings.js";

import {
  snykLocalFixture,
  snykOptions as options,
  snykProject as project,
  snykRestFixture,
  snykTransport as transport,
  snykIssue as issue,
} from "./support/snyk-rest-fixtures.js";

test("Snyk replay cannot return a partial batch when retaining issue JSON exhausts the stack", () => {
  const other = issue();
  other.id = "55555555-5555-4555-8555-555555555555";
  other.attributes.key = "second-key";
  const report = snykRestFixture("open-source", { issues: [issue(), other] });
  expect(normalizeSnykIssues(report).findings).toHaveLength(2);

  // Simulate deeply nested native data without relying on a runtime's stack size.
  const stringify = JSON.stringify;
  const overflow = new RangeError("Maximum call stack size exceeded.");
  using _bounded = spyOn(JSON, "stringify").mockImplementation((...args) => {
    if (args[0]?.id === other.id) throw overflow;
    return Reflect.apply(stringify, JSON, args);
  });
  expect(() => normalizeSnykIssues(report)).toThrow(overflow);
});

test("the Issues normalizer keeps long issue titles by default", () => {
  const row = issue();
  row.attributes.title = "é".repeat(256) + "!";
  const report = snykRestFixture("open-source", { issues: [row] });
  expect(normalizeSnykIssues(report).findings[0]?.evidence.title).toBe(
    row.attributes.title,
  );
  const cloud = normalizeSnykIssues(report, "cloud");
  expect(cloud.findings).toHaveLength(0);
  expect(cloud.excluded[0]?.reason).toContain("title");
});

test("Snyk Code retries the scoped cursor and stores active source locations", async () => {
  const asset = project("sast");
  const record = issue("code");
  const coordinates = record.attributes.coordinates;
  const locations = coordinates[0]!.representations;
  const source = locations[0]!.sourceLocation!;
  for (const file of [
    ".",
    "src/",
    "src/.",
    "src\\app.ts",
    "file:/tmp/app.ts",
    "git@example.invalid:app.ts",
  ])
    locations.push({ sourceLocation: { ...source, file } });
  coordinates.push({
    state: "resolved",
    representations: [
      { sourceLocation: { ...source, file: "old.ts", commit_id: "old" } },
    ],
  });
  Object.assign(record.attributes, {
    classes: [
      { type: "weakness", id: "CWE-89" },
      { type: "category", id: "other" },
    ],
    problems: [
      ...record.attributes.problems,
      { type: "advisory", id: "other" },
    ],
  });
  const path = `/orgs/${options.organizationId}/issues`;
  const next = path + "?starting_after=next%2B%2F%3D";
  const api = transport(
    asset,
    { data: [], links: { self: path, prev: null, next } },
    new Response("try again", {
      status: 429,
      headers: { "Retry-After": "0", Location: "https://other.invalid/issues" },
    }),
    {
      data: [record],
      links: { self: { href: next }, prev: "?ending_before=opaque" },
    },
  );
  const report = await api.collect({ ...options, product: "code" });
  const expected = new URL(api.calls[1]!.href);
  expected.searchParams.set("starting_after", "next+/=");
  expect(api.calls.slice(2).map((u) => u.href)).toEqual([
    expected.href,
    expected.href,
  ]);
  expect(api.tokens).toEqual(Array(4).fill("token test-token"));

  await using f = await snykLocalFixture({
    remote: options.sourceRepositoryUrl,
  });
  await f.writeJson(report);
  await (
    await f.prepare({
      sourceRepositoryUrl: "git@github.com:example/repository.git",
    })
  ).import();
  const [stored] = await f.read();
  // Logical ID emitted by the original v2 collector fixture in #2168.
  expect(stored!.sourceFindingId).toBe(
    "snyk-rest:96875c30e9652a9e0b475e75cd19e0fb32bcba6dc0b8bfe3ef0169ee7408e95f",
  );
  const retained = stored!.evidence.source_data!;
  expect(JSON.parse(retained["issueJson"] as string)).toEqual(record);
  expect(JSON.parse(retained["projectJson"] as string)).toEqual(asset.data);
  expect(stored!.evidence).toMatchObject({
    locations: [{ path: "src/app.ts", line: 3 }],
    code_revision: "abc123",
    source_updated_at: 1767225600,
    details: {
      kind: "sast",
      rule: { id: "sample-rule" },
      weakness_ids: ["CWE-89"],
    },
  });
});

test("reports the last HTTP error when the retried Snyk cursor is still throttled", async () => {
  const limited = (detail: string) =>
    new Response(detail, { status: 429, headers: { "Retry-After": "0" } });
  const api = transport(
    project(),
    { data: [], links: { next: "?starting_after=more" } },
    limited("first failure"),
    limited("still throttled"),
  );
  await expect(api.collect()).rejects.toThrow(
    "failed (HTTP 429); Retry-After: 0: still throttled",
  );
  expect(api.calls).toHaveLength(4);
  expect(api.calls[3]!.href).toBe(api.calls[2]!.href);
});

test.each([
  ["uat", "api.eu.snyk.io"],
  ["sat", "https://api.eu.snyk.io"],
])(
  "an explicit regional Snyk %s token only reaches its own API",
  async (kind, host) => {
    const payload = Buffer.from(JSON.stringify({ h: host })).toString(
      "base64url",
    );
    const token = `snyk_${kind}.12345678.${payload}.synthetic`;
    const api = transport(project(), { data: [] });
    await expect(
      api.collect({ ...options, apiOrigin: "https://api.snyk.io", token }),
    ).rejects.toThrow("token's API host");
    expect(api.calls).toBeEmpty();
    await api.collect(
      { ...options, token },
      {
        SNYK_TOKEN: token,
        SNYK_API: options.apiOrigin,
        SNYK_CFG_ENDPOINT: "https://api.snyk.io",
      },
    );
    expect(api.tokens).toEqual([`token ${token}`, `token ${token}`]);
    expect(api.calls.map(({ origin }) => origin)).toEqual([
      options.apiOrigin,
      options.apiOrigin,
    ]);
  },
);

test("an explicit token can select a new region only if it differs from the environment token", async () => {
  const env = { SNYK_TOKEN: "regional", SNYK_API: options.apiOrigin };
  const api = transport(project(), { data: [] });
  const collect = (token?: string) =>
    api.collect({ ...options, apiOrigin: undefined, token }, env);
  await expect(collect()).rejects.toThrow("SNYK_API");
  await expect(collect("regional ")).rejects.toThrow("SNYK_API");
  expect(api.calls).toBeEmpty();
  await collect("separate");
  expect(api.tokens).toEqual(["token separate", "token separate"]);
  expect(api.calls.map(({ origin }) => origin)).toEqual([
    "https://api.snyk.io",
    "https://api.snyk.io",
  ]);
});

test("collects issues when the first page links to a previous page", async () => {
  // A single-page response can link back with an empty cursor.
  const self = `/rest/orgs/${options.organizationId}/issues`;
  const single = transport(project(), {
    data: [issue()],
    links: { self, prev: self + "?ending_before=" },
  });
  const first = normalizeSnykIssues(await single.collect());
  expect(first.findings).toHaveLength(1);

  const other = issue();
  other.id = "55555555-5555-4555-8555-555555555555";
  other.attributes.key = "second-key";
  const prev = "?ending_before=first-row";
  const next = "?starting_after=last-row";
  const paged = transport(
    project(),
    { data: [issue()], links: { prev, next } },
    { data: [other], links: { self: next, prev } },
  );
  const { findings } = normalizeSnykIssues(await paged.collect());
  expect(findings).toHaveLength(2);
  expect(findings[0]).toEqual(first.findings[0]);
});

test("rejects malformed cursors and links that leave the scoped Issues endpoint", async () => {
  for (const [links, error] of [
    [123, "page links"],
    [{ self: "?starting_after=more" }, "requested cursor"],
    [{ self: "?scan_item.id=another-project" }, "selected Issues query"],
    [
      { prev: "https://other.invalid/steal?ending_before=more" },
      "selected Issues endpoint",
    ],
    [
      { next: "https://other.invalid/steal?starting_after=more" },
      "selected Issues endpoint",
    ],
  ] as const) {
    const api = transport(project(), { data: [], links });
    await expect(api.collect()).rejects.toThrow(error);
    expect(api.calls).toHaveLength(2);
  }
});

test("saved pages require a complete cursor chain and scoped backward links", () => {
  const report = snykRestFixture();
  report.pages[0]!.responseJson = JSON.stringify({
    data: [],
    links: { next: "?starting_after=more" },
  });
  const read = () => normalizeSnykIssues(report);
  expect(() => normalizeSnykIssues({ ...report, complete: false })).toThrow(
    "complete Snyk",
  );
  expect(() => normalizeSnykIssues({ ...report, pages: [] })).toThrow(
    "no issue page",
  );
  expect(read).toThrow("missing next issue page");
  const last = { startingAfter: "earlier", responseJson: '{"data":[]}' };
  report.pages.push(last);
  expect(read).toThrow("sequence");
  last.startingAfter = "more";
  for (const prev of [
    "/rest/orgs/another-organization/issues?ending_before=more",
    "?ending_before=first&ending_before=second",
    "?starting_after=more",
  ]) {
    last.responseJson = JSON.stringify({ data: [], links: { prev } });
    expect(read).toThrow("previous page link");
  }
  last.responseJson = report.pages[0]!.responseJson;
  expect(read).toThrow("repeated a cursor");
});

test("a malformed copy cannot update a stored issue or shadow an unrelated product", async () => {
  const row = (n: number) => {
    const original = issue();
    original.id = String(n) + original.id.slice(1);
    original.attributes.key = "key-" + n;
    return original;
  };
  const first = row(1);
  const second = row(2);
  const third = row(3);
  const independent = row(4);
  const saved = [first, second, third];
  const missing = { ...first, attributes: undefined };
  const noKey = { ...second, attributes: { ...second.attributes, key: null } };
  const invalidId = { ...third, id: "invalid" };
  const otherProduct = {
    ...independent,
    attributes: { ...independent.attributes, type: "code" },
  };
  await expect(
    transport(project(), { data: [second, noKey] }).collect(),
  ).rejects.toThrow("overlapping issue IDs");
  await expect(
    transport(project(), { data: [independent, otherProduct] }).collect(),
  ).rejects.toThrow("Only package_vulnerability");

  await using f = await snykLocalFixture({
    remote: options.sourceRepositoryUrl,
  });
  const write = (issues: object[]) =>
    f.writeJson(snykRestFixture("open-source", { issues }));
  await write(saved);
  expect((await (await f.prepare()).import()).counts.created).toBe(3);
  const before = await f.read();
  for (const r of saved) r.attributes.title = "Changed";
  await write([
    first,
    missing,
    second,
    noKey,
    third,
    invalidId,
    independent,
    otherProduct,
  ]);
  const prepared = await f.prepare();
  const excluded = prepared.preview.excluded;
  expect(excluded.map((r) => r.position)).toEqual([1, 2, 3, 4, 5, 6, 8]);
  expect(excluded[2]!.reason).toContain("overlapping issue IDs");
  expect(excluded[3]!.reason).toContain("Snyk issue key");
  expect(excluded[6]!.reason).toContain("Only package_vulnerability");
  expect((await prepared.import()).counts).toEqual({
    created: 1,
    updated: 0,
    unchanged: 0,
  });
  expect(await f.read()).toEqual(expect.arrayContaining(before));
});

test("Snyk selections keep SCM coordinates out of CLI and API projects", async () => {
  const normalize = (origin: string, independent = false) => {
    const asset = project("sast");
    asset.data.attributes.origin = origin;
    const row = issue("code");
    if (independent) {
      row.id = "55555555-5555-4555-8555-555555555555";
      row.attributes.key = "independent";
    }
    return normalizeSnykIssues(
      snykRestFixture("code", { project: asset.data, issues: [row] }),
    );
  };
  const cli = normalize("cli");
  const scm = normalize("github");
  const api = normalize("api", true);
  await using fixture = await snykLocalFixture({
    remote: options.sourceRepositoryUrl,
  });
  await (await fixture.prepareNormalized(cli)).import();
  const saved = await fixture.read();
  expect(saved[0]!.evidence.locations).toEqual([]);
  expect(scm.findings[0]!.evidence.locations).toEqual([
    { path: "src/app.ts", line: 3 },
  ]);

  await expect(
    fixture.prepareNormalized({ ...cli, findings: scm.findings }),
  ).rejects.toThrow("project scope");
  await expect(
    fixture.prepareNormalized({
      read: 2,
      excluded: [],
      findings: [...scm.findings, ...api.findings],
    }),
  ).rejects.toThrow("project scope");
  expect(await fixture.read()).toEqual(saved);
  expect(
    (
      await (
        await fixture.prepareNormalized({ ...cli, findings: api.findings })
      ).import()
    ).counts.created,
  ).toBe(1);
});

test("normalized Snyk selections cannot import two keys for one native issue", async () => {
  const first = normalizeSnykIssues(snykRestFixture());
  const nextIssue = issue();
  nextIssue.attributes.key = "rekeyed";
  const second = () =>
    normalizeSnykIssues(snykRestFixture("open-source", { issues: [nextIssue] }))
      .findings[0]!;
  expect(first.findings[0]!.source_finding_id).not.toBe(
    second().source_finding_id,
  );
  await using fixture = await snykLocalFixture({
    remote: options.sourceRepositoryUrl,
  });
  const prepare = () =>
    fixture.prepareNormalized({
      ...first,
      read: 2,
      findings: [...first.findings, second()],
    });
  await expect(prepare()).rejects.toThrow("overlapping issue IDs");
  expect(await fixture.read()).toBeEmpty();

  nextIssue.id = "55555555-5555-4555-8555-555555555555";
  expect((await (await prepare()).import()).counts.created).toBe(2);
  expect((await (await prepare()).import()).counts.unchanged).toBe(2);
});

test("numeric Code coordinates are excluded at the invalid component", () => {
  const row = issue("code");
  for (const [coordinate, field] of [
    [7, "coordinates"],
    [
      { state: "open", representations: [{ sourceLocation: 7 }] },
      "source location",
    ],
  ] as const) {
    const malformed = {
      ...row,
      attributes: { ...row.attributes, coordinates: [coordinate] },
    };
    const { findings, excluded } = normalizeSnykIssues(
      snykRestFixture("code", { issues: [malformed] }),
    );
    expect(findings).toBeEmpty();
    expect(excluded[0]?.reason).toContain(`${field} must be an object`);
  }
});

test("the selected repository, product, and project constrain all acquired issues", async () => {
  const otherId = "55555555-5555-4555-8555-555555555555";
  for (const [data, error] of [
    [project("npm", "https://github.com/example/other").data, "target URL"],
    [{ ...project().data, id: otherId }, "different project"],
    [project("sast").data, "supported open-source project"],
  ] as const) {
    const api = transport({ data });
    await expect(api.collect()).rejects.toThrow(error);
    expect(api.calls).toHaveLength(1);
  }
  const wrong = issue("open-source", otherId);
  await expect(
    transport(project(), { data: [wrong] }).collect(),
  ).rejects.toThrow("selected project");
});

test("an Open Source issue preserves exact numbers and updates by vendor key after its resource UUID changes", async () => {
  const row = issue();
  Object.assign(row.attributes.coordinates[0]!, {
    remedies: [
      {
        meta: {
          schema_version: "package_vulnerability/v0",
          data: { fixed_in: ["2.0", "2.0"] },
        },
      },
      {
        meta: { schema_version: "other/v0", data: { fixed_in: ["unrelated"] } },
      },
    ],
  });
  const raw = JSON.stringify({ data: [{ ...row, original_count: 0 }] }).replace(
    '"original_count":0',
    '"original_count":-90071992547409930e-1',
  );
  const report = await transport(project(), new Response(raw)).collect();
  expect(report.pages[0]!.responseJson).toContain(
    '"original_count":-90071992547409930e-1',
  );
  await using f = await snykLocalFixture({
    remote: options.sourceRepositoryUrl,
  });
  await f.writeJson(report);
  await (await f.prepare()).import();
  const [stored] = await f.read();
  // Stable ID from #2168, before replaying this occurrence under a new UUID.
  expect(stored!.sourceFindingId).toBe(
    "snyk-rest:1c938a65924060f2e39c4135d140fa882f2e6b0c4875202feee308e7e44ea815",
  );
  expect(stored!.evidence).toMatchObject({
    packages: [
      {
        name: "example-lib",
        installed_version: "1.0.0",
        manifest_path: "app/package.json",
        ecosystem: "npm",
        fixed_versions: ["2.0"],
      },
    ],
    source_data: {
      issueJson: expect.stringContaining('"original_count":-9007199254740993'),
    },
  });
  const next = {
    ...row,
    id: "77777777-7777-4777-8777-777777777777",
    attributes: { ...row.attributes, status: "resolved" },
  };
  await f.writeJson(snykRestFixture("open-source", { issues: [next] }));
  const updated = await updateStoredFinding(f, stored!);
  expect(updated.evidence.packages).toBeEmpty();
  const retained = updated.evidence.source_data!;
  expect(JSON.parse(retained["issueJson"] as string)).toEqual(next);
  expect(JSON.parse(retained["projectJson"] as string)).toEqual(project().data);
});

test("an empty Snyk report still binds the selected checkout to the monitored project", async () => {
  const sourceRepositoryUrl = "https://git.example.invalid/team/repository";
  const asset = project("npm", sourceRepositoryUrl);
  asset.data.attributes.origin = "cli";
  const report = await transport(asset, { data: [] }).collect({
    ...options,
    sourceRepositoryUrl,
  });
  // A custom HTTP server can assign the two URLs to different repositories.
  await using f = await snykLocalFixture({
    remote: sourceRepositoryUrl + ".git",
  });
  await f.writeJson(report);
  await expect(f.prepare()).rejects.toThrow("configured remote");
  await expect(
    f.prepare({ sourceRepositoryUrl: options.sourceRepositoryUrl }),
  ).rejects.toThrow("original Snyk project");
});

test("a contradictory integration label cannot alias a distinct Azure repository", async () => {
  const url = "https://dev.azure.com/example/project/_git/repo";
  const response = project("npm", url + ".git");
  response.data.attributes.origin = "github-enterprise";
  await expect(
    transport(response).collect({ ...options, sourceRepositoryUrl: url }),
  ).rejects.toThrow("target URL");
});

test("checks typed Snyk repository URLs against original evidence and the checkout", async () => {
  const sourceRepositoryUrl = "https://gitlab.com/Team/Repo";
  const asset = project("sast", sourceRepositoryUrl);
  asset.data.attributes.origin = "gitlab";
  const report = normalizeSnykIssues(
    await transport(asset, { data: [issue("code")] }).collect({
      ...options,
      product: "code",
      sourceRepositoryUrl,
    }),
  );
  await using f = await snykLocalFixture();
  const prepare = () => f.prepareNormalized(report);
  expect((await prepare()).preview.findings).toHaveLength(1);
  const foreign = "https://gitlab.com/team/repo";
  await expect(
    f.prepareNormalized(report, { sourceRepositories: [{ url: foreign }] }),
  ).rejects.toThrow("original Snyk project");
  const bound = report.findings[0]!.evidence.details!.repository!;
  bound.url = foreign;
  await expect(prepare()).rejects.toThrow("original Snyk project");
  bound.url = sourceRepositoryUrl;
  f.git("remote", "add", "origin", sourceRepositoryUrl);
  expect((await prepare()).preview.findings).toHaveLength(1);
  Object.assign(f.environment, {
    GIT_CONFIG_COUNT: "1",
    GIT_CONFIG_KEY_0: "url.https://gitlab.com/other/repository.insteadOf",
    GIT_CONFIG_VALUE_0: sourceRepositoryUrl,
  });
  await expect(prepare()).rejects.toThrow("configured remote");
});

test("repository identity preserves custom HTTP authority and literal path bytes", () => {
  const url = "https://scm.example.invalid/team/repo";
  const local = "https://127.0.0.1/org/project";
  const ambiguous = "https://0177.1./org/project";
  for (const [expected, actual] of [
    [url, "https://scm.example.invalid:443/team/repo"],
    [url + "{a}", url + "%7Ba%7D"],
    [local, ambiguous],
    [ambiguous, local],
  ] as const)
    expect(snykRestRepositoryMatches({ url: expected }, actual)).toBe(false);
  expect(snykRestRepositoryMatches({ url: local }, local)).toBe(true);
});

test("accepts standard GitHub Enterprise clone path spellings from saved Snyk targets", async () => {
  const url = "https://scm.example.invalid/Org/repo";
  const withClone = (clone: string) => {
    const asset = project("npm", clone);
    asset.data.attributes.origin = "github-enterprise";
    return transport(asset, { data: [] }).collect({
      ...options,
      sourceRepositoryUrl: url,
    });
  };
  expect(
    normalizeSnykIssues(
      await withClone("git@scm.example.invalid:/org/REPO.git"),
    ).read,
  ).toBe(0);
  expect(
    normalizeSnykIssues(
      await withClone("ssh://git@scm.example.invalid/Org/%72epo%2Egit"),
    ).read,
  ).toBe(0);
  await expect(
    withClone("ssh://git@scm.example.invalid/elsewhere/%2e%2e/Org/repo"),
  ).rejects.toThrow("target URL");
});

test("Azure v3 paths match the HTTP repository with Git's transport escaping", () => {
  const binding = { url: "https://dev.azure.com/org/My%20Project/_git/Repo" };
  for (const remote of [
    "git@SSH.DEV.AZURE.COM:v3/org/My%20Project/Repo",
    "ssh://git@SSH.DEV.AZURE.COM/v3/org/My Project/Repo",
    "ssh://git@ssh.dev.azure.com:22/v3/org/My%2520Project/Repo",
  ])
    expect(snykRestCheckoutMatches(binding, remote)).toBe(true);
  for (const remote of [
    "git@ssh.dev.azure.com:v3/org/My%20Project/repo",
    "git@other.invalid:v3/org/My%20Project/Repo",
    "ssh://git@ssh.dev.azure.com:2222/v3/org/My%20Project/Repo",
    "ssh://reader@ssh.dev.azure.com/v3/org/My%20Project/Repo",
  ])
    expect(snykRestCheckoutMatches(binding, remote)).toBe(false);
});

test("GitHub checkout identity accepts default ports and Git SSH transport aliases", async () => {
  const normalized = normalizeSnykIssues(snykRestFixture());
  await using fixture = await snykLocalFixture({
    remote: "https://github.com:8443/example/repository",
  });
  const prepare = () => fixture.prepareNormalized(normalized);
  await expect(prepare()).rejects.toThrow("configured remote");
  for (const remote of [
    "https://reader@github.com:443/example/repository",
    "git+ssh://git@github.com/example/%72epository.git",
    "ssh+git://git@github.com/example/%72epository.git",
  ]) {
    fixture.git("remote", "set-url", "origin", remote);
    expect((await prepare()).preview.findings).toHaveLength(1);
  }
});

test("the Snyk reader requires the current collection format and a numeric source line", () => {
  expect(() =>
    normalizeSnykIssues({
      ...snykRestFixture("code"),
      format: "snyk-rest-issues/v1",
    }),
  ).toThrow("snyk-rest-issues/v2");
  expect(() =>
    normalizeSnykIssues({ ...snykRestFixture(), product: undefined }),
  ).toThrow("Snyk product must be open-source or code");
  const report = snykRestFixture("code");
  const page = report.pages[0]!;
  const raw = page.responseJson;
  for (const [token, line] of [
    ['"3"', null],
    ["3.0000000000000001", null],
    ["3e0", 3],
  ] as const) {
    page.responseJson = raw.replace('"line":3', '"line":' + token);
    expect(normalizeSnykIssues(report).findings[0]!.evidence.locations).toEqual(
      [{ path: "src/app.ts", line }],
    );
  }
});
